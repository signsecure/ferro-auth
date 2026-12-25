//! What the tests share: keys, requests and an authorization server.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, Method};
use axum::response::Json;
use axum::routing::get;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, TestResponse, get_test_instance};
use better_auth_core::error::Result;
use better_auth_core::types::{AuthRequest, AuthResponse, BetterAuthOptions, Plugin};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_mcp::{McpOptions, ProtectedRequestHandler, mcp};
use better_auth_oauth_provider::types::{Claims, OAuthOptions};
use better_auth_oauth2::{
    Jwk, JwtHeader, SignDpopProofParams, SigningKeyMaterial, calculate_jwk_thumbprint,
    encode_basic_credentials, generate_code_challenge, generate_jwk_keypair, sign_dpop_proof,
    sign_jws,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::Utc;
use serde_json::{Value, json};
use url::Url;

/// The redirect URI of native clients.
pub const CALLBACK: &str = "http://localhost:5000/api/auth/callback/test";

/// Why these URLs cannot be MCP resources is part of the error.
pub const INVALID_RESOURCES: [&str; 7] = [
    "urn:example:mcp",
    "http://api.example.com/mcp",
    "http://mcp.internal/mcp",
    "http://127.example.com/mcp",
    "https://user:pass@api.example.com/mcp",
    "https://api.example.com/mcp#tools",
    "https://api.example.com/mcp?tenant=a",
];

pub const VALID_RESOURCES: [&str; 6] = [
    "https://api.example.com/mcp",
    "http://localhost:3000/mcp",
    "http://my-branch.api.localhost/mcp",
    "http://127.0.0.1:3000/mcp",
    "http://127.42.0.1/mcp",
    "http://[::1]:3000/mcp",
];

pub fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|&value| value.to_owned()).collect()
}

/// The text at a key, empty when there is none.
pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn random(length: usize) -> String {
    generate_random_string(length, Alphabet::UrlSafe).unwrap()
}

/// A key that signs tokens or proofs.
pub struct Key {
    alg: &'static str,
    public: Jwk,
    private: Jwk,
}

impl Key {
    pub fn new(alg: &'static str) -> Self {
        let (mut private, mut public) = generate_jwk_keypair(alg).unwrap();
        for jwk in [&mut public, &mut private] {
            jwk.kid = Some("test-key".into());
            jwk.alg = Some(alg.into());
        }
        Self {
            alg,
            public,
            private,
        }
    }

    /// Signs claims that are valid for an hour.
    pub fn sign(&self, claims: Value) -> String {
        let now = Utc::now().timestamp();
        let mut payload = object(json!({ "iat": now, "exp": now + 3600 }));
        payload.extend(object(claims));
        let header = json!({ "alg": self.alg, "kid": "test-key" });
        let header: JwtHeader = serde_json::from_value(header).unwrap();
        sign_jws(&header, &payload, SigningKeyMaterial::Jwk(&self.private)).unwrap()
    }

    /// The claim that binds a token to this key.
    pub fn confirmation(&self) -> Value {
        json!({ "jkt": calculate_jwk_thumbprint(&self.public).unwrap() })
    }

    /// Proves the possession of the key for a `GET` request.
    pub fn proof(&self, url: &str, access_token: &str) -> String {
        sign_dpop_proof(&SignDpopProofParams {
            alg: self.alg.into(),
            private_jwk: self.private.clone(),
            public_jwk: Some(self.public.clone()),
            htm: "GET".into(),
            htu: url.into(),
            access_token: Some(access_token.into()),
            nonce: None,
            jti: Some(random(32)),
            iat: Some(Utc::now().timestamp()),
        })
        .unwrap()
    }

    /// Publishes the key.
    pub async fn publish(&self) -> KeyServer {
        KeyServer::new(json!({ "keys": [self.public] })).await
    }
}

/// Serves a key set and counts the requests for it.
pub struct KeyServer {
    pub url: String,
    requests: Arc<AtomicUsize>,
}

impl KeyServer {
    pub async fn new(keys: Value) -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let serve = get(move || {
            count.fetch_add(1, Ordering::SeqCst);
            async move { Json(keys) }
        });
        let origin = serve_router(Router::new().route("/jwks", serve)).await;
        Self {
            url: format!("{origin}/jwks"),
            requests,
        }
    }

    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// Serves a router and returns its origin.
async fn serve_router(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    origin
}

pub fn object(value: Value) -> Claims {
    serde_json::from_value(value).expect("the value is an object")
}

/// A `GET` request with these headers.
pub fn request(url: &str, headers: &[(&str, &str)]) -> AuthRequest {
    let mut request = AuthRequest::default();
    *request.uri_mut() = url.parse().unwrap();
    for (name, value) in headers {
        let name = name.parse::<axum::http::HeaderName>().unwrap();
        request.headers_mut().insert(name, value.parse().unwrap());
    }
    request
}

/// A `GET` request with a bearer token.
pub fn bearer(url: &str, token: &str) -> AuthRequest {
    request(url, &[("authorization", &format!("Bearer {token}"))])
}

/// A JSON response of an MCP endpoint.
pub fn json_response(body: Value) -> Result<AuthResponse> {
    Ok(AuthResponse::new(body.to_string().into()))
}

/// Answers with the claims of the token.
pub async fn echo(_request: AuthRequest, claims: Claims) -> Result<AuthResponse> {
    json_response(Value::Object(claims))
}

/// A handler that must not run.
pub async fn unreachable(_request: AuthRequest, _claims: Claims) -> Result<AuthResponse> {
    panic!("the request has no valid access token")
}

/// Sends a request to a protected endpoint.
pub async fn send(handler: &ProtectedRequestHandler, request: AuthRequest) -> TestResponse {
    TestResponse(handler(request).await.unwrap())
}

/// The status and the challenge of a response.
pub fn challenge(response: &TestResponse) -> (u16, String) {
    let challenge = response.header("www-authenticate").unwrap_or_default();
    (response.status(), challenge.to_owned())
}

/// Options with only the required pages.
pub fn oauth() -> OAuthOptions {
    OAuthOptions {
        login_page: "/login".into(),
        consent_page: "/consent".into(),
        ..Default::default()
    }
}

/// An authorization server with a signed-in user.
pub struct Server {
    instance: TestInstance,
    pub headers: HeaderMap,
}

impl Deref for Server {
    type Target = TestInstance;

    fn deref(&self) -> &TestInstance {
        &self.instance
    }
}

impl Server {
    /// A server for an MCP resource.
    pub async fn new(origin: &str, resource: &str, oauth: OAuthOptions) -> Self {
        Self::with_jwt(origin, resource, oauth, Arc::new(JwtPlugin::default())).await
    }

    pub async fn with_jwt(
        origin: &str,
        resource: &str,
        oauth: OAuthOptions,
        jwt: Arc<JwtPlugin>,
    ) -> Self {
        let resource = resource.to_owned();
        let mcp = mcp(McpOptions { resource, oauth }).unwrap();
        Self::with_plugins(origin, vec![jwt, Arc::new(mcp)]).await
    }

    pub async fn with_plugins(origin: &str, plugins: Vec<Arc<dyn Plugin>>) -> Self {
        let options = BetterAuthOptions {
            base_url: Some(origin.into()),
            plugins,
            ..Default::default()
        };
        let instance = Box::pin(get_test_instance(options)).await;
        let headers = instance.sign_in_with_test_user().await.headers;
        Self { instance, headers }
    }

    /// Calls an endpoint directly as the user.
    pub async fn api(&self, name: &str, body: Value) -> Value {
        let input = ApiInput::new().headers(self.headers.clone()).body(body);
        self.call(name, input).await.unwrap().json().clone()
    }

    /// A token with these claims, signed by the server.
    pub async fn sign(&self, claims: Value) -> String {
        let signed = self.api("signJWT", json!({ "payload": claims })).await;
        text(&signed, "token").to_owned()
    }

    /// Serves the server over HTTP and returns the URL of its keys.
    pub async fn serve_keys(&self) -> String {
        let router = better_auth::integrations::axum::better_auth_router(self.auth.clone());
        format!("{}/api/auth/jwks", serve_router(router).await)
    }

    /// Posts a form, with HTTP Basic credentials when there are any.
    pub async fn form(
        &self,
        path: &str,
        credentials: Option<(&str, &str)>,
        form: &[(&str, &str)],
    ) -> TestResponse {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        let mut request = self.request(Method::POST, path);
        if let Some((id, secret)) = credentials {
            request = request.header("authorization", &encode_basic_credentials(id, secret));
        }
        let body = body.extend_pairs(form).finish();
        request
            .body("application/x-www-form-urlencoded", body)
            .await
    }

    /// Authorizes a client that the user has to consent to.
    pub async fn authorize(&self, client_id: &str, params: &[(&str, &str)]) -> Grant {
        let verifier = random(64);
        let challenge = generate_code_challenge(&verifier);
        let mut query = vec![
            ("client_id", client_id),
            ("response_type", "code"),
            ("state", "mcp-state"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        query.extend_from_slice(params);
        let url = Url::parse_with_params(&format!("{}/oauth2/authorize", self.base_url), query);
        let request = self.get(url.unwrap().as_str()).headers(&self.headers);
        let base = Url::parse(&self.base_url).unwrap();
        let page = base.join(request.await.location()).unwrap();
        assert_eq!(page.path(), "/consent", "{page}");
        let body = json!({ "accept": true, "oauth_query": page.query() });
        let consent = self.api("oauth2Consent", body).await;
        Grant {
            callback: Url::parse(text(&consent, "url")).unwrap(),
            verifier,
        }
    }
}

/// An authorization code with its verifier.
pub struct Grant {
    pub callback: Url,
    pub verifier: String,
}

impl Grant {
    /// A parameter of the redirect to the client.
    pub fn param(&self, name: &str) -> String {
        let mut pairs = self.callback.query_pairs();
        let value = pairs.find(|(key, _)| key == name);
        value
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    }
}
