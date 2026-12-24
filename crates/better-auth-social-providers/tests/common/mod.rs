//! A local server that stands in for the providers, and signed tokens.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::body::{Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::types::{AuthContext, BetterAuthOptions};
use better_auth_oauth2::{
    Jwk, JwtHeader, OAuthProvider, ProviderIdTokenDescriptor, ProviderOptions, SigningKeyMaterial,
    generate_jwk_keypair, sign_jws, verify_provider_id_token,
};
use better_auth_social_providers::ProviderEndpoints;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};

/// A request the server received.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: Method,
    /// The path without the prefix of the server, such as `/token`.
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }

    /// The fields of a URL-encoded body.
    pub fn form(&self) -> BTreeMap<String, String> {
        url::form_urlencoded::parse(&self.body)
            .into_owned()
            .collect()
    }
}

#[derive(Default)]
struct Shared {
    responses: Mutex<HashMap<String, (StatusCode, Bytes)>>,
    requests: Mutex<Vec<Recorded>>,
}

/// Records requests and answers them with the responses set up before. Other
/// paths are not found.
pub struct MockServer {
    /// Differs between tests, because fetched keys are cached by URL.
    pub url: String,
    shared: Arc<Shared>,
}

async fn answer(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let path = path[1..].find('/').map_or("", |at| &path[at + 1..]);
    let query = parts.uri.query().unwrap_or_default();
    let with_query = format!("{path}?{query}");
    let body = to_bytes(body, usize::MAX).await.unwrap();
    let response = {
        let responses = shared.responses.lock().unwrap();
        responses
            .get(&with_query)
            .or_else(|| responses.get(path))
            .cloned()
    };
    shared.requests.lock().unwrap().push(Recorded {
        method: parts.method,
        path: path.to_owned(),
        query: url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect(),
        headers: parts.headers,
        body,
    });
    match response {
        Some((status, body)) => {
            (status, [("content-type", "application/json")], body).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

impl MockServer {
    pub async fn start() -> Self {
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        let shared = Arc::new(Shared::default());
        let app = Router::new().fallback(answer).with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let number = STARTED.fetch_add(1, Ordering::Relaxed);
        Self {
            url: format!("http://{address}/test-{number}"),
            shared,
        }
    }

    /// A server whose token endpoint issues an access token.
    pub async fn issuing(access_token: &str) -> Self {
        let server = Self::start().await;
        server.reply(
            "/token",
            json!({
                "access_token": access_token,
                "refresh_token": "refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600,
            }),
        );
        server
    }

    pub fn endpoints(&self) -> ProviderEndpoints {
        ProviderEndpoints::with_base_url(&self.url)
    }

    /// Answers a path, with or without a query, with JSON.
    pub fn reply(&self, path: &str, body: Value) {
        self.reply_with(path, 200, body.to_string());
    }

    pub fn reply_with(&self, path: &str, status: u16, body: impl Into<Bytes>) {
        let status = StatusCode::from_u16(status).unwrap();
        let mut responses = self.shared.responses.lock().unwrap();
        responses.insert(path.to_owned(), (status, body.into()));
    }

    /// Publishes keys at the JWKS endpoint.
    pub fn publish(&self, keys: &[Jwk]) {
        self.reply("/jwks", json!({ "keys": keys }));
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.shared.requests.lock().unwrap().clone()
    }

    pub fn paths(&self) -> Vec<String> {
        self.requests().into_iter().map(|it| it.path).collect()
    }

    /// The only request received so far.
    #[track_caller]
    pub fn request(&self) -> Recorded {
        let mut requests = self.requests();
        assert_eq!(requests.len(), 1, "unexpected requests: {requests:?}");
        requests.remove(0)
    }
}

/// A key pair that signs ID tokens.
pub struct SigningKey {
    private: Jwk,
    /// The published half, with `kid`, `alg`, and `use`.
    pub public: Jwk,
}

impl SigningKey {
    pub fn generate(alg: &str, kid: &str) -> Self {
        let (private, mut public) = generate_jwk_keypair(alg).unwrap();
        public.kid = Some(kid.into());
        public.alg = Some(alg.into());
        public.use_ = Some("sig".into());
        Self { private, public }
    }

    /// The RSA key most tests share, since generating one takes long.
    pub fn shared() -> &'static Self {
        static KEY: LazyLock<SigningKey> =
            LazyLock::new(|| SigningKey::generate("RS256", "test-key"));
        &KEY
    }

    /// Signs claims, issued now for one hour.
    pub fn sign(&self, claims: Value) -> String {
        self.sign_with_kid(self.public.kid.clone(), claims)
    }

    pub fn sign_with_kid(&self, kid: Option<String>, claims: Value) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut payload = json!({ "iat": now, "exp": now + 3600 });
        let payload = payload.as_object_mut().unwrap();
        payload.extend(claims.as_object().unwrap().clone());
        let header = JwtHeader {
            alg: self.public.alg.clone(),
            kid,
            ..Default::default()
        };
        sign_jws(&header, payload, SigningKeyMaterial::Jwk(&self.private)).unwrap()
    }
}

/// A token without a signature, enough wherever only the claims are read.
pub fn unsecured_jwt(claims: &Value) -> String {
    let encode = |part: &Value| URL_SAFE_NO_PAD.encode(part.to_string());
    format!("{}.{}.", encode(&json!({ "alg": "none" })), encode(claims))
}

pub fn credentials(client_id: &str, client_secret: &str) -> ProviderOptions {
    ProviderOptions {
        client_id: Some(client_id.into()),
        client_secret: Some(client_secret.into()),
        ..Default::default()
    }
}

pub fn descriptor(provider: &dyn OAuthProvider) -> ProviderIdTokenDescriptor {
    ProviderIdTokenDescriptor {
        id: provider.id().into(),
        id_token: provider.id_token_config().cloned(),
        options: provider.options().cloned().unwrap_or_default(),
    }
}

pub async fn verifies(provider: &dyn OAuthProvider, token: &str, nonce: Option<&str>) -> bool {
    verify_provider_id_token(&descriptor(provider), token, nonce).await
}

/// The messages a logger received.
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<(LogLevel, String)>>>);

impl Logs {
    pub fn logger(&self) -> Logger {
        let logs = self.0.clone();
        Logger::new(LoggerOptions {
            log: Some(Arc::new(move |level, message, _| {
                logs.lock().unwrap().push((level, message.to_owned()));
            })),
            ..Default::default()
        })
    }

    pub fn all(&self) -> Vec<String> {
        let logs = self.0.lock().unwrap();
        logs.iter().map(|(_, message)| message.clone()).collect()
    }

    pub fn errors(&self) -> Vec<String> {
        let logs = self.0.lock().unwrap();
        let errors = logs.iter().filter(|(level, _)| *level == LogLevel::Error);
        errors.map(|(_, message)| message.clone()).collect()
    }
}

/// Runs a future as part of a request, and returns the errors it logged.
pub async fn logged<F: Future>(future: F) -> (F::Output, Vec<String>) {
    let logs = Logs::default();
    let options = Arc::new(BetterAuthOptions {
        logger: Some(logs.logger()),
        ..Default::default()
    });
    let adapter = better_auth_adapters::MemoryDb::default();
    let adapter = adapter.adapter(options.clone()).unwrap();
    let context = Arc::new(AuthContext::new(options, adapter).unwrap());
    let context = Arc::new(AuthEndpointContext::new(context));
    let output = run_with_endpoint_context(context, future).await;
    (output, logs.errors())
}
