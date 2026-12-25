#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_crypto::cookies::parse_cookies;
use better_auth_oauth2::{
    Jwk, Jwks, JwtHeader, JwtPayload, SigningKeyMaterial, generate_jwk_keypair, sign_jws,
};
use chrono::Utc;
use http::HeaderMap;
use http::header::COOKIE;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use url::Url;

/// Spawns an axum router on an ephemeral localhost port and returns its base URL (`http://127.0.0.1:<port>`).
pub async fn spawn_mock_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let url = format!("http://127.0.0.1:{}", addr.port());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, handle)
}

/// Drops the session cookie while keeping all other cookies (such as OAuth state).
pub fn strip_session_cookie(headers: &HeaderMap, prefix: &str) -> HeaderMap {
    let mut out = headers.clone();
    let cookie_str = headers
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let kept: Vec<&str> = cookie_str
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with(prefix))
        .collect();
    out.remove(COOKIE);
    if !kept.is_empty() {
        out.insert(
            COOKIE,
            kept.join("; ").parse().expect("valid cookie header"),
        );
    }
    out
}

/// Gets a cookie value from a request `HeaderMap`.
pub fn get_request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    parse_cookies(raw).get(name).cloned()
}

/// Applies all `Set-Cookie` headers from a `TestResponse` into `headers`.
pub fn apply_response_cookies(headers: &mut HeaderMap, response: &TestResponse) {
    cookie_setter(headers, response);
}

/// Generates an RS256 JWK keypair with a fixed `kid`.
pub fn generate_rs256_keypair(kid: &str) -> (Jwk, Jwk) {
    let (mut priv_jwk, mut pub_jwk) =
        generate_jwk_keypair("RS256").expect("generate RS256 keypair");
    priv_jwk.kid = Some(kid.to_owned());
    priv_jwk.alg = Some("RS256".to_owned());
    priv_jwk.use_ = Some("sig".to_owned());
    pub_jwk.kid = Some(kid.to_owned());
    pub_jwk.alg = Some("RS256".to_owned());
    pub_jwk.use_ = Some("sig".to_owned());
    (priv_jwk, pub_jwk)
}

/// Signs an RS256 JWT with the given `private_jwk` and claims.
pub fn sign_rs256_jwt(private_jwk: &Jwk, claims: Map<String, Value>) -> String {
    let header = JwtHeader {
        alg: Some("RS256".to_owned()),
        typ: Some("JWT".to_owned()),
        kid: private_jwk.kid.clone(),
        ..Default::default()
    };
    sign_jws(&header, &claims, SigningKeyMaterial::Jwk(private_jwk)).expect("sign RS256 JWT")
}

/// Shared state for a real local OIDC / OAuth2 mock provider server.
#[derive(Clone)]
pub struct MockOidcState {
    pub issuer: String,
    pub private_jwk: Jwk,
    pub public_jwk: Jwk,
    pub userinfo: Arc<Mutex<Value>>,
    pub id_token_claims: Arc<Mutex<Map<String, Value>>>,
    pub captured_token_requests: Arc<Mutex<Vec<CapturedTokenRequest>>>,
    pub captured_discovery_headers: Arc<Mutex<Vec<HashMap<String, String>>>>,
    pub captured_jwks_headers: Arc<Mutex<Vec<HashMap<String, String>>>>,
    pub issued_nonces: Arc<Mutex<HashMap<String, String>>>,
    pub issued_redirect_uris: Arc<Mutex<HashMap<String, String>>>,
    pub include_id_token: Arc<Mutex<bool>>,
    pub include_expires_in: Arc<Mutex<Option<i64>>>,
    pub include_end_session: Arc<Mutex<bool>>,
    pub omit_nonce_in_id_token: Arc<Mutex<bool>>,
    pub override_nonce_in_id_token: Arc<Mutex<Option<String>>>,
    pub fail_discovery_count: Arc<Mutex<usize>>,
    pub authorization_response_iss_parameter_supported: Arc<Mutex<bool>>,
    pub authorize_iss_override: Arc<Mutex<Option<Option<String>>>>,
    pub corrupt_id_token_signature: Arc<Mutex<bool>>,
    pub userinfo_calls: Arc<AtomicUsize>,
    pub client_id: String,
}

#[derive(Debug, Clone)]
pub struct CapturedTokenRequest {
    pub headers: HashMap<String, String>,
    pub form: HashMap<String, String>,
}

pub struct MockOidcServer {
    pub base_url: String,
    pub state: MockOidcState,
    pub _handle: tokio::task::JoinHandle<()>,
}

impl MockOidcServer {
    pub async fn start(client_id: &str) -> Self {
        let (private_jwk, public_jwk) = generate_rs256_keypair("mock-oidc-key-1");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind oidc port");
        let addr = listener.local_addr().expect("oidc local addr");
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        let state = MockOidcState {
            issuer: base_url.clone(),
            private_jwk,
            public_jwk,
            userinfo: Arc::new(Mutex::new(json!({
                "sub": "mock-oidc-sub-1",
                "email": "oidc-user@example.com",
                "name": "OIDC Test User",
                "picture": "https://example.com/avatar.png",
                "email_verified": true,
            }))),
            id_token_claims: Arc::new(Mutex::new(Map::new())),
            captured_token_requests: Arc::new(Mutex::new(Vec::new())),
            captured_discovery_headers: Arc::new(Mutex::new(Vec::new())),
            captured_jwks_headers: Arc::new(Mutex::new(Vec::new())),
            issued_nonces: Arc::new(Mutex::new(HashMap::new())),
            issued_redirect_uris: Arc::new(Mutex::new(HashMap::new())),
            include_id_token: Arc::new(Mutex::new(true)),
            include_expires_in: Arc::new(Mutex::new(Some(3600))),
            include_end_session: Arc::new(Mutex::new(true)),
            omit_nonce_in_id_token: Arc::new(Mutex::new(false)),
            override_nonce_in_id_token: Arc::new(Mutex::new(None)),
            fail_discovery_count: Arc::new(Mutex::new(0)),
            authorization_response_iss_parameter_supported: Arc::new(Mutex::new(false)),
            authorize_iss_override: Arc::new(Mutex::new(None)),
            corrupt_id_token_signature: Arc::new(Mutex::new(false)),
            userinfo_calls: Arc::new(AtomicUsize::new(0)),
            client_id: client_id.to_owned(),
        };

        let router = Router::new()
            .route("/.well-known/openid-configuration", get(oidc_discovery))
            .route("/jwks", get(oidc_jwks))
            .route("/authorize", get(oidc_authorize))
            .route("/token", post(oidc_token))
            .route("/userinfo", get(oidc_userinfo))
            .route("/logout", get(|| async { "logged out" }))
            .with_state(state.clone());

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            base_url,
            state,
            _handle: handle,
        }
    }

    pub fn discovery_url(&self) -> String {
        format!("{}/.well-known/openid-configuration", self.base_url)
    }

    pub fn jwks_url(&self) -> String {
        format!("{}/jwks", self.base_url)
    }

    pub fn authorize_url(&self) -> String {
        format!("{}/authorize", self.base_url)
    }

    pub fn token_url(&self) -> String {
        format!("{}/token", self.base_url)
    }

    pub fn userinfo_url(&self) -> String {
        format!("{}/userinfo", self.base_url)
    }

    pub fn sign_id_token(&self, extra_claims: Map<String, Value>) -> String {
        let now = Utc::now().timestamp();
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), json!(self.state.issuer));
        claims.insert("aud".to_owned(), json!(self.state.client_id));
        claims.insert("iat".to_owned(), json!(now));
        claims.insert("exp".to_owned(), json!(now + 3600));
        for (k, v) in extra_claims {
            claims.insert(k, v);
        }
        sign_rs256_jwt(&self.state.private_jwk, claims)
    }
}

async fn oidc_discovery(State(state): State<MockOidcState>, headers: AxumHeaderMap) -> Response {
    {
        let mut map = HashMap::new();
        for (k, v) in &headers {
            if let Ok(s) = v.to_str() {
                map.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        state.captured_discovery_headers.lock().unwrap().push(map);
    }
    {
        let mut fail_count = state.fail_discovery_count.lock().unwrap();
        if *fail_count > 0 {
            *fail_count -= 1;
            return (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable").into_response();
        }
    }
    let mut doc = json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "userinfo_endpoint": format!("{}/userinfo", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    });
    if *state.include_end_session.lock().unwrap() {
        doc["end_session_endpoint"] = json!(format!("{}/logout", state.issuer));
    }
    if *state
        .authorization_response_iss_parameter_supported
        .lock()
        .unwrap()
    {
        doc["authorization_response_iss_parameter_supported"] = json!(true);
    }
    (StatusCode::OK, axum::Json(doc)).into_response()
}

async fn oidc_jwks(
    State(state): State<MockOidcState>,
    headers: AxumHeaderMap,
) -> impl IntoResponse {
    let mut map = HashMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    state.captured_jwks_headers.lock().unwrap().push(map);
    let jwks = Jwks {
        keys: vec![state.public_jwk.clone()],
    };
    (StatusCode::OK, axum::Json(jwks))
}

async fn oidc_authorize(
    State(state): State<MockOidcState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let redirect_uri = params
        .get("redirect_uri")
        .cloned()
        .unwrap_or_else(|| "http://localhost:3000/api/auth/callback/test".to_owned());
    let code = format!("code-{}", uuid::Uuid::new_v4());
    state
        .issued_redirect_uris
        .lock()
        .unwrap()
        .insert(code.clone(), redirect_uri.clone());
    if let Some(nonce) = params.get("nonce") {
        state
            .issued_nonces
            .lock()
            .unwrap()
            .insert(code.clone(), nonce.clone());
    }
    let mut url = Url::parse(&redirect_uri).expect("valid redirect_uri");
    url.query_pairs_mut().append_pair("code", &code);
    if let Some(st) = params.get("state") {
        url.query_pairs_mut().append_pair("state", st);
    }
    if let Some(iss_override) = state.authorize_iss_override.lock().unwrap().clone() {
        if let Some(iss_val) = iss_override {
            url.query_pairs_mut().append_pair("iss", &iss_val);
        }
    } else if *state
        .authorization_response_iss_parameter_supported
        .lock()
        .unwrap()
    {
        url.query_pairs_mut().append_pair("iss", &state.issuer);
    }
    Redirect::temporary(url.as_str()).into_response()
}

async fn oidc_token(
    State(state): State<MockOidcState>,
    headers: AxumHeaderMap,
    body: String,
) -> impl IntoResponse {
    let mut hdr_map = HashMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let code = form.get("code").cloned().unwrap_or_default();
    state
        .captured_token_requests
        .lock()
        .unwrap()
        .push(CapturedTokenRequest {
            headers: hdr_map,
            form: form.clone(),
        });

    // RFC 6749 §4.1.3: enforce exact redirect_uri equality between authorization and token exchange.
    if form.get("grant_type").map(String::as_str) != Some("refresh_token")
        && let Some(expected_redirect_uri) = state
            .issued_redirect_uris
            .lock()
            .unwrap()
            .get(&code)
            .cloned()
        && form.get("redirect_uri").map(String::as_str) != Some(expected_redirect_uri.as_str())
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "error": "invalid_grant",
                "error_description": format!(
                    "redirect_uri mismatch: expected {expected_redirect_uri}, got {:?}",
                    form.get("redirect_uri")
                )
            })),
        );
    }

    let mut resp = json!({
        "access_token": format!("access-token-{}", uuid::Uuid::new_v4()),
        "refresh_token": format!("refresh-token-{}", uuid::Uuid::new_v4()),
        "token_type": "Bearer",
        "scope": "openid profile email",
    });
    if let Some(exp) = *state.include_expires_in.lock().unwrap() {
        resp["expires_in"] = json!(exp);
    }

    if *state.include_id_token.lock().unwrap() {
        let userinfo = state.userinfo.lock().unwrap().clone();
        let extra = state.id_token_claims.lock().unwrap().clone();
        let now = Utc::now().timestamp();
        let mut claims: JwtPayload = Map::new();
        claims.insert("iss".to_owned(), json!(state.issuer));
        claims.insert("aud".to_owned(), json!(state.client_id));
        claims.insert("iat".to_owned(), json!(now));
        claims.insert("exp".to_owned(), json!(now + 3600));
        if let Some(sub) = userinfo.get("sub") {
            claims.insert("sub".to_owned(), sub.clone());
        }
        if let Some(email) = userinfo.get("email") {
            claims.insert("email".to_owned(), email.clone());
        }
        if let Some(name) = userinfo.get("name") {
            claims.insert("name".to_owned(), name.clone());
        }
        if let Some(ev) = userinfo.get("email_verified") {
            claims.insert("email_verified".to_owned(), ev.clone());
        }
        if !*state.omit_nonce_in_id_token.lock().unwrap() {
            if let Some(override_nonce) = state.override_nonce_in_id_token.lock().unwrap().clone() {
                claims.insert("nonce".to_owned(), json!(override_nonce));
            } else if let Some(nonce) = state.issued_nonces.lock().unwrap().get(&code).cloned() {
                claims.insert("nonce".to_owned(), json!(nonce));
            }
        }
        for (k, v) in extra {
            claims.insert(k, v);
        }
        let mut id_token = sign_rs256_jwt(&state.private_jwk, claims);
        if *state.corrupt_id_token_signature.lock().unwrap() {
            let mut parts: Vec<String> = id_token.split('.').map(str::to_owned).collect();
            if let Some(sig) = parts.last_mut() {
                *sig = "invalid-signature-tampered".to_owned();
            }
            id_token = parts.join(".");
        }
        resp["id_token"] = json!(id_token);
    }

    (StatusCode::OK, axum::Json(resp))
}

async fn oidc_userinfo(State(state): State<MockOidcState>) -> impl IntoResponse {
    state.userinfo_calls.fetch_add(1, Ordering::SeqCst);
    let info = state.userinfo.lock().unwrap().clone();
    (StatusCode::OK, axum::Json(info))
}
