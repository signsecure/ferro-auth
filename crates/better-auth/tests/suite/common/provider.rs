//! A local server that stands in for the providers, and signed tokens.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{
    EndSessionUrlInput, GetUserInfoInput, OAuth2Tokens, OAuthAccountKeyContext,
    OAuthRefreshContext, ProviderAuthUrlInput, ProviderUserInfo, ProviderValidateCodeInput,
    SocialProvider,
};
use better_auth_oauth2::{
    self as oauth2, Jwk, JwtHeader, ProviderOptions, SigningKeyMaterial, generate_jwk_keypair,
    sign_jws,
};
use better_auth_social_providers::providers::{GitHub, GitHubOptions, Google, GoogleOptions};
use better_auth_social_providers::{ProviderBridge, ProviderEndpoints};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use url::Url;

use super::Calls;

/// A request the server received.
#[derive(Debug, Clone)]
pub struct Recorded {
    /// The path without the prefix of the server, such as `/token`.
    pub path: String,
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
    let grant = url::form_urlencoded::parse(&body).find(|(name, _)| name == "grant_type");
    let with_grant = grant.map(|(_, grant)| format!("{path}#{grant}"));
    let response = {
        let responses = shared.responses.lock().unwrap();
        with_grant
            .and_then(|path| responses.get(&path))
            .or_else(|| responses.get(&with_query))
            .or_else(|| responses.get(path))
            .cloned()
    };
    shared.requests.lock().unwrap().push(Recorded {
        path: path.to_owned(),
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

    pub fn endpoints(&self) -> ProviderEndpoints {
        ProviderEndpoints::with_base_url(&self.url)
    }

    /// Answers a path with JSON. The path may have a query, or name a grant
    /// type like `/token#refresh_token`.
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

    /// The refresh tokens that were used.
    pub fn refreshed_with(&self) -> Vec<String> {
        let forms = self.requests().into_iter().map(|it| it.form());
        forms
            .filter_map(|mut form| form.remove("refresh_token"))
            .collect()
    }

    /// Issues tokens for a Google user with this address.
    pub fn sign_in_as(&self, email: &str) {
        self.sign_in_with(json!({ "email": email }));
    }

    /// Issues tokens for a Google user with these claims.
    pub fn sign_in_with(&self, claims: Value) {
        self.issue(json!({}), google_claims(claims));
    }

    /// Issues these tokens, with an ID token of these claims.
    pub fn issue(&self, tokens: Value, claims: Value) {
        let mut response = json!({
            "access_token": "test",
            "refresh_token": "test",
            "id_token": SigningKey::shared().sign(claims),
        });
        merge(&mut response, tokens);
        self.reply("/token", response);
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

fn merge(target: &mut Value, source: Value) {
    let Value::Object(source) = source else {
        panic!("not an object")
    };
    target.as_object_mut().unwrap().extend(source);
}

/// The claims of an ID token of Google.
pub fn google_claims(claims: Value) -> Value {
    let mut all = json!({
        "email_verified": true,
        "name": "First Last",
        "picture": "https://lh3.googleusercontent.com/a-/AOh14GjQ4Z7Vw",
        "sub": "1234567890",
        "aud": "test",
        "azp": "test",
        "iss": "https://accounts.google.com",
        "given_name": "First",
        "family_name": "Last",
    });
    merge(&mut all, claims);
    all
}

pub fn credentials() -> ProviderOptions {
    ProviderOptions {
        client_id: Some("test".into()),
        client_secret: Some("test".into()),
        ..Default::default()
    }
}

/// Google, with tokens from the server.
pub fn google(
    server: &MockServer,
    change: impl FnOnce(&mut GoogleOptions),
) -> Arc<dyn SocialProvider> {
    let mut options = GoogleOptions::from(credentials());
    options.endpoints = ProviderEndpoints {
        authorization: None,
        ..server.endpoints()
    };
    change(&mut options);
    Arc::new(ProviderBridge::built_in(Arc::new(Google::new(options))))
}

/// GitHub, with tokens and profiles from the server.
pub fn github(
    server: &MockServer,
    change: impl FnOnce(&mut GitHubOptions),
) -> Arc<dyn SocialProvider> {
    let mut options = GitHubOptions::from(credentials());
    options.endpoints = ProviderEndpoints {
        authorization: None,
        ..server.endpoints()
    };
    change(&mut options);
    Arc::new(ProviderBridge::built_in(Arc::new(GitHub::new(options))))
}

/// Replaces the profile of a provider, and records the tokens it is asked with.
pub fn with_profile(
    options: &mut ProviderOptions,
    profile: Option<Value>,
) -> Calls<oauth2::OAuth2Tokens> {
    let calls = Calls::new();
    let recorded = calls.clone();
    options.get_user_info = Some(Arc::new(move |tokens| {
        recorded.push(tokens);
        let profile = profile.clone().map(|profile| oauth2::ProviderUserInfo {
            user: serde_json::from_value(profile["user"].clone()).unwrap(),
            data: profile["data"].clone(),
        });
        Box::pin(async move { Ok(profile) })
    }));
    calls
}

/// Makes a provider accept any ID token, or none, and records them.
pub fn with_id_tokens(
    options: &mut ProviderOptions,
    accept: bool,
) -> Calls<(String, Option<String>)> {
    let calls = Calls::new();
    let recorded = calls.clone();
    options.verify_id_token = Some(Arc::new(move |token, nonce| {
        recorded.push((token.to_owned(), nonce.map(str::to_owned)));
        Box::pin(async move { Ok(accept) })
    }));
    calls
}

/// A provider that differs from another one.
pub struct Altered {
    pub provider: Arc<dyn SocialProvider>,
    pub id: Option<&'static str>,
    pub subject: Option<&'static str>,
    pub signs_up_nobody: bool,
    pub requires_nonce: bool,
    pub allows_idp_initiated: bool,
    pub issuer: Option<&'static str>,
    /// Where the provider ends its session.
    pub logout: Option<&'static str>,
    pub authorizations: Calls<ProviderAuthUrlInput>,
}

impl Altered {
    pub fn new(provider: Arc<dyn SocialProvider>) -> Self {
        Self {
            provider,
            id: None,
            subject: None,
            signs_up_nobody: false,
            requires_nonce: false,
            allows_idp_initiated: false,
            issuer: None,
            logout: None,
            authorizations: Calls::new(),
        }
    }
}

#[async_trait]
impl SocialProvider for Altered {
    fn id(&self) -> &str {
        self.id.unwrap_or(self.provider.id())
    }

    fn name(&self) -> &str {
        self.provider.name()
    }

    fn issuer(&self) -> Option<&str> {
        self.issuer.or(self.provider.issuer())
    }

    fn requires_id_token_nonce(&self) -> bool {
        self.requires_nonce
    }

    fn allow_idp_initiated(&self) -> bool {
        self.allows_idp_initiated
    }

    fn disable_implicit_sign_up(&self) -> bool {
        self.provider.disable_implicit_sign_up()
    }

    fn disable_sign_up(&self) -> bool {
        self.signs_up_nobody || self.provider.disable_sign_up()
    }

    fn supports_id_token_sign_in(&self) -> bool {
        self.provider.supports_id_token_sign_in()
    }

    fn supports_token_refresh(&self) -> bool {
        self.provider.supports_token_refresh()
    }

    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        self.authorizations.push(input.clone());
        self.provider.create_authorization_url(input).await
    }

    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        self.provider.validate_authorization_code(input).await
    }

    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        self.provider.get_user_info(input).await
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        match self.subject {
            Some(subject) => Ok(subject.to_owned()),
            None => self.provider.account_subject(context).await,
        }
    }

    async fn get_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<ProviderUserInfo>> {
        self.provider.get_user_info_from_id_token(id_token).await
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
        context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        self.provider
            .verify_id_token(id_token, nonce, context)
            .await
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        context: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens> {
        self.provider
            .refresh_access_token(refresh_token, context)
            .await
    }

    /// Like the generic OAuth plugin.
    async fn create_end_session_url(&self, input: EndSessionUrlInput) -> Result<Option<Url>> {
        let Some(logout) = self.logout else {
            return Ok(None);
        };
        let mut url = Url::parse(logout).unwrap();
        if let Some(id_token) = &input.id_token {
            url.query_pairs_mut().append_pair("id_token_hint", id_token);
        }
        if let Some(back) = &input.post_logout_redirect_uri {
            let mut query = url.query_pairs_mut();
            query.append_pair("post_logout_redirect_uri", back);
            query.append_pair("client_id", "test");
            if let Some(state) = &input.state {
                query.append_pair("state", state);
            }
        }
        Ok(Some(url))
    }
}
