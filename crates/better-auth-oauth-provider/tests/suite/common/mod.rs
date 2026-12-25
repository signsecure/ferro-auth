//! What the tests share: an authorization server with a signed-in user.

pub mod http;
pub mod keys;
pub mod relying_party;
pub mod setup;
pub mod storage;

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use ::http::{HeaderMap, HeaderValue};
use better_auth::api::ApiInput;
use better_auth::test_utils::{
    SignedIn, TEST_SECRET, TestConfig, TestInstance, TestResponse, cookie_setter,
    get_test_instance, get_test_instance_with,
};
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{CreateArgs, FindManyArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::error::Error;
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Plugin};
use better_auth_crypto::{Alphabet, generate_random_string, make_signature};
use better_auth_oauth_provider::types::{Claims, ClientPrivilegesInput, OAuthOptions};
use better_auth_oauth_provider::utils::params::SearchParams;
use better_auth_oauth_provider::{OAuthProviderPlugin, oauth_provider};
use better_auth_oauth2::{
    encode_basic_credentials, generate_code_challenge, verify_jws_with_raw_jwks,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::Utc;
use serde_json::{Value, json};
use url::Url;

pub use setup::{Logs, extending, plugin_error};
use storage::Watch;

/// The origin of the test server.
pub const ORIGIN: &str = "http://localhost:3000";
/// The base URL of the test server, which is also its issuer.
pub const ISSUER: &str = "http://localhost:3000/api/auth";
/// The redirect URI of most clients.
pub const CALLBACK: &str = "http://localhost:5000/api/auth/callback/test";

/// Options with only the required pages.
pub fn options() -> OAuthOptions {
    OAuthOptions {
        login_page: "/login".into(),
        consent_page: "/consent".into(),
        ..Default::default()
    }
}

/// Strings, owned.
pub fn strings<S: AsRef<str>>(values: &[S]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.as_ref().to_owned())
        .collect()
}

/// The provider and the JWT plugin.
pub fn plugins(options: OAuthOptions) -> Vec<Arc<dyn Plugin>> {
    vec![provider(options), Arc::new(JwtPlugin::default())]
}

/// The provider and a JWT plugin that issues for this issuer.
pub fn plugins_for(options: OAuthOptions, issuer: &str) -> Vec<Arc<dyn Plugin>> {
    let jwt = JwtPlugin {
        issuer: Some(issuer.into()),
        ..Default::default()
    };
    vec![provider(options), Arc::new(jwt)]
}

/// The provider plugin.
pub fn provider(options: OAuthOptions) -> Arc<OAuthProviderPlugin> {
    Arc::new(oauth_provider(options).expect("the options are valid"))
}

/// A failed direct call.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub status: u16,
    pub body: Value,
    pub headers: Box<HeaderMap>,
}

impl Failure {
    pub fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }

    pub fn description(&self) -> &str {
        self.body["error_description"].as_str().unwrap_or_default()
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Api(error) => Self {
                status: error.status_code(),
                headers: Box::new((*error.headers).clone()),
                body: error.body.clone().unwrap_or_default(),
            },
            error => Self {
                status: 0,
                body: json!({ "message": error.to_string() }),
                headers: Box::default(),
            },
        }
    }
}

/// Where a redirect goes.
#[derive(Clone, PartialEq)]
pub struct Location(pub String);

impl fmt::Debug for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Location {
    pub fn url(&self) -> Url {
        let origin = Url::parse(ORIGIN).unwrap();
        origin.join(&self.0).expect("the location is a URL")
    }

    /// The origin and the path.
    pub fn base(&self) -> String {
        let mut url = self.url();
        url.set_query(None);
        url.set_fragment(None);
        url.to_string()
    }

    pub fn path(&self) -> String {
        self.url().path().to_owned()
    }

    pub fn param(&self, name: &str) -> Option<String> {
        self.params(name).into_iter().next()
    }

    pub fn params(&self, name: &str) -> Vec<String> {
        let url = self.url();
        let pairs = url.query_pairs().filter(|(key, _)| key == name);
        pairs.map(|(_, value)| value.into_owned()).collect()
    }

    /// The query without the question mark.
    pub fn query(&self) -> String {
        self.url().query().unwrap_or_default().to_owned()
    }

    pub fn has(&self, text: &str) -> bool {
        self.0.contains(text)
    }

    pub fn error(&self) -> Option<String> {
        self.param("error")
    }

    pub fn code(&self) -> String {
        let code = self.param("code");
        code.unwrap_or_else(|| panic!("no code in {self:?}"))
    }
}

/// An authorization server with a signed-in user.
pub struct Server {
    pub instance: TestInstance,
    pub user: SignedIn,
}

impl Deref for Server {
    type Target = TestInstance;

    fn deref(&self) -> &TestInstance {
        &self.instance
    }
}

impl Server {
    /// A server with the provider and the JWT plugin.
    pub async fn new(options: OAuthOptions) -> Self {
        Self::with_plugins(plugins(options)).await
    }

    pub async fn with_plugins(plugins: Vec<Arc<dyn Plugin>>) -> Self {
        Self::with(BetterAuthOptions {
            plugins,
            ..Default::default()
        })
        .await
    }

    /// A server at the usual origin, unless the options have another one.
    pub async fn with(mut options: BetterAuthOptions) -> Self {
        options.base_url.get_or_insert_with(|| ORIGIN.into());
        let mut instance = Box::pin(get_test_instance(options)).await;
        if instance.base_url.ends_with('/') {
            instance.base_url.pop();
        }
        let user = instance.sign_in_with_test_user().await;
        Self { instance, user }
    }

    /// A server without any user.
    pub async fn without_user(options: BetterAuthOptions) -> Self {
        let config = TestConfig {
            disable_test_user: true,
            ..Default::default()
        };
        let instance = Box::pin(get_test_instance_with(options, config)).await;
        let user = SignedIn {
            headers: HeaderMap::new(),
            body: Value::Null,
        };
        Self { instance, user }
    }

    /// Signs in with the test user again.
    pub async fn sign_in(&self) -> SignedIn {
        self.sign_in_with_test_user().await
    }

    /// A server whose database is watched.
    pub async fn watched(options: OAuthOptions) -> (Self, Watch) {
        Self::watched_with(plugins(options)).await
    }

    pub async fn watched_with(plugins: Vec<Arc<dyn Plugin>>) -> (Self, Watch) {
        let watch = Watch::default();
        let mut options = BetterAuthOptions {
            plugins,
            ..Default::default()
        };
        options.database = Some(watch.sqlite(&options).await);
        (Self::with(options).await, watch)
    }

    /// Links a client to a resource.
    pub async fn link(&self, client: &Value, resource: &str) {
        let link = json!({
            "clientId": client["client_id"],
            "resourceId": resource,
            "createdAt": Utc::now(),
        });
        self.insert("oauthClientResource", link).await;
    }

    /// Whether the session of the user still exists.
    pub async fn has_session(&self) -> bool {
        let input = ApiInput::new().headers(self.headers());
        !self.api("getSession", input).await.unwrap().is_null()
    }

    /// What a client learns about a token.
    pub async fn introspect(&self, client: &Value, token: &str) -> TestResponse {
        let form = [("token", token), ("token_type_hint", "access_token")];
        self.form_as(client, "/oauth2/introspect", &form).await
    }

    /// Asks for the claims of the user.
    pub async fn userinfo(&self, token: &str) -> TestResponse {
        self.get("/oauth2/userinfo").bearer(token).await
    }

    /// The claims of a JWT the server signed.
    pub async fn verified(&self, token: &str) -> Value {
        let keys = self.api("getJwks", ApiInput::new()).await.unwrap();
        let keys = serde_json::from_value(keys).unwrap();
        verify_jws_with_raw_jwks(token, &keys, &Default::default())
            .expect("the signature is valid");
        claims(token)
    }

    /// Refreshes tokens as a client.
    pub async fn refresh(
        &self,
        client: &Value,
        token: &str,
        extra: &[(&str, &str)],
    ) -> TestResponse {
        let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
        form.extend_from_slice(extra);
        self.token_as(client, &form).await
    }

    pub fn headers(&self) -> HeaderMap {
        self.user.headers.clone()
    }

    pub fn user_id(&self) -> String {
        self.user.user_id().to_owned()
    }

    pub fn secret(&self) -> String {
        TEST_SECRET.to_owned()
    }

    /// Calls an endpoint directly.
    pub async fn api(&self, name: &str, input: ApiInput) -> Result<Value, Failure> {
        let output = self.instance.call(name, input).await?;
        Ok(output.json().clone())
    }

    /// Calls an endpoint directly as the user.
    pub async fn as_user(&self, name: &str, body: Value) -> Result<Value, Failure> {
        self.api(name, ApiInput::new().body(body).headers(self.headers()))
            .await
    }

    /// Calls an endpoint directly as another user.
    pub async fn call_as(
        &self,
        headers: &HeaderMap,
        name: &str,
        body: Value,
    ) -> Result<Value, Failure> {
        self.api(name, ApiInput::new().body(body).headers(headers.clone()))
            .await
    }

    /// The headers of a new user.
    pub async fn sign_up(&self, email: &str) -> HeaderMap {
        let body = json!({ "email": email, "password": "test123456", "name": email });
        let response = self.post("/sign-up/email", body).await;
        assert_ok(&response);
        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &response);
        headers
    }

    /// Creates a client the way a server does.
    pub async fn admin_client(&self, body: Value) -> Value {
        let created = self.as_user("adminCreateOAuthClient", body).await;
        created.expect("the client is created")
    }

    /// A native client with the usual redirect URI.
    pub async fn client(&self, skip_consent: bool) -> Value {
        self.admin_client(json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "skip_consent": skip_consent,
        }))
        .await
    }

    /// Where the authorization endpoint sends someone.
    pub async fn authorize_with(&self, headers: &HeaderMap, params: &Params) -> Location {
        let path = format!("/oauth2/authorize?{}", params.0);
        let response = self.get(&path).headers(headers).await;
        let location = response.location().to_owned();
        assert!(!location.is_empty(), "{response:?}");
        Location(location)
    }

    /// Where the authorization endpoint sends the user.
    pub async fn authorize(&self, params: &Params) -> Location {
        self.authorize_with(&self.user.headers, params).await
    }

    /// Where the authorization endpoint sends someone without a session.
    pub async fn authorize_anonymous(&self, params: &Params) -> Location {
        self.authorize_with(&HeaderMap::new(), params).await
    }

    /// Accepts or denies the consent a page was opened for.
    pub async fn consent(&self, page: &Location, mut body: Value) -> Result<Value, Failure> {
        body["oauth_query"] = page.query().into();
        self.as_user("oauth2Consent", body).await
    }

    /// Posts a form.
    pub async fn form(&self, path: &str, form: &[(&str, &str)]) -> TestResponse {
        self.form_with(path, &HeaderMap::new(), form).await
    }

    pub async fn form_with(
        &self,
        path: &str,
        headers: &HeaderMap,
        form: &[(&str, &str)],
    ) -> TestResponse {
        self.request(::http::Method::POST, path)
            .headers(headers)
            .body("application/x-www-form-urlencoded", form_body(form))
            .await
    }

    /// Sends a token request.
    pub async fn token(&self, form: &[(&str, &str)]) -> TestResponse {
        self.form("/oauth2/token", form).await
    }

    /// Runs the authorization code flow for a client that skips consent.
    pub async fn code_for(&self, client: &Value, scope: &str, extra: &[(&str, &str)]) -> Grant {
        let (verifier, challenge) = pkce();
        let mut params = Params::new(client, scope, "123").set("code_challenge", &challenge);
        for (name, value) in extra {
            params = params.add(name, value);
        }
        let mut location = self.authorize(&params).await;
        if location.path() == "/consent" {
            let accepted = self.consent(&location, json!({ "accept": true })).await;
            location = Location(text(&accepted.unwrap(), "url").to_owned());
        }
        Grant {
            code: location.code(),
            verifier,
        }
    }

    /// Posts a form as a client, which authenticates the way it registered.
    pub async fn form_as(&self, client: &Value, path: &str, form: &[(&str, &str)]) -> TestResponse {
        let id = text(client, "client_id");
        let secret = client["client_secret"].as_str();
        let mut form = form.to_vec();
        let mut headers = HeaderMap::new();
        match (text(client, "token_endpoint_auth_method"), secret) {
            ("client_secret_basic" | "", Some(secret)) => {
                headers.insert(::http::header::AUTHORIZATION, basic(id, secret));
            }
            (_, secret) => {
                form.push(("client_id", id));
                form.extend(secret.map(|secret| ("client_secret", secret)));
            }
        }
        self.form_with(path, &headers, &form).await
    }

    /// Sends a token request as a client.
    pub async fn token_as(&self, client: &Value, form: &[(&str, &str)]) -> TestResponse {
        self.form_as(client, "/oauth2/token", form).await
    }

    /// Redeems a code as a client.
    pub async fn redeem(
        &self,
        client: &Value,
        grant: &Grant,
        extra: &[(&str, &str)],
    ) -> TestResponse {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", grant.code.as_str()),
            ("code_verifier", grant.verifier.as_str()),
            ("redirect_uri", CALLBACK),
        ];
        form.extend_from_slice(extra);
        self.token_as(client, &form).await
    }

    /// The tokens of a client that skips consent.
    pub async fn tokens(&self, client: &Value, scope: &str, extra: &[(&str, &str)]) -> Value {
        let resources: Vec<_> = extra
            .iter()
            .copied()
            .filter(|(name, _)| *name == "resource")
            .collect();
        let grant = self.code_for(client, scope, extra).await;
        let response = self.redeem(client, &grant, &resources).await;
        assert!(response.is_ok(), "{}", response.text());
        response.json()
    }

    /// Every record of a model.
    pub async fn records(&self, model: &str) -> Vec<Value> {
        let args = FindManyArgs {
            model: model.into(),
            ..Default::default()
        };
        let records = self.db().await.find_many(args).await.unwrap();
        records.into_iter().map(to_json).collect()
    }

    /// Stores a record directly.
    pub async fn insert(&self, model: &str, data: Value) -> Value {
        let args = CreateArgs {
            model: model.into(),
            data: to_record(data),
            ..Default::default()
        };
        to_json(self.db().await.create(args).await.unwrap())
    }

    /// Changes the records with these values.
    pub async fn update(&self, model: &str, matching: &[(&str, &str)], update: Value) {
        let args = UpdateArgs::new(model, conditions(matching), to_record(update));
        let updated = self.db().await.update_many(args).await.unwrap();
        assert_ne!(updated, 0, "no {model} matches {matching:?}");
    }

    /// The first record with these values.
    pub async fn record(&self, model: &str, matching: &[(&str, &str)]) -> Option<Value> {
        let args = FindOneArgs {
            model: model.into(),
            where_clause: conditions(matching),
            ..Default::default()
        };
        self.db().await.find_one(args).await.unwrap().map(to_json)
    }
}

/// An authorization code with its verifier.
#[derive(Debug, Clone)]
pub struct Grant {
    pub code: String,
    pub verifier: String,
}

/// Equality conditions.
pub fn conditions(matching: &[(&str, &str)]) -> Vec<Where> {
    let conditions = matching.iter();
    conditions
        .map(|(field, value)| Where::eq(*field, *value))
        .collect()
}

fn to_record(value: Value) -> DbRecord {
    serde_json::from_value(value).expect("the value is an object")
}

fn to_json(record: DbRecord) -> Value {
    serde_json::to_value(record).expect("a record is JSON")
}

/// The header of `client_secret_basic`.
pub fn basic(id: &str, secret: &str) -> HeaderValue {
    HeaderValue::from_str(&encode_basic_credentials(id, secret)).unwrap()
}

/// Random URL-safe text.
pub fn random(length: usize) -> String {
    generate_random_string(length, Alphabet::UrlSafe).unwrap()
}

/// A verifier and its S256 challenge.
pub fn pkce() -> (String, String) {
    let verifier = random(64);
    let challenge = generate_code_challenge(&verifier);
    (verifier, challenge)
}

/// The parameters of an authorization request.
#[derive(Debug, Clone, Default)]
pub struct Params(pub SearchParams);

impl Params {
    /// A request of a client with the usual redirect URI and a fresh challenge.
    pub fn new(client: &Value, scope: &str, state: &str) -> Self {
        Self::default()
            .set("client_id", text(client, "client_id"))
            .set("redirect_uri", CALLBACK)
            .set("response_type", "code")
            .set("scope", scope)
            .set("state", state)
            .set("code_challenge", &pkce().1)
            .set("code_challenge_method", "S256")
    }

    pub fn set(mut self, name: &str, value: &str) -> Self {
        self.0.set(name, value);
        self
    }

    pub fn add(mut self, name: &str, value: &str) -> Self {
        self.0.append(name, value);
        self
    }

    pub fn without(mut self, name: &str) -> Self {
        self.0.delete(name);
        self
    }
}

/// Changes a signed query and signs it again with the secret of the server.
pub fn resign(query: &str, change: impl FnOnce(&mut SearchParams)) -> String {
    let mut params = SearchParams::parse(query);
    params.delete("sig");
    change(&mut params);
    let signature = make_signature(&params.sorted().to_string(), TEST_SECRET.as_bytes());
    params.set("sig", signature);
    params.to_string()
}

/// The text at a key, empty when there is none.
pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// A form body.
pub fn form_body(form: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish()
}

/// Percent-encodes the way `encodeURIComponent` does, for URLs.
pub fn encoded(value: &str) -> String {
    value.replace(':', "%3A").replace('/', "%2F")
}

/// The claims of a JWT, without verification.
pub fn claims(token: &str) -> Value {
    use base64::Engine;
    let payload = token.split('.').nth(1).expect("a JWT has a payload");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("the payload is base64url");
    serde_json::from_slice(&payload).expect("the payload is JSON")
}

/// Serves an auth instance over HTTP at a free port.
pub async fn http_server(plugins: Vec<Arc<dyn Plugin>>, options: BetterAuthOptions) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = Server::with(BetterAuthOptions {
        base_url: Some(origin.as_str().into()),
        plugins,
        ..options
    })
    .await;
    let router = better_auth::integrations::axum::better_auth_router(server.auth.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    server
}

/// Request headers.
pub fn headers(headers: &[(&'static str, &str)]) -> HeaderMap {
    let headers = headers.iter();
    headers
        .map(|(name, value)| {
            let name = ::http::HeaderName::from_static(name);
            (name, HeaderValue::from_str(value).unwrap())
        })
        .collect()
}

/// The `Authorization` header of a client.
pub fn basic_headers(client: &Value) -> HeaderMap {
    let credentials = basic(text(client, "client_id"), text(client, "client_secret"));
    headers(&[("authorization", credentials.to_str().unwrap())])
}

/// Checks the error of a response and returns its description.
#[track_caller]
pub fn assert_error(response: &TestResponse, status: u16, error: &str) -> String {
    let body = response.json();
    let actual = (response.status(), text(&body, "error"));
    assert_eq!(actual, (status, error), "{body}");
    text(&body, "error_description").to_owned()
}

/// The JSON of a successful response.
#[track_caller]
pub fn assert_ok(response: &TestResponse) -> Value {
    let status = response.status();
    assert!(response.is_ok(), "{status} {}", response.text());
    response.json()
}

/// A JSON object as claims.
pub fn object(value: Value) -> Claims {
    serde_json::from_value(value).expect("the value is an object")
}

/// Lets every user manage clients.
pub fn everyone() -> Option<AsyncCallback<ClientPrivilegesInput, Option<bool>>> {
    Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) }))
}
