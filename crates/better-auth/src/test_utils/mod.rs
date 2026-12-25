//! Instances to test against.
//!
//! [`get_test_instance`] creates one with an in-memory SQLite database, a fast
//! password hash, support for bearer tokens, and a user to sign in with:
//!
//! ```
//! use better_auth::test_utils::get_test_instance;
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let test = get_test_instance(Default::default()).await;
//! let headers = test.sign_in_with_test_user().await.headers;
//! let session = test.get("/get-session").headers(&headers).await.json();
//! assert_eq!(session["user"]["email"], "test@test.com");
//! # });
//! ```
//!
//! These functions panic when the setup fails.

mod bearer;

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;

use better_auth_adapters::SqliteAdapter;
use better_auth_core::db::adapter::DbAdapter;
use better_auth_core::env::{Env, LogLevel, Logger, LoggerOptions};
use better_auth_core::error::Result;
use better_auth_core::types::{
    AsyncCallback, AuthResponse, BaseUrlConfig, BetterAuthOptions, PasswordOptions,
    PasswordVerification, SocialProvider,
};
use better_auth_crypto::cookies::{
    CookieAttributes, parse_set_cookie_header, set_cookie_to_header, set_request_cookie,
};
use better_auth_crypto::{hash_test_password, verify_test_password};
use better_auth_oauth2::ProviderOptions;
use better_auth_social_providers::{SocialProvidersConfig, create_social_providers};
use better_auth_utils::url::get_base_url;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};
use url::Url;

pub use bearer::Bearer;

use crate::api::{ApiInput, ApiOutput};
use crate::{BetterAuth, BetterAuthBuilder};

/// The secret of test instances.
pub const TEST_SECRET: &str = "better-auth-secret-that-is-long-enough-for-validation-test";

/// Where a test instance keeps its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TestDatabase {
    /// In a migrated SQLite database in memory.
    #[default]
    Sqlite,
    /// Where the options say. Without a database there, sessions only live in
    /// cookies.
    FromOptions,
}

/// A user to sign up.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct TestUser {
    pub email: String,
    pub password: String,
    pub name: String,
}

impl Default for TestUser {
    fn default() -> Self {
        Self {
            email: "test@test.com".into(),
            password: "test123456".into(),
            name: "test user".into(),
        }
    }
}

/// How to set up a test instance, apart from its options.
#[derive(Debug, Clone, Default)]
pub struct TestConfig {
    /// The port of the default base URL. Defaults to 3000.
    pub port: Option<u16>,
    /// Does not sign up a user.
    pub disable_test_user: bool,
    /// The user to sign up.
    pub test_user: TestUser,
    /// Where data is kept.
    pub database: TestDatabase,
    /// The environment variables. Defaults to `NODE_ENV=test`.
    pub env: Option<Env>,
}

/// Uses a hash that is fast, but not safe.
pub fn test_password() -> PasswordOptions {
    PasswordOptions {
        hash: Some(AsyncCallback::from_async(|password: String| async move {
            Ok(hash_test_password(&password))
        })),
        verify: Some(AsyncCallback::from_async(
            |it: PasswordVerification| async move { Ok(verify_test_password(&it.hash, &it.password)) },
        )),
    }
}

/// GitHub and Google with the client id and secret `test`.
pub async fn test_social_providers() -> Vec<Arc<dyn SocialProvider>> {
    let options = || ProviderOptions {
        client_id: Some("test".into()),
        client_secret: Some("test".into()),
        ..Default::default()
    };
    let config = SocialProvidersConfig {
        github: Some(
            better_auth_social_providers::providers::GitHubOptions::from(options()).into(),
        ),
        google: Some(
            better_auth_social_providers::providers::GoogleOptions::from(options()).into(),
        ),
        ..Default::default()
    };
    create_social_providers(config)
        .await
        .expect("the providers are valid")
}

/// Fills in what the options leave out, the way every test instance does.
pub async fn with_test_defaults(options: BetterAuthOptions, port: u16) -> BetterAuthOptions {
    let mut options = options;
    options
        .base_url
        .get_or_insert_with(|| format!("http://localhost:{port}").into());
    options.secret.get_or_insert_with(|| TEST_SECRET.into());
    if options.social_providers.is_empty() {
        options.social_providers = test_social_providers().await;
    }
    options.email_and_password.enabled.get_or_insert(true);
    let password = &mut options.email_and_password.password;
    if password.hash.is_none() && password.verify.is_none() {
        *password = test_password();
    }
    options.rate_limit.enabled.get_or_insert(false);
    options.logger.get_or_insert_with(|| {
        Logger::new(LoggerOptions {
            level: Some(LogLevel::Debug),
            ..Default::default()
        })
    });
    options.plugins.insert(0, Arc::new(Bearer::default()));
    options
}

/// Creates an instance with the defaults for tests.
pub async fn get_test_instance(options: BetterAuthOptions) -> TestInstance {
    get_test_instance_with(options, TestConfig::default()).await
}

/// Creates an instance with a configuration.
pub async fn get_test_instance_with(
    options: BetterAuthOptions,
    config: TestConfig,
) -> TestInstance {
    let port = config.port.unwrap_or(3000);
    let options = Box::pin(with_test_defaults(options, port)).await;
    let env = config
        .env
        .unwrap_or_else(|| Env::from_vars([("NODE_ENV", "test")]));
    let base_path = options.base_path.clone();
    let base_path = base_path.filter(|path| !path.is_empty());
    let base_path = base_path.unwrap_or_else(|| "/api/auth".into());
    let localhost = format!("http://localhost:{port}");
    let base_url = match &options.base_url {
        Some(BaseUrlConfig::Static(url)) if !url.is_empty() => url,
        _ => &localhost,
    };
    let base_url = get_base_url(Some(base_url), Some(&base_path), None, false, false);
    let base_url = base_url
        .expect("the base URL is valid")
        .unwrap_or(localhost);

    let mut builder = BetterAuthBuilder::new(options.clone()).env(env);
    let mut sqlite = None;
    if config.database == TestDatabase::Sqlite && options.database.is_none() {
        let database = SqliteAdapter::in_memory().expect("SQLite opens a database in memory");
        let migrated = Box::pin(database.migrate(&options)).await;
        migrated.expect("the database is migrated");
        builder = builder.sqlite(database.clone());
        sqlite = Some(database);
    }
    let auth = builder.build();
    let instance = TestInstance {
        auth,
        test_user: config.test_user,
        base_url,
        sqlite,
        has_test_user: !config.disable_test_user,
    };
    if instance.has_test_user {
        Box::pin(instance.create_test_user()).await;
    }
    instance
}

/// A host the instance accepts, when its base URL depends on the request.
fn allowed_host(options: &BetterAuthOptions) -> Option<String> {
    let Some(BaseUrlConfig::Dynamic(config)) = &options.base_url else {
        return None;
    };
    let mut hosts = config.allowed_hosts.iter();
    let exact = hosts.find(|host| !host.contains(['*', '?']));
    let host = exact.or(config.allowed_hosts.first())?;
    let host = host
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = host.split(['/', '#']).next()?;
    Some(host.replace('*', "test").replace('?', "x"))
}

/// An instance to test. See [`get_test_instance`].
#[derive(Clone)]
pub struct TestInstance {
    /// The instance.
    pub auth: BetterAuth,
    /// The user that was signed up.
    pub test_user: TestUser,
    /// The base URL requests are sent to, with the base path.
    pub base_url: String,
    /// The database, unless the options bring their own.
    pub sqlite: Option<SqliteAdapter>,
    has_test_user: bool,
}

impl std::fmt::Debug for TestInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestInstance")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// Someone who signed in.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// Headers with the session cookie.
    pub headers: HeaderMap,
    /// The body of the response.
    pub body: Value,
}

impl SignedIn {
    /// The session token.
    pub fn token(&self) -> &str {
        self.body["token"]
            .as_str()
            .expect("the response has a token")
    }

    /// The user.
    pub fn user(&self) -> &Value {
        &self.body["user"]
    }

    /// The id of the user.
    pub fn user_id(&self) -> &str {
        self.body["user"]["id"]
            .as_str()
            .expect("the user has an id")
    }

    /// Sends another cookie as well.
    pub fn set_cookie(&mut self, name: &str, value: &str) {
        set_request_cookie(&mut self.headers, name, value);
    }
}

impl TestInstance {
    async fn create_test_user(&self) {
        let user = &self.test_user;
        let mut input = ApiInput::new().body(json!({
            "email": user.email,
            "password": user.password,
            "name": user.name,
        }));
        if let Some(host) = allowed_host(self.auth.options()) {
            let host = HeaderValue::try_from(host).expect("the host is valid");
            input.headers.insert(HOST, host);
        }
        let created = self.auth.api().call("signUpEmail", input).await;
        created.expect("the test user signs up");
    }

    /// The database, without the hooks of the instance.
    pub async fn db(&self) -> Arc<dyn DbAdapter> {
        let context = self.auth.context().await.expect("the options are valid");
        context.adapter.clone()
    }

    /// Starts a request to a path below the base URL, or to a full URL.
    pub fn request(&self, method: Method, path: &str) -> TestRequest<'_> {
        let is_absolute = path.starts_with("http://") || path.starts_with("https://");
        let url = if is_absolute {
            path.to_owned()
        } else {
            format!("{}{path}", self.base_url)
        };
        TestRequest {
            auth: &self.auth,
            method,
            url: Url::parse(&url).expect("the URL is valid"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    /// Starts a `GET` request.
    pub fn get(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::GET, path)
    }

    /// Starts a `POST` request with a JSON body.
    pub fn post(&self, path: &str, body: Value) -> TestRequest<'_> {
        self.request(Method::POST, path).json(&body)
    }

    /// Calls an endpoint directly.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint does.
    pub async fn call(&self, name: &str, input: ApiInput) -> Result<ApiOutput> {
        Box::pin(self.auth.api().call(name, input)).await
    }

    /// Signs the test user in.
    pub async fn sign_in_with_test_user(&self) -> SignedIn {
        assert!(self.has_test_user, "Test user is disabled");
        let user = &self.test_user;
        self.sign_in_with_user(&user.email, &user.password).await
    }

    /// Signs a user in with an email address and a password.
    pub async fn sign_in_with_user(&self, email: &str, password: &str) -> SignedIn {
        let body = json!({ "email": email, "password": password });
        let mut request = self.post("/sign-in/email", body);
        if let Some(host) = allowed_host(self.auth.options()) {
            request = request.header("host", &host);
        }
        let response = request.await;
        assert!(response.is_ok(), "Failed to sign in: {}", response.text());
        let mut headers = HeaderMap::new();
        session_setter(&mut headers, &response);
        SignedIn {
            headers,
            body: response.json(),
        }
    }
}

/// Copies the session cookie of a response to the headers of the next request.
pub fn session_setter(headers: &mut HeaderMap, response: &TestResponse) {
    let cookies = response.cookies();
    let mut cookies = cookies.iter();
    if let Some((name, cookie)) = cookies.find(|(name, _)| name.ends_with("session_token")) {
        headers.remove(http::header::COOKIE);
        set_request_cookie(headers, name, &cookie.value);
    }
}

/// Copies every cookie of a response to the headers of the next request.
pub fn cookie_setter(headers: &mut HeaderMap, response: &TestResponse) {
    set_cookie_to_header(headers, response.headers());
}

/// A request to a test instance. Await it to send it.
#[must_use = "a request is sent when it is awaited"]
#[derive(Debug)]
pub struct TestRequest<'a> {
    auth: &'a BetterAuth,
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Bytes,
}

impl TestRequest<'_> {
    /// Adds a query parameter.
    pub fn query(mut self, name: &str, value: &str) -> Self {
        self.url.query_pairs_mut().append_pair(name, value);
        self
    }

    /// Sets a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        let name = HeaderName::try_from(name).expect("the header name is valid");
        let value = HeaderValue::try_from(value).expect("the header value is valid");
        self.headers.insert(name, value);
        self
    }

    /// Sets headers, such as those of [`SignedIn`].
    pub fn headers(mut self, headers: &HeaderMap) -> Self {
        for name in headers.keys() {
            self.headers.remove(name);
            for value in headers.get_all(name) {
                self.headers.append(name.clone(), value.clone());
            }
        }
        self
    }

    /// Authenticates with a session token.
    pub fn bearer(self, token: &str) -> Self {
        self.header("authorization", &format!("Bearer {token}"))
    }

    /// Sends JSON.
    pub fn json(self, body: &Value) -> Self {
        self.body("application/json", body.to_string())
    }

    /// Sends a body of any type.
    pub fn body(mut self, media_type: &str, body: impl Into<Bytes>) -> Self {
        let media_type = HeaderValue::try_from(media_type).expect("the media type is valid");
        self.headers.insert(CONTENT_TYPE, media_type);
        self.body = body.into();
        self
    }

    /// The request itself.
    pub fn build(self) -> Request<Bytes> {
        let mut request = Request::new(self.body);
        *request.method_mut() = self.method;
        *request.uri_mut() = self.url.as_str().parse().expect("the URL is valid");
        *request.headers_mut() = self.headers;
        request
    }
}

impl<'a> IntoFuture for TestRequest<'a> {
    type Output = TestResponse;
    type IntoFuture = Pin<Box<dyn Future<Output = TestResponse> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        let auth = self.auth;
        let request = self.build();
        Box::pin(async move { TestResponse(auth.handler(request).await) })
    }
}

/// The response to a [`TestRequest`].
#[derive(Debug, Clone)]
pub struct TestResponse(pub AuthResponse);

impl TestResponse {
    /// The status code.
    pub fn status(&self) -> u16 {
        self.0.status().as_u16()
    }

    /// Whether the status is one of success.
    pub fn is_ok(&self) -> bool {
        self.0.status().is_success()
    }

    /// Whether the status is 302.
    pub fn is_redirect(&self) -> bool {
        self.0.status() == StatusCode::FOUND
    }

    /// Every header.
    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }

    /// The first header with this name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.0.headers().get(name)?.to_str().ok()
    }

    /// Where a redirect goes. Empty without one.
    pub fn location(&self) -> &str {
        self.header("location").unwrap_or_default()
    }

    /// The `Set-Cookie` headers, joined.
    pub fn set_cookie(&self) -> String {
        let values = self.0.headers().get_all(SET_COOKIE).iter();
        let values: Vec<_> = values.filter_map(|value| value.to_str().ok()).collect();
        values.join(", ")
    }

    /// The cookies the response sets. The last one of a name counts.
    pub fn cookies(&self) -> IndexMap<String, CookieAttributes> {
        parse_set_cookie_header(&self.set_cookie())
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.0.body()).into_owned()
    }

    /// The body, null when it is empty or not JSON.
    pub fn json(&self) -> Value {
        serde_json::from_slice(self.0.body()).unwrap_or_default()
    }

    /// The error code in the body. Empty without one.
    pub fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}
