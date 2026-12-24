//! An application with a database, a browser, and providers on a local server.

use std::sync::Arc;

use better_auth_adapters::{InternalAdapterImpl, MemoryDb};
use better_auth_core::context::{
    AuthEndpointContext, RequestStateStore, run_with_endpoint_context, run_with_request_state,
};
use better_auth_core::db::adapter::{DbAdapter, FindManyArgs, Where};
use better_auth_core::db::{DbRecord, from_record};
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_core::types::{
    Account, AccountLinkingOptions, AccountOptions, AuthContext, BaseUrlConfig, BetterAuthOptions,
    DatabaseOption, InternalAdapter, SessionWithUser, SocialProvider, TrustedProviders, User,
    UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::cookies::{apply_set_cookies, parse_set_cookie_header, sign_cookie_value};
use better_auth_crypto::sign_jwt;
use better_auth_social_providers::providers::GoogleOptions;
use better_auth_social_providers::{SocialProvidersConfig, create_social_providers};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use super::common::{Logs, MockServer};
use super::routes;

pub const SESSION_COOKIE: &str = "better-auth.session_token";

/// The cookies of one browser.
#[derive(Default)]
pub struct Browser(HeaderMap);

#[derive(Debug)]
pub struct Response {
    pub status: StatusCode,
    /// The target of a redirect, or empty.
    pub location: String,
    pub body: Value,
    /// The session the response starts, as its cookie cache would hold it.
    pub session: Option<SessionWithUser>,
    pub set_cookie: String,
}

impl Response {
    /// The `state` parameter of the authorization URL.
    pub fn state(&self) -> String {
        let url = url::Url::parse(self.body["url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(key, _)| key == "state");
        state.unwrap().1.into_owned()
    }

    pub fn has_session_cookie(&self) -> bool {
        let cookies = parse_set_cookie_header(&self.set_cookie);
        cookies.contains_key(SESSION_COOKIE)
    }

    #[track_caller]
    pub fn assert_redirects_to(&self, part: &str) {
        assert_eq!(self.status, StatusCode::FOUND, "{self:?}");
        assert!(self.location.contains(part), "{}", self.location);
    }

    #[track_caller]
    pub fn assert_succeeded(&self) {
        assert_eq!(self.status, StatusCode::FOUND, "{self:?}");
        assert!(!self.location.contains("error"), "{}", self.location);
    }
}

pub struct App {
    pub context: Arc<AuthContext>,
    pub server: MockServer,
    pub logs: Logs,
}

/// Options with account linking for trusted providers.
pub fn trusting(providers: &[&str]) -> AccountOptions {
    linking(AccountLinkingOptions {
        enabled: Some(true),
        trusted_providers: Some(TrustedProviders::Static(
            providers.iter().map(|id| (*id).to_owned()).collect(),
        )),
        ..Default::default()
    })
}

pub fn linking(account_linking: AccountLinkingOptions) -> AccountOptions {
    AccountOptions {
        account_linking,
        ..Default::default()
    }
}

pub fn google(server: &MockServer) -> GoogleOptions {
    GoogleOptions {
        endpoints: server.endpoints(),
        ..GoogleOptions::new("test", "test")
    }
}

pub fn only_google(options: GoogleOptions) -> SocialProvidersConfig {
    SocialProvidersConfig {
        google: Some(options.into()),
        ..Default::default()
    }
}

impl App {
    /// An application with Google sign-in and an in-memory database.
    pub async fn with_google(options: BetterAuthOptions) -> Self {
        let server = MockServer::start().await;
        let config = only_google(google(&server));
        Self::new(server, config, options).await
    }

    pub async fn new(
        server: MockServer,
        config: SocialProvidersConfig,
        options: BetterAuthOptions,
    ) -> Self {
        Self::with_database(server, config, options, |options| {
            MemoryDb::default().adapter(options).unwrap()
        })
        .await
    }

    pub async fn with_database(
        server: MockServer,
        config: SocialProvidersConfig,
        options: BetterAuthOptions,
        database: impl FnOnce(Arc<BetterAuthOptions>) -> Arc<dyn DbAdapter>,
    ) -> Self {
        let providers = create_social_providers(config).await.unwrap();
        Self::with_providers(server, providers, options, database)
    }

    pub fn with_providers(
        server: MockServer,
        providers: Vec<Arc<dyn SocialProvider>>,
        mut options: BetterAuthOptions,
        database: impl FnOnce(Arc<BetterAuthOptions>) -> Arc<dyn DbAdapter>,
    ) -> Self {
        let logs = Logs::default();
        options.logger = Some(logs.logger());
        options.base_url = Some(BaseUrlConfig::Static("http://localhost:3000".into()));
        options.social_providers = providers;
        let adapter = database(Arc::new(options.clone()));
        options.database = Some(DatabaseOption::Adapter(adapter.clone()));
        let options = Arc::new(options);
        let mut context = AuthContext::new(options, adapter.clone()).unwrap();
        context.base_url = "http://localhost:3000/api/auth".into();
        let internal = InternalAdapterImpl::new(adapter, context.options.clone());
        context.internal_adapter = Some(Arc::new(internal));
        Self {
            context: Arc::new(context),
            server,
            logs,
        }
    }

    pub fn adapter(&self) -> &Arc<dyn InternalAdapter> {
        self.context.require_internal_adapter().unwrap()
    }

    /// A user with an unverified email, as sign-up with a password creates it.
    pub async fn sign_up(&self, email: &str, name: &str) -> User {
        self.create_user(email, name, false).await
    }

    pub async fn create_user(&self, email: &str, name: &str, email_verified: bool) -> User {
        let source = UserProvisioningSource {
            method: ValidateUserInfoMethod::EmailPassword,
            oauth: None,
            sso: None,
        };
        let user = record! {
            "email" => email,
            "name" => name,
            "emailVerified" => email_verified,
        };
        self.adapter().create_user(user, source).await.unwrap()
    }

    /// A browser with a session of the user.
    pub async fn browser_of(&self, user: &User) -> Browser {
        let session = self.adapter().create_session(&user.id, Default::default());
        let token = session.await.unwrap().token;
        let secret = self.context.secret.0.as_str().into();
        let value = sign_cookie_value(&token, &secret).unwrap();
        let mut browser = Browser::default();
        let cookie = format!("{SESSION_COOKIE}={value}");
        apply_set_cookies(&mut browser.0, [cookie.as_str()]);
        browser
    }

    pub async fn user(&self, id: &str) -> User {
        self.adapter().find_user_by_id(id).await.unwrap().unwrap()
    }

    pub async fn user_by_email(&self, email: &str) -> Option<User> {
        let found = self.adapter().find_user_by_email(email, false).await;
        found.unwrap().map(|found| found.user)
    }

    pub async fn account(&self, user_id: &str, provider_id: &str) -> Option<Account> {
        let accounts = self.adapter().find_accounts(user_id).await.unwrap();
        let mut accounts = accounts.into_iter();
        accounts.find(|account| account.provider_id == provider_id)
    }

    /// A row as the database holds it.
    pub async fn row(&self, model: &str, field: &str, value: &str) -> Option<DbRecord> {
        let args = FindManyArgs::new(model, [Where::eq(field, value)]);
        self.context.adapter.find_many(args).await.unwrap().pop()
    }

    pub async fn count(&self, model: &str) -> usize {
        let args = FindManyArgs::new(model, []);
        self.context.adapter.find_many(args).await.unwrap().len()
    }

    /// Runs an endpoint the way the router does.
    pub async fn call<F>(
        &self,
        browser: &mut Browser,
        prepare: impl FnOnce(&mut AuthEndpointContext),
        endpoint: impl FnOnce(Arc<AuthEndpointContext>) -> F,
    ) -> Response
    where
        F: Future<Output = Result<Value>>,
    {
        let mut ctx = AuthEndpointContext::new(self.context.clone());
        ctx.headers = browser.0.clone();
        prepare(&mut ctx);
        let ctx = Arc::new(ctx);
        let state = Arc::new(RequestStateStore::new());
        let run = run_with_request_state(state, Box::pin(endpoint(ctx.clone())));
        let result = run_with_endpoint_context(ctx.clone(), run).await;

        let cookies = ctx.response_headers();
        let cookies: Vec<_> = cookies.get_all("set-cookie").iter().collect();
        let cookies: Vec<_> = cookies.iter().map(|it| it.to_str().unwrap()).collect();
        apply_set_cookies(&mut browser.0, cookies.iter().copied());
        let (status, location, body) = match result {
            Ok(body) => (StatusCode::OK, String::new(), body),
            Err(error) => {
                let error = error.as_api_error().expect("an unexpected error");
                let location = error.headers.get("location");
                let location = location.map_or("", |url| url.to_str().unwrap());
                let body = json!({ "message": error.message(), "code": error.code() });
                (error.status, location.to_owned(), body)
            }
        };
        Response {
            status,
            location,
            body,
            session: ctx.new_session(),
            set_cookie: cookies.join(", "),
        }
    }

    pub async fn sign_in_social(&self, browser: &mut Browser, body: Value) -> Response {
        self.call(browser, |ctx| ctx.body = body, routes::sign_in_social)
            .await
    }

    pub async fn link_social(&self, browser: &mut Browser, body: Value) -> Response {
        self.call(browser, |ctx| ctx.body = body, routes::link_social)
            .await
    }

    pub async fn callback(&self, browser: &mut Browser, provider: &str, state: &str) -> Response {
        let query = [("state", state), ("code", "test_code")];
        let query = query.map(|(key, value)| (key.to_owned(), value.into()));
        let prepare = |ctx: &mut AuthEndpointContext| {
            ctx.params.insert("id".into(), provider.into());
            ctx.query = query.into();
        };
        self.call(browser, prepare, routes::callback).await
    }

    /// Signs in through the redirect to the provider and back.
    pub async fn sign_in(&self, browser: &mut Browser, provider: &str) -> Response {
        let body = json!({
            "provider": provider,
            "callbackURL": "/dashboard",
            "newUserCallbackURL": "/welcome",
        });
        let started = self.sign_in_social(browser, body).await;
        assert_eq!(started.status, StatusCode::OK, "{started:?}");
        self.callback(browser, provider, &started.state()).await
    }

    /// Links an account through the redirect to the provider and back.
    pub async fn link(&self, browser: &mut Browser, provider: &str) -> Response {
        let body = json!({ "provider": provider, "callbackURL": "/settings" });
        let started = self.link_social(browser, body).await;
        assert_eq!(started.status, StatusCode::OK, "{started:?}");
        assert_eq!(started.body["redirect"], true);
        self.callback(browser, provider, &started.state()).await
    }

    /// Lets the token endpoint return an ID token with this Google profile.
    pub fn google_returns(&self, profile: Value) {
        self.server.reply(
            "/token",
            json!({
                "access_token": "test_access_token",
                "refresh_token": "test_refresh_token",
                "id_token": google_token(profile),
            }),
        );
    }
}

/// An ID token with a Google profile. Callbacks trust it because it comes
/// from the token endpoint.
pub fn google_token(profile: Value) -> String {
    let mut claims = json!({ "aud": "test", "iss": "https://accounts.google.com" });
    let profile = profile.as_object().unwrap().clone();
    claims.as_object_mut().unwrap().extend(profile);
    sign_jwt(&claims, "test-secret", 3600).unwrap()
}

pub fn profile(sub: &str, email: &str, email_verified: bool) -> Value {
    json!({
        "sub": sub,
        "email": email,
        "email_verified": email_verified,
        "name": "Test User",
        "picture": "https://example.com/photo.jpg",
    })
}

/// A user of a row.
pub fn to_user(row: DbRecord) -> User {
    from_record(row).unwrap()
}
