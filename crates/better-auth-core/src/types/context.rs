//! The auth context: everything resolved from the options of an instance.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use futures::future::try_join_all;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::Value;

use super::secret::{resolve_secret, utf16_len};
use super::{
    AsyncCallback, AuthRequest, BetterAuthCookie, BetterAuthCookies, BetterAuthOptions, Callback,
    CookieCachePayload, CookieCacheStrategy, CookieOptions, CustomRateLimitRule, Extensions,
    GenerateIdParams, InternalAdapter, PasswordVerification, Plugin, RateLimitStorage,
    RateLimitStorageKind, RefreshCacheOption, SecretConfig, Session, SocialProvider,
    SourcedDatabaseHooks, StoreStateStrategy, TrustedOrigins, TrustedProviders, User,
};
use crate::context::AuthEndpointContext;
use crate::db::adapter::DbAdapter;
use crate::db::get_tables::get_auth_tables;
use crate::db::schema::BetterAuthDBSchema;
use crate::db::schema_check::{SchemaCheck, runtime_schema_check_for, schema_check_for};
use crate::db::{SecondaryStorage, redact_secondary_storage_errors};
use crate::env::{Env, Logger};
use crate::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use crate::utils::redact::redacted_debug;
use crate::utils::{generate_id, matches_origin_pattern, origin_of};

const DAY: i64 = 60 * 60 * 24;

/// A session and its user.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub struct SessionWithUser {
    pub session: Session,
    pub user: User,
}

/// A payload read from the cookie cache.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedCookieCache {
    /// The payload.
    pub payload: CookieCachePayload,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires_at: i64,
}

/// Signs and verifies session cookie cache values.
#[async_trait]
pub trait CookieCacheSigner: Send + Sync {
    /// Encodes a payload that expires in `expires_in` seconds.
    async fn sign(
        &self,
        context: &AuthEndpointContext,
        payload: &CookieCachePayload,
        expires_in: i64,
    ) -> Result<String>;

    /// Decodes a value, or returns `None` when it is invalid.
    async fn verify(
        &self,
        context: &AuthEndpointContext,
        token: &str,
    ) -> Result<Option<VerifiedCookieCache>>;
}

impl fmt::Debug for dyn CookieCacheSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieCacheSigner")
    }
}

/// OAuth settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthConfig {
    /// Skips comparing the state with its cookie. Dangerous in production.
    pub skip_state_cookie_check: bool,
    /// Where the state is stored.
    pub store_state_strategy: StoreStateStrategy,
}

/// Session settings.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Age in seconds after which a used session is extended.
    pub update_age: i64,
    /// Lifetime in seconds.
    pub expires_in: i64,
    /// Age in seconds up to which a session is fresh.
    pub fresh_age: i64,
    /// Replaces the default signing of the cookie cache.
    pub cookie_cache_signer: Option<Arc<dyn CookieCacheSigner>>,
    /// Refreshes the cookie cache when this many seconds are left. `None`
    /// disables it.
    pub cookie_refresh_update_age: Option<i64>,
}

/// Rate limit settings.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Whether requests are limited.
    pub enabled: bool,
    /// Window in seconds.
    pub window: u64,
    /// Requests per window.
    pub max: u64,
    /// Where counters are kept.
    pub storage: RateLimitStorageKind,
    /// Rules by path.
    pub custom_rules: IndexMap<String, CustomRateLimitRule>,
    /// Replaces `storage`.
    pub custom_storage: Option<Arc<dyn RateLimitStorage>>,
}

/// Password hashing and limits.
#[derive(Debug, Clone)]
pub struct PasswordContext {
    /// Hashes a password. Set by the auth crate unless configured.
    pub hash: Option<AsyncCallback<String, String>>,
    /// Checks a password. Set by the auth crate unless configured.
    pub verify: Option<AsyncCallback<PasswordVerification, bool>>,
    /// The minimum password length.
    pub min_password_length: usize,
    /// The maximum password length.
    pub max_password_length: usize,
}

impl PasswordContext {
    /// Checks the `password` in the body of a request against the credential
    /// account of a user. Endpoints call it before sensitive operations.
    ///
    /// # Errors
    ///
    /// Fails with `INVALID_PASSWORD` for a wrong or missing password, and just
    /// the same for a user without one, so that the response does not reveal
    /// which accounts have a password. Also fails when the password is too
    /// long, or when this context or the internal adapter is incomplete.
    pub async fn check_password(&self, user_id: &str, ctx: &AuthEndpointContext) -> Result<()> {
        let password = ctx
            .body
            .get("password")
            .and_then(Value::as_str)
            .filter(|password| !password.is_empty());
        if password.is_some_and(|password| utf16_len(password) > self.max_password_length) {
            ctx.context.logger.warn("Password is too long", &[]);
            return Err(bad_request(BASE_ERROR_CODES.PASSWORD_TOO_LONG));
        }
        let account = ctx
            .context
            .require_internal_adapter()?
            .find_credential_account(user_id)
            .await?;
        let Some(password) = password else {
            return Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD));
        };
        let hash = account
            .and_then(|account| account.password)
            .filter(|hash| !hash.is_empty());
        let Some(hash) = hash else {
            // Takes about as long as checking a password.
            let hash = self
                .hash
                .as_ref()
                .ok_or_else(|| Error::msg("The auth context has no password hash function."))?;
            hash(password.to_owned()).await?;
            return Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD));
        };
        let verify = self
            .verify
            .as_ref()
            .ok_or_else(|| Error::msg("The auth context has no password verify function."))?;
        let password = password.to_owned();
        if verify(PasswordVerification { hash, password }).await? {
            Ok(())
        } else {
            Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD))
        }
    }
}

fn bad_request(error: RawError) -> Error {
    ApiError::from(StatusCode::BAD_REQUEST, error).into()
}

/// A telemetry event.
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryEvent {
    /// The event type.
    pub event_type: String,
    /// The anonymous project id.
    pub anonymous_id: Option<String>,
    /// The event data.
    pub payload: Value,
}

/// Which requests skip the origin check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipOriginCheck {
    /// All or none of them. Skipping all disables CSRF protection.
    All(bool),
    /// Those whose path starts with one of these, such as SAML callbacks.
    Paths(Vec<String>),
}

/// Creates a cookie from its short name and attribute overrides.
pub type CreateAuthCookie =
    Callback<dyn Fn(&str, Option<&CookieOptions>) -> BetterAuthCookie + Send + Sync>;

/// Decides whether a URL is trusted. The flag allows relative paths.
pub type TrustedOriginMatcher = Callback<dyn Fn(&str, bool) -> bool + Send + Sync>;

/// Everything endpoints and plugins need, resolved from the options.
///
/// One context serves every request of an instance. What belongs to a single
/// request, such as its session, is part of the [`AuthEndpointContext`].
///
/// [`AuthContext::new`] fills in what the core can resolve by itself. Fields it
/// cannot provide, such as [`internal_adapter`](Self::internal_adapter), are
/// `None` until the auth crate sets them.
#[derive(Clone)]
pub struct AuthContext {
    /// The display name of the application.
    pub app_name: String,
    /// The base URL, including the base path. Empty until resolved when it
    /// depends on the request.
    pub base_url: String,
    /// The version of Better Auth.
    pub version: String,
    /// The options.
    pub options: Arc<BetterAuthOptions>,
    /// Trusted origins, including those that depend on the request.
    pub trusted_origins: Vec<String>,
    /// Providers trusted for account linking.
    pub trusted_providers: Vec<String>,
    /// Compares URLs with the trusted origins.
    pub trusted_origin_matcher: Option<TrustedOriginMatcher>,
    /// OAuth settings.
    pub oauth_config: OAuthConfig,
    /// The configured social providers.
    pub social_providers: Vec<Arc<dyn SocialProvider>>,
    /// The cookies of this instance.
    pub auth_cookies: BetterAuthCookies,
    /// Creates further cookies in the same style.
    pub create_auth_cookie: Option<CreateAuthCookie>,
    /// The logger.
    pub logger: Logger,
    /// Rate limit settings.
    pub rate_limit: RateLimitConfig,
    /// The database adapter.
    pub adapter: Arc<dyn DbAdapter>,
    /// Operations on the core models.
    pub internal_adapter: Option<Arc<dyn InternalAdapter>>,
    /// The check requests await before they use the database. Absent when it is
    /// disabled or the adapter has none.
    pub check_schema: Option<Arc<SchemaCheck>>,
    /// The same check, present even when it is disabled for requests.
    pub explicit_schema_check: Option<Arc<SchemaCheck>>,
    /// The current secret.
    pub secret: Secret,
    /// The versioned secrets, if configured.
    pub secret_config: Option<SecretConfig>,
    /// Session settings.
    pub session_config: SessionConfig,
    /// The secondary storage.
    pub secondary_storage: Option<Arc<dyn SecondaryStorage>>,
    /// Password hashing and limits.
    pub password: PasswordContext,
    /// The database tables.
    pub tables: BetterAuthDBSchema,
    /// Creates missing tables and columns.
    pub run_migrations: Option<AsyncCallback<()>>,
    /// Publishes a telemetry event.
    pub publish_telemetry: Option<AsyncCallback<TelemetryEvent>>,
    /// Which requests skip the origin check.
    pub skip_origin_check: SkipOriginCheck,
    /// Skips the CSRF check for every request.
    pub skip_csrf_check: bool,
    /// Values added by plugins, shared by all requests.
    pub extensions: Extensions,
}

redacted_debug!(AuthContext {
    app_name,
    base_url,
    version,
    options,
    trusted_origins,
    trusted_providers,
    trusted_origin_matcher,
    oauth_config,
    social_providers,
    auth_cookies,
    create_auth_cookie,
    logger,
    rate_limit,
    adapter,
    internal_adapter,
    check_schema => check_schema.is_some(),
    explicit_schema_check => explicit_schema_check.is_some(),
    secret,
    secret_config,
    session_config,
    secondary_storage,
    password,
    tables => tables.keys().collect::<Vec<_>>(),
    run_migrations,
    publish_telemetry,
    skip_origin_check,
    skip_csrf_check,
    extensions,
});

/// A secret that is hidden from debug output.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl AuthContext {
    /// Resolves the options that need nothing outside of this crate.
    ///
    /// The secret falls back to `BETTER_AUTH_SECRETS`, `BETTER_AUTH_SECRET`,
    /// and `AUTH_SECRET`. Without a database and secondary storage, sessions
    /// are kept in an encrypted cookie that refreshes itself.
    ///
    /// # Errors
    ///
    /// Fails when the options describe an invalid database schema, when the
    /// configured secrets are invalid, and when there is no secret in
    /// production.
    pub fn new(options: Arc<BetterAuthOptions>, adapter: Arc<dyn DbAdapter>) -> Result<Self> {
        Self::new_with_env(options, adapter, &Env::process())
    }

    /// Like [`new`](Self::new), with other environment variables than those of
    /// the process.
    ///
    /// # Errors
    ///
    /// Fails like [`new`](Self::new).
    pub fn new_with_env(
        options: Arc<BetterAuthOptions>,
        adapter: Arc<dyn DbAdapter>,
        env: &Env,
    ) -> Result<Self> {
        let mut options = Arc::unwrap_or_clone(options);
        let logger = options.logger.clone().unwrap_or_default();
        apply_stateless_defaults(&mut options);
        let (secret, secret_config) = resolve_secret(&options, env, &logger)?;
        options.secret = Some(secret.clone());
        options.secondary_storage = options
            .secondary_storage
            .map(redact_secondary_storage_errors);

        let options = Arc::new(options);
        let tables = get_auth_tables(&options)?;
        let has_storage = has_server_storage(&options);
        let password = &options.email_and_password;
        Ok(Self {
            app_name: options
                .app_name
                .clone()
                .unwrap_or_else(|| "Better Auth".into()),
            base_url: match &options.base_url {
                Some(super::BaseUrlConfig::Static(url)) => url.clone(),
                _ => String::new(),
            },
            version: crate::VERSION.into(),
            trusted_origins: match &options.trusted_origins {
                Some(TrustedOrigins::Static(origins)) => origins.clone(),
                _ => Vec::new(),
            },
            trusted_providers: match &options.account.account_linking.trusted_providers {
                Some(TrustedProviders::Static(providers)) => providers.clone(),
                _ => Vec::new(),
            },
            trusted_origin_matcher: None,
            oauth_config: OAuthConfig {
                skip_state_cookie_check: options.account.skip_state_cookie_check == Some(true),
                store_state_strategy: options.account.store_state_strategy.unwrap_or(
                    if has_storage {
                        StoreStateStrategy::Database
                    } else {
                        StoreStateStrategy::Cookie
                    },
                ),
            },
            social_providers: options.social_providers.clone(),
            auth_cookies: BetterAuthCookies::default(),
            create_auth_cookie: None,
            rate_limit: RateLimitConfig {
                enabled: options
                    .rate_limit
                    .enabled
                    .unwrap_or_else(|| env.is_production()),
                window: options.rate_limit.window.unwrap_or(10),
                max: options.rate_limit.max.unwrap_or(100),
                storage: options.rate_limit.storage.unwrap_or(
                    if options.secondary_storage.is_some() {
                        RateLimitStorageKind::SecondaryStorage
                    } else {
                        RateLimitStorageKind::Memory
                    },
                ),
                custom_rules: options.rate_limit.custom_rules.clone(),
                custom_storage: options.rate_limit.custom_storage.clone(),
            },
            internal_adapter: None,
            check_schema: runtime_schema_check_for(&adapter),
            explicit_schema_check: schema_check_for(&adapter),
            adapter,
            secret: Secret(secret),
            secret_config,
            session_config: SessionConfig {
                update_age: options.session.update_age.unwrap_or(DAY),
                expires_in: non_zero(options.session.expires_in).unwrap_or(7 * DAY),
                fresh_age: options.session.fresh_age.unwrap_or(DAY),
                cookie_cache_signer: None,
                cookie_refresh_update_age: cookie_refresh_update_age(&options, &logger),
            },
            logger,
            secondary_storage: options.secondary_storage.clone(),
            password: PasswordContext {
                hash: password.password.hash.clone(),
                verify: password.password.verify.clone(),
                min_password_length: password.min_password_length.unwrap_or(8),
                max_password_length: password.max_password_length.unwrap_or(128),
            },
            tables,
            run_migrations: None,
            publish_telemetry: None,
            skip_origin_check: SkipOriginCheck::All(
                options
                    .advanced
                    .disable_origin_check
                    .unwrap_or_else(|| env.is_test()),
            ),
            skip_csrf_check: options.advanced.disable_csrf_check == Some(true),
            extensions: Extensions::default(),
            options,
        })
    }

    /// Initializes the plugins and applies what they contribute.
    ///
    /// Each plugin sees the options as the user set them, and the context as
    /// earlier plugins left it. Returns the database hooks to run, those of the
    /// user last. The internal adapter has to be created with them, from the
    /// options this leaves in the context.
    ///
    /// # Errors
    ///
    /// Fails with the error of the first plugin that fails.
    pub async fn init_plugins(&mut self) -> Result<Vec<SourcedDatabaseHooks>> {
        let original = self.options.clone();
        let mut options = BetterAuthOptions::clone(&original);
        let mut trusted_origins = Vec::new();
        let mut database_hooks = Vec::new();
        for plugin in &original.plugins {
            let init = plugin.init(self).await?;
            if let Some(defaults) = init.options {
                let (origins, hooks) = options.fill_from_plugin(defaults);
                trusted_origins.extend(origins);
                database_hooks.extend(hooks.map(|hooks| SourcedDatabaseHooks {
                    source: format!("plugin:{}", plugin.id()),
                    hooks,
                }));
            }
            if let Some(patch) = init.context {
                patch(self);
                self.options = original.clone();
            }
        }
        if !trusted_origins.is_empty() {
            trusted_origins.splice(0..0, options.trusted_origins.take());
            options.trusted_origins = Some(combine_trusted_origins(trusted_origins));
        }
        database_hooks.push(SourcedDatabaseHooks {
            source: "user".into(),
            hooks: options.database_hooks.clone(),
        });
        self.options = Arc::new(options);
        self.normalize_storage();
        Ok(database_hooks)
    }

    /// Restores what [`new`](Self::new) guarantees about storage, after
    /// something else changed the options or the context.
    ///
    /// Errors of the secondary storage are redacted, whichever handle is used,
    /// and the cookie cache does not refresh itself when the server stores
    /// sessions. [`init_plugins`](Self::init_plugins) calls it, since plugins
    /// can provide the storage.
    pub fn normalize_storage(&mut self) {
        let configured = self
            .options
            .secondary_storage
            .clone()
            .map(redact_secondary_storage_errors);
        if configured.is_some() {
            Arc::make_mut(&mut self.options)
                .secondary_storage
                .clone_from(&configured);
        }
        self.secondary_storage = self
            .secondary_storage
            .take()
            .map(redact_secondary_storage_errors)
            .or(configured);
        if has_server_storage(&self.options) || self.secondary_storage.is_some() {
            self.session_config.cookie_refresh_update_age = None;
        }
    }

    /// The plugin with this id.
    pub fn get_plugin(&self, id: &str) -> Option<Arc<dyn Plugin>> {
        self.options
            .plugins
            .iter()
            .find(|plugin| plugin.id() == id)
            .cloned()
    }

    /// The first plugin of type `P`.
    pub fn get_plugin_as<P: Plugin>(&self) -> Option<Arc<P>> {
        self.options.plugins.iter().find_map(|plugin| {
            let plugin: Arc<dyn Any + Send + Sync> = plugin.clone();
            plugin.downcast().ok()
        })
    }

    /// Whether a plugin with this id is enabled.
    pub fn has_plugin(&self, id: &str) -> bool {
        self.options.plugins.iter().any(|plugin| plugin.id() == id)
    }

    /// Whether a URL belongs to a trusted origin.
    ///
    /// Without a [`trusted_origin_matcher`](Self::trusted_origin_matcher), the
    /// origin of the URL is compared with that of the base URL and with the
    /// [`trusted_origins`](Self::trusted_origins), which may contain wildcards.
    /// See [`matches_origin_pattern`]. Relative paths are only accepted when
    /// allowed, and only if they cannot leave the site.
    pub fn is_trusted_origin(&self, url: &str, allow_relative_paths: bool) -> bool {
        if let Some(matcher) = &self.trusted_origin_matcher {
            return matcher(url, allow_relative_paths);
        }
        origin_of(&self.base_url)
            .iter()
            .chain(&self.trusted_origins)
            .any(|origin| matches_origin_pattern(url, origin, allow_relative_paths))
    }

    /// Generates an id for a model, or `None` when the database does.
    pub fn generate_id(&self, model: &str, size: Option<usize>) -> Option<String> {
        use super::GenerateId;
        match &self.options.advanced.database.generate_id {
            Some(GenerateId::Custom(generate)) => generate(GenerateIdParams { model, size }),
            Some(GenerateId::Disabled | GenerateId::Serial) => None,
            Some(GenerateId::Uuid) => Some(uuid::Uuid::new_v4().to_string()),
            None => Some(generate_id(size)),
        }
    }

    /// Runs a task without waiting for it, on the configured background task
    /// handler or the Tokio runtime. Its error is ignored.
    pub fn run_in_background<F>(&self, task: F)
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let task = async move {
            let _ = task.await;
        };
        match &self.options.advanced.background_tasks {
            Some(handler) => handler(Box::pin(task)),
            None => {
                tokio::spawn(task);
            }
        }
    }

    /// Runs a task on the background task handler, or waits for it when there
    /// is none. Its error is logged.
    ///
    /// Deferring work such as sending an email keeps the response time from
    /// revealing whether the work happened.
    pub async fn run_in_background_or_await<F>(&self, task: F)
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let logger = self.logger.clone();
        let task = async move {
            if let Err(error) = task.await {
                logger.error("Failed to run background task:", &[error.into()]);
            }
        };
        match &self.options.advanced.background_tasks {
            Some(handler) => handler(Box::pin(task)),
            None => task.await,
        }
    }

    /// The internal adapter.
    ///
    /// # Errors
    ///
    /// Fails when the context was created without one.
    pub fn require_internal_adapter(&self) -> Result<&Arc<dyn InternalAdapter>> {
        self.internal_adapter
            .as_ref()
            .ok_or_else(|| Error::msg("The auth context has no internal adapter."))
    }
}

/// Whether the server keeps sessions. Secondary storage counts, since it can
/// hold them without a database.
fn has_server_storage(options: &BetterAuthOptions) -> bool {
    options.database.is_some() || options.secondary_storage.is_some()
}

/// Zero counts as unset for some options, as it does upstream.
fn non_zero(value: Option<i64>) -> Option<i64> {
    value.filter(|value| *value != 0)
}

/// Keeps in cookies what has no other place to go.
fn apply_stateless_defaults(options: &mut BetterAuthOptions) {
    if !has_server_storage(options) {
        let expires_in = non_zero(options.session.expires_in).unwrap_or(7 * DAY);
        let cache = &mut options.session.cookie_cache;
        cache.enabled.get_or_insert(true);
        cache.strategy.get_or_insert(CookieCacheStrategy::Jwe);
        cache
            .refresh_cache
            .get_or_insert(RefreshCacheOption::Enabled(true));
        cache.max_age.get_or_insert(expires_in);
    }
    // Secondary storage does not hold accounts.
    if options.database.is_none() {
        options.account.store_account_cookie.get_or_insert(true);
    }
}

fn cookie_refresh_update_age(options: &BetterAuthOptions, logger: &Logger) -> Option<i64> {
    let cache = &options.session.cookie_cache;
    let update_age = match cache.refresh_cache? {
        RefreshCacheOption::Enabled(false) => return None,
        RefreshCacheOption::Enabled(true) => None,
        RefreshCacheOption::UpdateAge(seconds) => seconds,
    };
    if has_server_storage(options) {
        logger.warn(
            "[better-auth] `session.cookieCache.refreshCache` is enabled while `database` or `secondaryStorage` is configured. `refreshCache` is meant for stateless (DB-less) setups. Disabling `refreshCache` — remove it from your config to silence this warning.",
            &[],
        );
        return None;
    }
    let max_age = non_zero(cache.max_age).unwrap_or(5 * 60);
    Some(update_age.unwrap_or(max_age / 5))
}

/// Joins fixed lists, and calls the functions for each request.
fn combine_trusted_origins(sources: Vec<TrustedOrigins>) -> TrustedOrigins {
    let mut fixed = Vec::new();
    let mut functions = Vec::new();
    for source in sources {
        match source {
            TrustedOrigins::Static(origins) => fixed.extend(origins),
            TrustedOrigins::Dynamic(function) => functions.push(function),
        }
    }
    if functions.is_empty() {
        return TrustedOrigins::Static(fixed);
    }
    TrustedOrigins::Dynamic(AsyncCallback::from_async(
        move |request: Option<Arc<AuthRequest>>| {
            let mut origins = fixed.clone();
            let resolved = try_join_all(functions.iter().map(|function| function(request.clone())));
            async move {
                origins.extend(resolved.await?.into_iter().flatten());
                origins.retain(|origin| !origin.is_empty());
                Ok(origins)
            }
        },
    ))
}

#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;
