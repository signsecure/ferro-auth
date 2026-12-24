//! The options an auth instance is created with.
//!
//! Every field is optional. `None` means the option was not given, so the
//! documented default applies.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde_json::{Map, Value};

use super::{
    AsyncCallback, AuthContext, AuthMiddleware, Callback, CookieCacheStrategy, CookieOptions,
    D1Database, Plugin, SocialProvider,
};
use crate::context::AuthEndpointContext;
use crate::db::adapter::DbAdapter;
use crate::db::schema::{DBFieldAttribute, Session, User};
use crate::db::{DbRecord, SecondaryStorage};
use crate::env::Logger;
use crate::error::Error;
use crate::utils::redact::{Redacted, RequestSummary, names, redacted, redacted_debug};

/// An incoming HTTP request with its body read.
pub type AuthRequest = http::Request<Bytes>;

/// An outgoing HTTP response.
pub type AuthResponse = http::Response<Bytes>;

/// Options of an auth instance.
#[derive(Clone, Default)]
pub struct BetterAuthOptions {
    /// The display name of the application, used for example as the issuer in
    /// authenticator apps. Falls back to `APP_NAME`, then `Better Auth`.
    pub app_name: Option<String>,
    /// The root URL of the server. Falls back to `BETTER_AUTH_URL` and similar
    /// environment variables.
    pub base_url: Option<BaseUrlConfig>,
    /// The path the routes are mounted at. Defaults to `/api/auth`.
    pub base_path: Option<String>,
    /// The secret for encryption, signing, and hashing. Falls back to
    /// `BETTER_AUTH_SECRET`, then `AUTH_SECRET`.
    ///
    /// With `secrets` it only decrypts payloads that predate them.
    pub secret: Option<String>,
    /// Versioned secrets for rotation. The first encrypts new data, the others
    /// only decrypt. Falls back to `BETTER_AUTH_SECRETS`.
    pub secrets: Option<Vec<VersionedSecret>>,
    /// The database.
    pub database: Option<DatabaseOption>,
    /// A key-value store for sessions, verification values, and rate limits.
    pub secondary_storage: Option<Arc<dyn SecondaryStorage>>,
    /// Email verification.
    pub email_verification: EmailVerificationOptions,
    /// Email and password authentication.
    pub email_and_password: EmailAndPasswordOptions,
    /// Social sign-in providers.
    pub social_providers: Vec<Arc<dyn SocialProvider>>,
    /// Plugins, in the order they are initialized.
    pub plugins: Vec<Arc<dyn Plugin>>,
    /// The user model.
    pub user: UserOptions,
    /// The session model and session lifetime.
    pub session: SessionOptions,
    /// The account model and account linking.
    pub account: AccountOptions,
    /// The verification model.
    pub verification: VerificationOptions,
    /// Origins trusted next to the one of `base_url`.
    pub trusted_origins: Option<TrustedOrigins>,
    /// Rate limiting.
    pub rate_limit: RateLimitOptions,
    /// Cookies, security checks, and other advanced settings.
    pub advanced: AdvancedOptions,
    /// The logger.
    pub logger: Option<Logger>,
    /// Hooks around core database operations.
    pub database_hooks: DatabaseHooks,
    /// Handling of API errors.
    pub on_api_error: OnApiErrorOptions,
    /// Middlewares around every endpoint.
    pub hooks: GlobalHooks,
    /// Paths that are not served.
    pub disabled_paths: Vec<String>,
    /// Telemetry.
    pub telemetry: TelemetryOptions,
    /// Experimental features.
    pub experimental: ExperimentalOptions,
}

redacted_debug!(BetterAuthOptions {
    app_name,
    base_url,
    base_path,
    secret => redacted(secret),
    secrets,
    database,
    secondary_storage,
    email_verification,
    email_and_password,
    social_providers,
    plugins,
    user,
    session,
    account,
    verification,
    trusted_origins,
    rate_limit,
    advanced,
    logger,
    database_hooks,
    on_api_error,
    hooks,
    disabled_paths,
    telemetry,
    experimental,
});

/// The base URL of an auth instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseUrlConfig {
    /// One URL, such as `https://myapp.com`.
    Static(String),
    /// A URL resolved from each request, for deployments with several domains.
    Dynamic(DynamicBaseUrlConfig),
}

impl From<&str> for BaseUrlConfig {
    fn from(url: &str) -> Self {
        Self::Static(url.to_owned())
    }
}

impl From<String> for BaseUrlConfig {
    fn from(url: String) -> Self {
        Self::Static(url)
    }
}

/// Resolves the base URL from the host of a request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicBaseUrlConfig {
    /// The accepted hosts, which may contain wildcards like `*.vercel.app`.
    ///
    /// `x-forwarded-host` is only used with
    /// [`AdvancedOptions::trusted_proxy_headers`].
    pub allowed_hosts: Vec<String>,
    /// The URL to use when the request host is missing or not allowed, which
    /// is an error otherwise.
    pub fallback: Option<String>,
    /// The protocol of the URL. Defaults to [`BaseUrlProtocol::Auto`].
    pub protocol: Option<BaseUrlProtocol>,
}

/// The protocol of a dynamic base URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BaseUrlProtocol {
    /// Always HTTP.
    Http,
    /// Always HTTPS.
    Https,
    /// Trusts `x-forwarded-proto` when proxy headers are trusted.
    #[default]
    Auto,
}

/// One entry of [`BetterAuthOptions::secrets`].
#[derive(Clone, PartialEq, Eq)]
pub struct VersionedSecret {
    /// The version stored next to the data it encrypts, up to
    /// [`MAX_SECRET_VERSION`](super::MAX_SECRET_VERSION).
    pub version: u64,
    /// The secret.
    pub value: String,
}

impl fmt::Debug for VersionedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionedSecret")
            .field("version", &self.version)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Creates an adapter for the final options of an auth instance.
pub type AdapterCreator =
    Callback<dyn Fn(Arc<BetterAuthOptions>) -> Result<Arc<dyn DbAdapter>, Error> + Send + Sync>;

/// Where an auth instance stores its data.
#[derive(Clone)]
pub enum DatabaseOption {
    /// Creates the adapter once the options, plugins included, are final.
    Factory(AdapterCreator),
    /// An adapter that already exists.
    Adapter(Arc<dyn DbAdapter>),
    /// A Cloudflare D1 database.
    D1(Arc<dyn D1Database>),
}

impl fmt::Debug for DatabaseOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Factory(create) => f.debug_tuple("Factory").field(create).finish(),
            Self::Adapter(adapter) => f.debug_tuple("Adapter").field(adapter).finish(),
            Self::D1(_) => f.write_str("D1"),
        }
    }
}

/// A user together with a link and the token it contains.
#[derive(Clone)]
pub struct EmailLink {
    /// The recipient.
    pub user: User,
    /// The link, which contains the token.
    pub url: String,
    /// The token, for applications that build their own link.
    pub token: String,
    /// The request that caused the email.
    pub request: Option<Arc<AuthRequest>>,
}

redacted_debug!(EmailLink {
    user,
    url => Redacted,
    token => Redacted,
    request => request.as_deref().map(RequestSummary),
});

/// Something that happened to a user.
#[derive(Clone)]
pub struct UserEvent {
    /// The user.
    pub user: User,
    /// The request that caused it.
    pub request: Option<Arc<AuthRequest>>,
}

redacted_debug!(UserEvent {
    user,
    request => request.as_deref().map(RequestSummary),
});

/// Email verification.
#[derive(Debug, Clone, Default)]
pub struct EmailVerificationOptions {
    /// Sends the verification email.
    pub send_verification_email: Option<AsyncCallback<EmailLink>>,
    /// Sends the email after sign-up. Follows `require_email_verification`
    /// when unset.
    pub send_on_sign_up: Option<bool>,
    /// Sends the email when an unverified user signs in. Defaults to `false`.
    pub send_on_sign_in: Option<bool>,
    /// Signs the user in once verified.
    pub auto_sign_in_after_verification: Option<bool>,
    /// Lifetime of the token in seconds. Defaults to one hour.
    pub expires_in: Option<i64>,
    /// Runs before an email is marked verified.
    pub before_email_verification: Option<AsyncCallback<UserEvent>>,
    /// Runs after an email is marked verified.
    pub after_email_verification: Option<AsyncCallback<UserEvent>>,
}

/// Email and password authentication.
#[derive(Debug, Clone, Default)]
pub struct EmailAndPasswordOptions {
    /// Enables it. Defaults to `false`.
    pub enabled: Option<bool>,
    /// Rejects new sign-ups. Defaults to `false`.
    pub disable_sign_up: Option<bool>,
    /// Requires a verified email before a session is created.
    pub require_email_verification: Option<bool>,
    /// Defaults to 128.
    pub max_password_length: Option<usize>,
    /// Defaults to 8.
    pub min_password_length: Option<usize>,
    /// Sends the password reset email.
    pub send_reset_password: Option<AsyncCallback<EmailLink>>,
    /// Lifetime of the reset token in seconds. Defaults to one hour.
    pub reset_password_token_expires_in: Option<i64>,
    /// Runs after the new password is saved and sessions are revoked.
    pub on_password_reset: Option<AsyncCallback<UserEvent>>,
    /// Replaces the default scrypt hashing.
    pub password: PasswordOptions,
    /// Signs the user in after sign-up. Defaults to `true`.
    pub auto_sign_in: Option<bool>,
    /// Revokes every session of the user on a password reset. Defaults to
    /// `false`.
    ///
    /// With database transactions this happens in the same transaction as the
    /// password change. Sessions in secondary storage are removed after the
    /// commit, on a best-effort basis.
    pub revoke_sessions_on_password_reset: Option<bool>,
    /// Runs when someone signs up with an email that already exists, so the
    /// owner can be told. Only called when `require_email_verification` is on
    /// or `auto_sign_in` is off.
    pub on_existing_user_sign_up: Option<AsyncCallback<UserEvent>>,
    /// Builds the response to a sign-up with an existing email, so it cannot
    /// be told apart from a real one. Needed when plugins add user fields.
    pub custom_synthetic_user:
        Option<Callback<dyn Fn(SyntheticUserParams) -> DbRecord + Send + Sync>>,
}

/// Custom password hashing.
#[derive(Debug, Clone, Default)]
pub struct PasswordOptions {
    /// Hashes a password.
    pub hash: Option<AsyncCallback<String, String>>,
    /// Checks a password against a hash.
    pub verify: Option<AsyncCallback<PasswordVerification, bool>>,
}

/// A password and the hash to check it against.
#[derive(Clone)]
pub struct PasswordVerification {
    /// The stored hash.
    pub hash: String,
    /// The password the user entered.
    pub password: String,
}

/// Hides both values.
impl fmt::Debug for PasswordVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordVerification")
            .finish_non_exhaustive()
    }
}

/// What a synthetic user is built from.
#[derive(Clone, PartialEq)]
pub struct SyntheticUserParams {
    /// Name, email, image, and the timestamps.
    pub core_fields: SyntheticUserCoreFields,
    /// The configured additional fields, with their defaults.
    pub additional_fields: DbRecord,
    /// A generated user id.
    pub id: String,
}

redacted_debug!(SyntheticUserParams {
    core_fields,
    additional_fields => names(additional_fields),
    id,
});

/// The core fields of a synthetic user.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub struct SyntheticUserCoreFields {
    pub name: String,
    pub email: String,
    pub email_verified: bool,
    pub image: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// How a core model is stored.
#[derive(Debug, Clone, Default)]
pub struct ModelOptions {
    /// The table name. Defaults to the model name.
    pub model_name: Option<String>,
    /// Column names by field.
    pub fields: IndexMap<String, String>,
    /// Extra fields.
    pub additional_fields: IndexMap<String, DBFieldAttribute>,
}

/// Options of the user model.
#[derive(Debug, Clone, Default)]
pub struct UserOptions {
    /// How the model is stored.
    pub model: ModelOptions,
    /// Decides which identities are admitted.
    ///
    /// It runs before a user is created, before an account is linked, and when
    /// an OAuth or SSO user signs in, with the fresh provider profile. Other
    /// sign-ins of existing users are not validated again; use a session
    /// `create` hook for those.
    pub validate_user_info:
        Option<AsyncCallback<ValidateUserInfoParams, Option<ValidateUserInfoRejection>>>,
    /// Changing the email address.
    pub change_email: ChangeEmailOptions,
    /// Deleting the account.
    pub delete_user: DeleteUserOptions,
}

/// What an incoming identity is about to be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidateUserInfoAction {
    /// A new user is about to be created.
    CreateUser,
    /// A provider account is about to be linked to an existing user.
    LinkAccount,
    /// An existing OAuth or SSO user signs in again.
    SignIn,
}

/// The method that produced an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ValidateUserInfoMethod {
    OAuth,
    SsoOidc,
    SsoSaml,
    EmailPassword,
    MagicLink,
    EmailOtp,
    Anonymous,
    Siwe,
    PhoneNumber,
    Admin,
    /// A method added by a plugin, such as `scim`.
    Other(String),
}

impl ValidateUserInfoMethod {
    /// The name, such as `sso-oidc`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::OAuth => "oauth",
            Self::SsoOidc => "sso-oidc",
            Self::SsoSaml => "sso-saml",
            Self::EmailPassword => "email-password",
            Self::MagicLink => "magic-link",
            Self::EmailOtp => "email-otp",
            Self::Anonymous => "anonymous",
            Self::Siwe => "siwe",
            Self::PhoneNumber => "phone-number",
            Self::Admin => "admin",
            Self::Other(name) => name,
        }
    }
}

/// A provider and the profile it returned.
#[derive(Clone, PartialEq, Default)]
pub struct ProviderInfo {
    /// The provider id, such as `google`.
    pub provider_id: String,
    /// The raw claims or attributes.
    pub profile: Option<Map<String, Value>>,
}

redacted_debug!(ProviderInfo {
    provider_id,
    profile => profile.as_ref().map(names),
});

/// Where a new user comes from.
#[derive(Debug, Clone, PartialEq)]
pub struct UserProvisioningSource {
    /// The method that produced the identity.
    pub method: ValidateUserInfoMethod,
    /// Set for [`ValidateUserInfoMethod::OAuth`].
    pub oauth: Option<ProviderInfo>,
    /// Set for the SSO methods.
    pub sso: Option<ProviderInfo>,
}

/// The identity to validate.
#[derive(Clone)]
pub struct ValidateUserInfoParams {
    /// The known user fields.
    pub user: DbRecord,
    /// What the identity is about to be used for.
    pub action: ValidateUserInfoAction,
    /// Where the identity comes from.
    pub source: UserProvisioningSource,
    /// The endpoint being served.
    pub context: Arc<AuthEndpointContext>,
}

redacted_debug!(ValidateUserInfoParams {
    user => names(user),
    action,
    source,
    context,
});

/// Rejects an identity. Both values reach the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateUserInfoRejection {
    /// A short, machine-readable code.
    pub error: String,
    /// A readable reason without sensitive details.
    pub error_description: Option<String>,
}

/// Changing the email address.
#[derive(Debug, Clone, Default)]
pub struct ChangeEmailOptions {
    /// Enables it. Defaults to `false`.
    pub enabled: Option<bool>,
    /// Sends a confirmation to the old address.
    pub send_change_email_confirmation: Option<AsyncCallback<ChangeEmailLink>>,
    /// Updates the address right away when the current one is not verified.
    /// Defaults to `false`.
    pub update_email_without_verification: Option<bool>,
}

/// The confirmation of an email change.
#[derive(Debug, Clone)]
pub struct ChangeEmailLink {
    /// The new address.
    pub new_email: String,
    /// The user, with the old address, and the link.
    pub link: EmailLink,
}

/// Deleting the account.
#[derive(Debug, Clone, Default)]
pub struct DeleteUserOptions {
    /// Enables it.
    pub enabled: Option<bool>,
    /// Sends a confirmation. The user is deleted right away when unset.
    pub send_delete_account_verification: Option<AsyncCallback<EmailLink>>,
    /// Runs before the deletion. An error cancels it.
    pub before_delete: Option<AsyncCallback<UserEvent>>,
    /// Runs after the deletion.
    pub after_delete: Option<AsyncCallback<UserEvent>>,
    /// Lifetime of the token in seconds. Defaults to one day.
    pub delete_token_expires_in: Option<i64>,
}

/// Options of the session model.
#[derive(Debug, Clone, Default)]
pub struct SessionOptions {
    /// How the model is stored.
    pub model: ModelOptions,
    /// Lifetime in seconds. Defaults to seven days.
    pub expires_in: Option<i64>,
    /// Age in seconds after which a used session is extended. Defaults to one
    /// day. Zero extends it on every use.
    pub update_age: Option<i64>,
    /// Never extends sessions. Defaults to `false`.
    pub disable_session_refresh: Option<bool>,
    /// Only extends sessions on POST requests, which keeps GET requests
    /// read-only for read replicas. Defaults to `false`.
    pub defer_session_refresh: Option<bool>,
    /// Also stores sessions in the database when secondary storage is
    /// configured. Defaults to `false`.
    pub store_session_in_database: Option<bool>,
    /// Keeps revoked sessions in the database. Defaults to `false`.
    pub preserve_session_in_database: Option<bool>,
    /// Caching the session in a cookie.
    pub cookie_cache: CookieCacheOptions,
    /// Age in seconds up to which a session may perform sensitive operations.
    /// Defaults to one day. Zero treats every session as fresh.
    pub fresh_age: Option<i64>,
}

/// Caching the session in a cookie.
#[derive(Debug, Clone, Default)]
pub struct CookieCacheOptions {
    /// Lifetime in seconds. Defaults to five minutes.
    pub max_age: Option<i64>,
    /// Enables the cache. Defaults to `false`.
    pub enabled: Option<bool>,
    /// The encoding. Defaults to [`CookieCacheStrategy::Compact`].
    pub strategy: Option<CookieCacheStrategy>,
    /// Refreshes the cache before it expires without a database query.
    pub refresh_cache: Option<RefreshCacheOption>,
    /// Changing the version invalidates existing caches. Defaults to `1`.
    pub version: Option<CookieCacheVersion>,
}

/// When the cookie cache refreshes itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshCacheOption {
    /// `false` never refreshes, `true` once 80% of the lifetime has passed.
    Enabled(bool),
    /// Refreshes when this many seconds are left. Defaults to 20% of the
    /// lifetime.
    UpdateAge(Option<i64>),
}

/// The version of the cookie cache.
#[derive(Debug, Clone)]
pub enum CookieCacheVersion {
    /// One version for every session.
    Static(String),
    /// Computes the version from the session and user.
    Dynamic(AsyncCallback<(Session, User), String>),
}

/// Options of the account model.
#[derive(Debug, Clone, Default)]
pub struct AccountOptions {
    /// How the model is stored.
    pub model: ModelOptions,
    /// Stores the latest provider tokens on sign-in. Defaults to `true`.
    pub update_account_on_sign_in: Option<bool>,
    /// Account linking.
    pub account_linking: AccountLinkingOptions,
    /// Encrypts provider tokens at rest. Defaults to `false`.
    pub encrypt_oauth_tokens: Option<bool>,
    /// Skips comparing the OAuth state with its cookie. Defaults to `false`.
    ///
    /// This removes a protection against login CSRF.
    pub skip_state_cookie_check: Option<bool>,
    /// Where the OAuth state is stored. Defaults to the database when a
    /// database or secondary storage is configured, and to a cookie otherwise.
    pub store_state_strategy: Option<StoreStateStrategy>,
    /// Stores provider account data in an encrypted cookie. Defaults to
    /// `false`, or `true` without a database.
    pub store_account_cookie: Option<bool>,
}

/// Where the OAuth state is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStateStrategy {
    /// In the database.
    Database,
    /// In an encrypted cookie.
    Cookie,
}

/// Account linking.
#[derive(Debug, Clone, Default)]
pub struct AccountLinkingOptions {
    /// Enables it. Defaults to `true`.
    pub enabled: Option<bool>,
    /// Only links accounts when a signed-in user asks for it. Defaults to
    /// `false`.
    pub disable_implicit_linking: Option<bool>,
    /// Requires a verified local email before implicit linking. Defaults to
    /// `true`.
    ///
    /// Without it, someone who registers a victim's address first ends up
    /// sharing an account with the victim's OAuth identity.
    pub require_local_email_verified: Option<bool>,
    /// Providers whose emails are trusted even if not marked verified.
    pub trusted_providers: Option<TrustedProviders>,
    /// Allows linking accounts with another email. Defaults to `false`.
    ///
    /// This can lead to account takeovers.
    pub allow_different_emails: Option<bool>,
    /// Allows unlinking the last account. Defaults to `false`.
    pub allow_unlinking_all: Option<bool>,
    /// Copies the provider profile to the user when linking, except for the
    /// email. Defaults to `false`.
    pub update_user_info_on_link: Option<bool>,
}

/// Providers trusted for account linking.
#[derive(Debug, Clone)]
pub enum TrustedProviders {
    /// A fixed list.
    Static(Vec<String>),
    /// Computed per request. Also called without one while the context is
    /// created.
    Dynamic(AsyncCallback<Option<Arc<AuthRequest>>, Vec<String>>),
}

/// Options of the verification model.
#[derive(Debug, Clone, Default)]
pub struct VerificationOptions {
    /// How the model is stored.
    pub model: ModelOptions,
    /// Keeps expired values when a value is read.
    pub disable_cleanup: Option<bool>,
    /// How identifiers are stored. Defaults to plain text.
    pub store_identifier: Option<StoreIdentifierConfig>,
    /// Stores values in the database even with secondary storage. Defaults to
    /// `false`.
    pub store_in_database: Option<bool>,
}

/// How a verification identifier is stored.
#[derive(Debug, Clone)]
pub enum StoreIdentifierOption {
    /// As it is.
    Plain,
    /// Hashed with SHA-256.
    Hashed,
    /// Hashed with a custom function.
    Custom(AsyncCallback<String, String>),
}

/// How verification identifiers are stored.
#[derive(Debug, Clone)]
pub struct StoreIdentifierConfig {
    /// Applies when no override matches.
    pub default: StoreIdentifierOption,
    /// Options by identifier prefix.
    pub overrides: IndexMap<String, StoreIdentifierOption>,
}

impl From<StoreIdentifierOption> for StoreIdentifierConfig {
    fn from(default: StoreIdentifierOption) -> Self {
        Self {
            default,
            overrides: IndexMap::new(),
        }
    }
}

/// Origins trusted next to the one of the base URL. They may contain
/// wildcards, such as `https://*.example.com`.
#[derive(Debug, Clone)]
pub enum TrustedOrigins {
    /// A fixed list.
    Static(Vec<String>),
    /// Computed per request. Also called without one while the context is
    /// created and when server code calls an endpoint.
    Dynamic(AsyncCallback<Option<Arc<AuthRequest>>, Vec<String>>),
}

/// How many requests are allowed in a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitRule {
    /// The length of the window in seconds.
    pub window: u64,
    /// The number of requests in the window.
    pub max: u64,
}

impl Default for RateLimitRule {
    fn default() -> Self {
        Self {
            window: 10,
            max: 100,
        }
    }
}

/// Rate limiting.
#[derive(Debug, Clone, Default)]
pub struct RateLimitOptions {
    /// Enables it. Defaults to production only.
    pub enabled: Option<bool>,
    /// Window in seconds. Defaults to 10.
    pub window: Option<u64>,
    /// Requests per window. Defaults to 100.
    pub max: Option<u64>,
    /// Rules by path, which may contain wildcards.
    pub custom_rules: IndexMap<String, CustomRateLimitRule>,
    /// Where counters are kept. Defaults to secondary storage when configured,
    /// and to memory otherwise.
    pub storage: Option<RateLimitStorageKind>,
    /// Replaces `storage`.
    pub custom_storage: Option<Arc<dyn RateLimitStorage>>,
    /// The table name for database storage.
    pub model_name: Option<String>,
    /// Column names by field for database storage.
    pub fields: IndexMap<String, String>,
}

/// The rate limit of a path.
#[derive(Debug, Clone)]
pub enum CustomRateLimitRule {
    /// A fixed rule.
    Rule(RateLimitRule),
    /// No limit.
    Disabled,
    /// Decides per request from the rule that would apply. `None` disables the
    /// limit.
    Dynamic(AsyncCallback<(Arc<AuthRequest>, RateLimitRule), Option<RateLimitRule>>),
}

/// Where rate limit counters are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RateLimitStorageKind {
    /// In the memory of this process.
    #[default]
    Memory,
    /// In the database.
    Database,
    /// In secondary storage.
    SecondaryStorage,
}

/// The outcome of [`RateLimitStorage::consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    /// Whether the request may proceed.
    pub allowed: bool,
    /// Seconds until the window frees up.
    pub retry_after: Option<u64>,
}

/// A custom store for rate limit counters.
#[async_trait::async_trait]
pub trait RateLimitStorage: Send + Sync {
    /// Atomically counts one request against `key` and reports whether it is
    /// allowed.
    ///
    /// Checking and counting must be one step. Otherwise simultaneous requests
    /// all pass a stale read before any of them is counted.
    async fn consume(&self, key: &str, rule: RateLimitRule) -> Result<RateLimitDecision, Error>;
}

impl fmt::Debug for dyn RateLimitStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RateLimitStorage")
    }
}

/// Cookies, security checks, and other advanced settings.
#[derive(Debug, Clone, Default)]
pub struct AdvancedOptions {
    /// How the client IP address is found.
    pub ip_address: IpAddressOptions,
    /// Always sets `Secure` on cookies. Defaults to production only.
    pub use_secure_cookies: Option<bool>,
    /// Disables every CSRF protection. Defaults to `false`.
    pub disable_csrf_check: Option<bool>,
    /// Disables checking callback and redirect URLs against the trusted
    /// origins, which allows open redirects. Defaults to `false`.
    pub disable_origin_check: Option<bool>,
    /// Shares cookies across subdomains.
    pub cross_sub_domain_cookies: Option<CrossSubDomainCookies>,
    /// Names and attributes by cookie, such as `session_token`.
    pub cookies: IndexMap<String, CookieOverride>,
    /// Attributes applied to every cookie.
    pub default_cookie_attributes: Option<CookieOptions>,
    /// The prefix of cookie names. Defaults to `better-auth`.
    pub cookie_prefix: Option<String>,
    /// Database settings.
    pub database: DatabaseSettings,
    /// Trusts `x-forwarded-host` and `x-forwarded-proto`. Only safe behind a
    /// proxy that sets them.
    pub trusted_proxy_headers: Option<bool>,
    /// Runs non-critical work after the response is sent.
    pub background_tasks: Option<BackgroundTaskHandler>,
    /// Serves paths with a trailing slash like those without. Defaults to
    /// `false`.
    pub skip_trailing_slashes: Option<bool>,
}

/// A task handed to a [`BackgroundTaskHandler`].
pub type BackgroundTask = futures::future::BoxFuture<'static, ()>;

/// Runs a task without making the response wait for it, for example by passing
/// it to `tokio::spawn`.
pub type BackgroundTaskHandler = Callback<dyn Fn(BackgroundTask) + Send + Sync>;

/// How the client IP address is found.
#[derive(Debug, Clone, Default)]
pub struct IpAddressOptions {
    /// Headers to read the address from, in order. Defaults to
    /// `x-forwarded-for`.
    ///
    /// Clients can send these headers too, so only list ones your proxy
    /// replaces. A header with several addresses is skipped unless
    /// `trusted_proxies` is set.
    pub ip_address_headers: Option<Vec<String>>,
    /// Disables IP tracking, which weakens rate limiting.
    pub disable_ip_tracking: Option<bool>,
    /// Prefix length IPv6 addresses are grouped by for rate limiting.
    /// Defaults to 64. Out-of-range values are clamped.
    pub ipv6_subnet: Option<i32>,
    /// Addresses or CIDR ranges of your proxies. The client address is then
    /// the last one in the header that is not listed.
    pub trusted_proxies: Option<Vec<String>>,
}

/// Shares cookies across subdomains.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrossSubDomainCookies {
    /// Enables it.
    pub enabled: bool,
    /// Further cookies to share.
    pub additional_cookies: Vec<String>,
    /// The cookie domain. Defaults to the host of the base URL.
    pub domain: Option<String>,
}

/// Overrides for one cookie.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CookieOverride {
    /// The full name.
    pub name: Option<String>,
    /// Attributes merged over the defaults.
    pub attributes: Option<CookieOptions>,
}

/// Database settings.
#[derive(Debug, Clone, Default)]
pub struct DatabaseSettings {
    /// The limit of `find_many` when a query has none. Defaults to 100.
    pub default_find_many_limit: Option<u64>,
    /// How ids are generated. Defaults to random strings.
    pub generate_id: Option<GenerateId>,
    /// Uses native joins where the adapter supports them. Defaults to `false`.
    pub joins: Option<bool>,
    /// Checks the database schema when the instance is first used. Defaults to
    /// `true`.
    pub validate_schema: Option<bool>,
}

/// What an id is generated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerateIdParams<'a> {
    /// The model.
    pub model: &'a str,
    /// The requested length.
    pub size: Option<usize>,
}

/// A custom id generator. `None` leaves the id to the database.
pub type GenerateIdFn = Callback<dyn Fn(GenerateIdParams<'_>) -> Option<String> + Send + Sync>;

/// How ids are generated.
#[derive(Debug, Clone)]
pub enum GenerateId {
    /// With a custom function.
    Custom(GenerateIdFn),
    /// By the database.
    Disabled,
    /// By the database, as auto-incrementing numbers.
    Serial,
    /// As random UUIDs, by the database if it supports them.
    Uuid,
}

/// What a `before` database hook decided.
#[derive(Clone, PartialEq, Default)]
pub enum HookDecision {
    /// Proceeds.
    #[default]
    Continue,
    /// Skips the operation.
    Cancel,
    /// Proceeds with this data merged over the original. A `delete` hook
    /// treats it like [`HookDecision::Continue`].
    Replace(DbRecord),
}

impl fmt::Debug for HookDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue => f.write_str("Continue"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Replace(data) => f.debug_tuple("Replace").field(&names(data)).finish(),
        }
    }
}

/// The data a database hook receives.
#[derive(Clone)]
pub struct HookData {
    /// The row, or the changed fields for a `before` update hook.
    pub data: DbRecord,
    /// The endpoint being served, if any.
    pub context: Option<Arc<AuthEndpointContext>>,
}

redacted_debug!(HookData {
    data => names(data),
    context,
});

/// Hooks around one operation.
#[derive(Debug, Clone, Default)]
pub struct OperationHooks {
    /// Runs before the operation and may change or cancel it.
    pub before: Option<AsyncCallback<HookData, HookDecision>>,
    /// Runs after the operation.
    pub after: Option<AsyncCallback<HookData>>,
}

/// Hooks around the operations on one model.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct ModelHooks {
    pub create: OperationHooks,
    pub update: OperationHooks,
    pub delete: OperationHooks,
}

/// Hooks around core database operations.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct DatabaseHooks {
    pub user: ModelHooks,
    pub session: ModelHooks,
    pub account: ModelHooks,
    pub verification: ModelHooks,
}

/// Handling of API errors.
#[derive(Debug, Clone, Default)]
pub struct OnApiErrorOptions {
    /// Returns the error to the caller of the handler instead of a response.
    /// Defaults to `false`.
    pub throw: Option<bool>,
    /// Receives every API error.
    pub on_error: Option<AsyncCallback<(Error, Arc<AuthContext>)>>,
    /// Where users are redirected on an error, which is added to the query.
    /// Defaults to `/api/auth/error`.
    pub error_url: Option<String>,
    /// The look of the default error page.
    pub customize_default_error_page: Option<ErrorPageOptions>,
}

/// The look of the default error page. Values are CSS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ErrorPageOptions {
    pub colors: ErrorPageColors,
    pub size: ErrorPageSize,
    pub font: ErrorPageFont,
    pub disable_title_border: Option<bool>,
    pub disable_corner_decorations: Option<bool>,
    pub disable_background_grid: Option<bool>,
}

/// Colors of the default error page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ErrorPageColors {
    pub background: Option<String>,
    pub foreground: Option<String>,
    pub primary: Option<String>,
    pub primary_foreground: Option<String>,
    pub muted_foreground: Option<String>,
    pub border: Option<String>,
    pub destructive: Option<String>,
    pub title_border: Option<String>,
    pub title_color: Option<String>,
    pub grid_color: Option<String>,
    pub card_background: Option<String>,
    pub corner_border: Option<String>,
}

/// Sizes of the default error page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ErrorPageSize {
    pub radius_sm: Option<String>,
    pub radius_md: Option<String>,
    pub radius_lg: Option<String>,
    pub text_sm: Option<String>,
    pub text_2xl: Option<String>,
    pub text_4xl: Option<String>,
    pub text_6xl: Option<String>,
}

/// Fonts of the default error page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ErrorPageFont {
    pub default_family: Option<String>,
    pub mono_family: Option<String>,
}

/// Middlewares around every endpoint.
#[derive(Debug, Clone, Default)]
pub struct GlobalHooks {
    /// Runs before the endpoint.
    pub before: Option<AuthMiddleware>,
    /// Runs after the endpoint.
    pub after: Option<AuthMiddleware>,
}

/// Telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TelemetryOptions {
    /// Enables it. Defaults to `false`.
    pub enabled: Option<bool>,
    /// Logs events instead of sending them. Defaults to `false`.
    pub debug: Option<bool>,
}

/// Experimental features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExperimentalOptions {
    /// Tracing spans.
    pub instrumentation: InstrumentationOptions,
}

/// Tracing spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstrumentationOptions {
    /// Enables Better Auth spans. Defaults to `true`.
    pub enabled: Option<bool>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_utils::{endpoint_context, session_of};
    use crate::utils::redact::testing::{SENTINEL, assert_redacted};

    #[test]
    fn hides_credentials_in_debug_output() {
        let row = || DbRecord::from_iter([("token".to_owned(), SENTINEL.into())]);
        let mut request = AuthRequest::new(SENTINEL.into());
        let headers = request.headers_mut();
        headers.insert("authorization", SENTINEL.parse().unwrap());
        *request.uri_mut() = format!("/reset-password/{SENTINEL}").parse().unwrap();
        let request = Some(Arc::new(request));
        let user = session_of("ada").user;

        let link = EmailLink {
            user: user.clone(),
            url: format!("https://app.test/verify?token={SENTINEL}"),
            token: SENTINEL.into(),
            request: request.clone(),
        };
        let debug = assert_redacted(&link);
        assert!(debug.contains("ada@example.com"), "{debug}");
        assert_redacted(&ChangeEmailLink {
            new_email: "new@example.com".into(),
            link,
        });
        assert_redacted(&UserEvent { user, request });
        assert_redacted(&VersionedSecret {
            version: 1,
            value: SENTINEL.into(),
        });
        assert_redacted(&PasswordVerification {
            hash: SENTINEL.into(),
            password: SENTINEL.into(),
        });
        assert_redacted(&SyntheticUserParams {
            core_fields: SyntheticUserCoreFields {
                name: String::new(),
                email: String::new(),
                email_verified: false,
                image: None,
                created_at: DateTime::default(),
                updated_at: DateTime::default(),
            },
            additional_fields: row(),
            id: String::new(),
        });
        assert_redacted(&ValidateUserInfoParams {
            user: row(),
            action: ValidateUserInfoAction::SignIn,
            source: UserProvisioningSource {
                method: ValidateUserInfoMethod::OAuth,
                oauth: Some(ProviderInfo {
                    provider_id: "google".into(),
                    profile: json!({ "id_token": SENTINEL }).as_object().cloned(),
                }),
                sso: None,
            },
            context: endpoint_context(),
        });
        assert_redacted(&HookDecision::Replace(row()));
        assert_redacted(&HookData {
            data: row(),
            context: Some(endpoint_context()),
        });
    }
}
