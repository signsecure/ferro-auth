//! Configuration options and data types for the API Key plugin.

use std::fmt;
use std::sync::Arc;

use better_auth_access::Statements;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::SecondaryStorage;
use better_auth_core::types::{AsyncCallback, Callback, HookEndpointContext, ModelOptions};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Top-level plugin options shared across API key configurations.
#[derive(Debug, Clone, Default)]
pub struct ApiKeyOptions {
    /// Optional schema overrides (custom model name and/or column names).
    pub schema: IndexMap<String, ModelOptions>,
}

/// Which header(s) to inspect for an API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyHeaders {
    Single(String),
    Multiple(Vec<String>),
}

impl Default for ApiKeyHeaders {
    fn default() -> Self {
        Self::Single("x-api-key".to_owned())
    }
}

impl From<&str> for ApiKeyHeaders {
    fn from(header: &str) -> Self {
        Self::Single(header.to_owned())
    }
}

impl From<String> for ApiKeyHeaders {
    fn from(header: String) -> Self {
        Self::Single(header)
    }
}

impl From<Vec<String>> for ApiKeyHeaders {
    fn from(headers: Vec<String>) -> Self {
        Self::Multiple(headers)
    }
}

/// Arguments passed to a custom key generator.
#[derive(Debug, Clone)]
pub struct KeyGeneratorOptions {
    /// Length of the random portion of the key (excluding prefix).
    pub length: usize,
    /// Optional prefix to prepend.
    pub prefix: Option<String>,
}

/// Arguments passed to a custom API key validator.
#[derive(Clone)]
pub struct ApiKeyValidatorArgs {
    /// Current endpoint context.
    pub ctx: Arc<AuthEndpointContext>,
    /// The plaintext API key presented by the caller.
    pub key: String,
}

impl fmt::Debug for ApiKeyValidatorArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyValidatorArgs")
            .field("ctx", &self.ctx)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// Custom getter for extracting an API key from a request hook context.
pub type CustomApiKeyGetter =
    Callback<dyn Fn(&HookEndpointContext) -> Option<String> + Send + Sync>;

/// Custom async validator for an API key.
pub type CustomApiKeyValidator = AsyncCallback<ApiKeyValidatorArgs, bool>;

/// Custom async key generator.
pub type CustomKeyGenerator = AsyncCallback<KeyGeneratorOptions, String>;

/// Configuration for storing the starting characters of generated API keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartingCharactersConfig {
    /// Whether to store the starting characters in the `start` column.
    /// Defaults to `true`.
    pub should_store: bool,
    /// Number of starting characters to store (including the prefix).
    /// Defaults to `6`.
    pub characters_length: usize,
}

impl Default for StartingCharactersConfig {
    fn default() -> Self {
        Self {
            should_store: true,
            characters_length: 6,
        }
    }
}

/// Key expiration settings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeyExpirationOptions {
    /// Default expiration time in seconds (`None` = no expiration).
    pub default_expires_in: Option<i64>,
    /// Whether to disallow custom `expiresIn` values from callers.
    pub disable_custom_expires_time: bool,
    /// Minimum allowed `expiresIn` in days (default `1.0`).
    pub min_expires_in: f64,
    /// Maximum allowed `expiresIn` in days (default `365.0`).
    pub max_expires_in: f64,
}

impl Default for KeyExpirationOptions {
    fn default() -> Self {
        Self {
            default_expires_in: None,
            disable_custom_expires_time: false,
            min_expires_in: 1.0,
            max_expires_in: 365.0,
        }
    }
}

/// Default per-key rate-limiting settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitOptions {
    /// Whether rate limiting is enabled (default `true`).
    pub enabled: bool,
    /// Window duration in milliseconds (default 24 hours).
    pub time_window: i64,
    /// Maximum number of requests allowed per window (default `10`).
    pub max_requests: i64,
}

impl Default for RateLimitOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            time_window: 1000 * 60 * 60 * 24,
            max_requests: 10,
        }
    }
}

/// Default permissions for newly created API keys.
#[derive(Clone)]
pub enum DefaultPermissions {
    Static(Statements),
    Dynamic(AsyncCallback<(String, Arc<AuthEndpointContext>), Statements>),
}

impl fmt::Debug for DefaultPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(s) => f.debug_tuple("Static").field(s).finish(),
            Self::Dynamic(_) => f.write_str("Dynamic(<fn>)"),
        }
    }
}

/// Permissions configuration for API keys.
#[derive(Debug, Clone, Default)]
pub struct ApiKeyPermissionsOptions {
    /// Default permissions assigned when none are explicitly specified.
    pub default_permissions: Option<DefaultPermissions>,
}

/// Storage backend for API keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApiKeyStorageMode {
    /// Store API keys in the primary database adapter (default).
    #[default]
    Database,
    /// Store API keys in secondary storage (e.g. Redis).
    SecondaryStorage,
}

/// Entity type that owns an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApiKeyReferenceType {
    /// Owned by a user (default).
    #[default]
    User,
    /// Owned by an organization.
    Organization,
}

/// Clock callback for deterministic testing of expiration, refill, and rate-limit windows.
pub type ClockFn = Callback<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Configuration options for a single API key profile (`configId`).
#[derive(Clone, Default)]
pub struct ApiKeyConfigurationOptions {
    /// Unique identifier for this configuration (defaults to `"default"`).
    pub config_id: Option<String>,
    /// Header name(s) inspected for API key session emulation (default `"x-api-key"`).
    pub api_key_headers: Option<ApiKeyHeaders>,
    /// Disable SHA-256 hashing of API keys before storage. Not recommended.
    pub disable_key_hashing: Option<bool>,
    /// Custom function to extract an API key from a request hook context.
    pub custom_api_key_getter: Option<CustomApiKeyGetter>,
    /// Custom async validator invoked during verification and session emulation.
    pub custom_api_key_validator: Option<CustomApiKeyValidator>,
    /// Custom async key generator.
    pub custom_key_generator: Option<CustomKeyGenerator>,
    /// Starting-character storage settings.
    pub starting_characters_config: Option<StartingCharactersConfig>,
    /// Length of generated keys excluding prefix (default `64`).
    pub default_key_length: Option<usize>,
    /// Default prefix prepended to generated keys.
    pub default_prefix: Option<String>,
    /// Maximum prefix length (default `32`).
    pub maximum_prefix_length: Option<usize>,
    /// Minimum prefix length (default `1`).
    pub minimum_prefix_length: Option<usize>,
    /// Whether `name` is required when creating keys (default `false`).
    pub require_name: Option<bool>,
    /// Maximum name length (default `32`).
    pub maximum_name_length: Option<usize>,
    /// Minimum name length (default `1`).
    pub minimum_name_length: Option<usize>,
    /// Whether metadata is enabled for keys (default `false`).
    pub enable_metadata: Option<bool>,
    /// Expiration configuration.
    pub key_expiration: Option<KeyExpirationOptions>,
    /// Rate-limiting configuration.
    pub rate_limit: Option<RateLimitOptions>,
    /// Emulate a user session when a valid API key is sent in headers (default `false`).
    pub enable_session_for_api_keys: Option<bool>,
    /// Default permissions settings.
    pub permissions: Option<ApiKeyPermissionsOptions>,
    /// Storage backend (default `Database`).
    pub storage: Option<ApiKeyStorageMode>,
    /// When using `SecondaryStorage`, fall back to the database on cache miss and mirror writes.
    pub fallback_to_database: Option<bool>,
    /// Custom secondary storage backend overriding `ctx.context.secondary_storage`.
    pub custom_storage: Option<Arc<dyn SecondaryStorage>>,
    /// Defer non-critical updates (secondary-storage counters, expired key cleanup) to background tasks.
    pub defer_updates: Option<bool>,
    /// Entity type owning keys created under this configuration (default `User`).
    pub references: Option<ApiKeyReferenceType>,
    /// Optional schema overrides (convenience when passing a single config).
    pub schema: Option<IndexMap<String, ModelOptions>>,
    /// Optional clock override (defaults to `Utc::now()`).
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for ApiKeyConfigurationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyConfigurationOptions")
            .field("config_id", &self.config_id)
            .field("api_key_headers", &self.api_key_headers)
            .field("disable_key_hashing", &self.disable_key_hashing)
            .field("default_key_length", &self.default_key_length)
            .field("default_prefix", &self.default_prefix)
            .field("enable_metadata", &self.enable_metadata)
            .field(
                "enable_session_for_api_keys",
                &self.enable_session_for_api_keys,
            )
            .field("storage", &self.storage)
            .field("fallback_to_database", &self.fallback_to_database)
            .field("defer_updates", &self.defer_updates)
            .field("references", &self.references)
            .finish_non_exhaustive()
    }
}

/// Normalized configuration with all defaults applied.
#[derive(Clone)]
pub struct PredefinedApiKeyOptions {
    pub config_id: Option<String>,
    pub api_key_headers: ApiKeyHeaders,
    pub disable_key_hashing: bool,
    pub custom_api_key_getter: Option<CustomApiKeyGetter>,
    pub custom_api_key_validator: Option<CustomApiKeyValidator>,
    pub custom_key_generator: Option<CustomKeyGenerator>,
    pub starting_characters_config: StartingCharactersConfig,
    pub default_key_length: usize,
    pub default_prefix: Option<String>,
    pub maximum_prefix_length: usize,
    pub minimum_prefix_length: usize,
    pub require_name: bool,
    pub maximum_name_length: usize,
    pub minimum_name_length: usize,
    pub enable_metadata: bool,
    pub key_expiration: KeyExpirationOptions,
    pub rate_limit: RateLimitOptions,
    pub enable_session_for_api_keys: bool,
    pub permissions: Option<ApiKeyPermissionsOptions>,
    pub storage: ApiKeyStorageMode,
    pub fallback_to_database: bool,
    pub custom_storage: Option<Arc<dyn SecondaryStorage>>,
    pub defer_updates: bool,
    pub references: ApiKeyReferenceType,
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for PredefinedApiKeyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PredefinedApiKeyOptions")
            .field("config_id", &self.config_id)
            .field("storage", &self.storage)
            .field("fallback_to_database", &self.fallback_to_database)
            .field("references", &self.references)
            .finish_non_exhaustive()
    }
}

impl PredefinedApiKeyOptions {
    /// Applies upstream defaults to a user-provided configuration.
    pub fn from_config(config: ApiKeyConfigurationOptions) -> Self {
        let default_key_length = match config.default_key_length {
            Some(0) | None => 64,
            Some(n) => n,
        };
        Self {
            config_id: config.config_id,
            api_key_headers: config.api_key_headers.unwrap_or_default(),
            disable_key_hashing: config.disable_key_hashing.unwrap_or(false),
            custom_api_key_getter: config.custom_api_key_getter,
            custom_api_key_validator: config.custom_api_key_validator,
            custom_key_generator: config.custom_key_generator,
            starting_characters_config: config.starting_characters_config.unwrap_or_default(),
            default_key_length,
            default_prefix: config.default_prefix,
            maximum_prefix_length: config.maximum_prefix_length.unwrap_or(32),
            minimum_prefix_length: config.minimum_prefix_length.unwrap_or(1),
            require_name: config.require_name.unwrap_or(false),
            maximum_name_length: config.maximum_name_length.unwrap_or(32),
            minimum_name_length: config.minimum_name_length.unwrap_or(1),
            enable_metadata: config.enable_metadata.unwrap_or(false),
            key_expiration: config.key_expiration.unwrap_or_default(),
            rate_limit: config.rate_limit.unwrap_or_default(),
            enable_session_for_api_keys: config.enable_session_for_api_keys.unwrap_or(false),
            permissions: config.permissions,
            storage: config.storage.unwrap_or_default(),
            fallback_to_database: config.fallback_to_database.unwrap_or(false),
            custom_storage: config.custom_storage,
            defer_updates: config.defer_updates.unwrap_or(false),
            references: config.references.unwrap_or_default(),
            clock: config.clock,
        }
    }

    /// Returns the current timestamp according to the configured clock or `Utc::now()`.
    pub fn now(&self) -> DateTime<Utc> {
        match &self.clock {
            Some(clock) => clock(),
            None => Utc::now(),
        }
    }
}

/// Stored representation of an API key record.
///
/// The `key` field is redacted in [`Debug`] output so hashed or plaintext keys
/// never leak into logs.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKey {
    pub id: String,
    #[serde(
        default = "default_config_id_str",
        deserialize_with = "deserialize_config_id"
    )]
    pub config_id: String,
    pub name: Option<String>,
    pub start: Option<String>,
    pub prefix: Option<String>,
    pub key: String,
    pub reference_id: String,
    pub refill_interval: Option<i64>,
    pub refill_amount: Option<i64>,
    pub last_refill_at: Option<DateTime<Utc>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub rate_limit_enabled: bool,
    pub rate_limit_time_window: Option<i64>,
    pub rate_limit_max: Option<i64>,
    #[serde(default)]
    pub request_count: i64,
    pub remaining: Option<i64>,
    pub last_request: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Metadata as stored/parsed (may be `Value::Object`, `Value::Null`, or legacy double-stringified `Value::String`).
    pub metadata: Option<Value>,
    /// Permissions stored as a JSON string in DB/storage, parsed to an object on response.
    pub permissions: Option<String>,
}

fn default_config_id_str() -> String {
    "default".to_owned()
}

fn deserialize_config_id<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_config_id_str))
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("config_id", &self.config_id)
            .field("name", &self.name)
            .field("start", &self.start)
            .field("prefix", &self.prefix)
            .field("key", &"[redacted]")
            .field("reference_id", &self.reference_id)
            .field("enabled", &self.enabled)
            .field("rate_limit_enabled", &self.rate_limit_enabled)
            .field("request_count", &self.request_count)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
