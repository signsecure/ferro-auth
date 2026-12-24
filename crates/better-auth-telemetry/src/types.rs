//! Core types and payload sanitization for Better Auth telemetry.
//!
//! Ported from `packages/telemetry/src/types.ts`.

use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use better_auth_core::env::Env;
use better_auth_core::types::{BetterAuthOptions, TelemetryEvent as CoreTelemetryEvent};
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::project_id::sanitize_anonymous_id;

/// Replacement placeholder inserted when sensitive values are redacted.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Error type returned by telemetry internals or custom publish callbacks.
#[derive(Debug, Error, Clone)]
pub enum TelemetryError {
    /// Failed to compute or generate the anonymous project ID.
    #[error("project id generation failed: {0}")]
    ProjectId(String),
    /// Custom track/publish callback failed.
    #[error("telemetry publish failed: {0}")]
    Publish(String),
    /// HTTP transport error while posting to telemetry endpoint.
    #[error("telemetry HTTP error: {0}")]
    Http(String),
}

impl TelemetryError {
    /// Returns a bounded, static category label suitable for logging without
    /// exposing raw error strings or user payloads.
    pub fn category(&self) -> &'static str {
        match self {
            Self::ProjectId(_) => "project_id_error",
            Self::Publish(_) => "publish_error",
            Self::Http(_) => "http_error",
        }
    }
}

/// Name and optional version detected for a runtime, framework, database, or
/// package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionInfo {
    /// Detected component name (e.g. `"node"`, `"postgresql"`, `"next"`, `"pnpm"`).
    pub name: String,
    /// Detected version string, or `None` when unavailable.
    pub version: Option<String>,
}

/// A telemetry event payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEvent {
    /// The event type (e.g. `"init"`, `"user_sign_up"`).
    #[serde(rename = "type")]
    pub event_type: String,
    /// Anonymized project identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anonymous_id: Option<String>,
    /// Sanitized event payload object.
    pub payload: Value,
}

impl TelemetryEvent {
    /// Creates a new telemetry event without an `anonymous_id` (which the
    /// client fills in on publish).
    pub fn new(event_type: impl Into<String>, payload: Value) -> Self {
        Self {
            event_type: event_type.into(),
            anonymous_id: None,
            payload,
        }
    }
}

impl From<CoreTelemetryEvent> for TelemetryEvent {
    fn from(event: CoreTelemetryEvent) -> Self {
        Self {
            event_type: event.event_type,
            anonymous_id: event.anonymous_id,
            payload: event.payload,
        }
    }
}

impl From<TelemetryEvent> for CoreTelemetryEvent {
    fn from(event: TelemetryEvent) -> Self {
        Self {
            event_type: event.event_type,
            anonymous_id: event.anonymous_id,
            payload: event.payload,
        }
    }
}

/// Splits a camelCase, snake_case, or kebab-case key into lowercase ASCII words.
fn split_key_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in key.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Returns whether a JSON object key name looks sensitive (passwords, secrets,
/// tokens, keys, authorization, cookies, credentials, DSNs, connection strings,
/// private data, etc.).
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();

    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "authorization",
        "cookie",
        "credential",
        "dsn",
        "connection",
        "api_key",
        "apikey",
        "private",
        "bearer",
    ];
    if SENSITIVE_SUBSTRINGS.iter().any(|pat| lower.contains(pat)) {
        return true;
    }

    if lower.ends_with("key") || lower.ends_with("keys") {
        return true;
    }

    const SENSITIVE_WORDS: &[&str] = &[
        "key",
        "keys",
        "pwd",
        "jwt",
        "sessionid",
        "databaseurl",
        "dburl",
        "redisurl",
        "mongourl",
        "postgresurl",
    ];
    let words = split_key_words(key);
    words.iter().any(|w| SENSITIVE_WORDS.contains(&w.as_str()))
}

/// Returns whether a string is or contains a credential-bearing URL
/// (`scheme://user[:pass]@host`) or an authorization header scheme (`Bearer ` /
/// `Basic `).
pub fn contains_credential_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") || lower.starts_with("basic ") {
        return true;
    }

    if let Ok(parsed) = url::Url::parse(trimmed)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        return true;
    }

    // Scan for embedded `scheme://userinfo@host` patterns anywhere in the string.
    let mut search = trimmed;
    while let Some(idx) = search.find("://") {
        let after = &search[idx + 3..];
        let authority_end = after
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(after.len());
        let authority = &after[..authority_end];
        if let Some((userinfo, host)) = authority.rsplit_once('@')
            && !userinfo.is_empty()
            && !host.is_empty()
        {
            return true;
        }
        search = after;
    }

    false
}

/// Safe structural container keys in Better Auth's `init` telemetry schema that
/// contain sensitive words (`password`, `cookie`) but whose children are
/// sanitized recursively.
fn is_safe_telemetry_container_key(key: &str) -> bool {
    matches!(
        key,
        "emailAndPassword" | "cookieCache" | "crossSubDomainCookies" | "cookieAttributes"
    )
}

/// Safe boolean/numeric/null leaf metadata keys in Better Auth's `init`
/// telemetry schema. Only allowed unredacted when the value is `Bool`,
/// `Number`, or `Null` (never `String`, `Array`, or `Object`).
fn is_safe_telemetry_scalar_key(key: &str, value: &Value) -> bool {
    if !matches!(value, Value::Bool(_) | Value::Number(_) | Value::Null) {
        return false;
    }
    matches!(
        key,
        "maxPasswordLength"
            | "minPasswordLength"
            | "sendResetPassword"
            | "resetPasswordTokenExpiresIn"
            | "onPasswordReset"
            | "revokeSessionsOnPasswordReset"
            | "disableIdTokenSignIn"
            | "refreshAccessToken"
            | "encryptOAuthTokens"
            | "cookiePrefix"
            | "cookies"
            | "useSecureCookies"
            | "additionalCookies"
    )
}

/// The `emailAndPassword.password` capability flag object (`{ hash: bool, verify: bool }`).
fn is_safe_password_capability_object(key: &str, value: &Value) -> bool {
    if key != "password" {
        return false;
    }
    let Value::Object(map) = value else {
        return false;
    };
    !map.is_empty()
        && map.iter().all(|(k, v)| {
            matches!(k.as_str(), "hash" | "verify") && matches!(v, Value::Bool(_) | Value::Null)
        })
}

/// Recursively sanitizes a JSON payload value by redacting sensitive keys and
/// credential-bearing URLs.
pub fn sanitize_payload(value: Value) -> Value {
    match value {
        Value::String(s) => {
            if contains_credential_url(&s) {
                Value::String(REDACTED_VALUE.to_owned())
            } else {
                Value::String(s)
            }
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_payload).collect()),
        Value::Object(map) => {
            let mut sanitized = Map::with_capacity(map.len());
            for (k, v) in map {
                let next_val = if is_safe_telemetry_container_key(&k) && v.is_object() {
                    sanitize_payload(v)
                } else if is_safe_telemetry_scalar_key(&k, &v)
                    || is_safe_password_capability_object(&k, &v)
                {
                    v
                } else if is_sensitive_key(&k) {
                    match v {
                        Value::Null => Value::Null,
                        Value::Bool(b) => Value::Bool(b),
                        _ => Value::String(REDACTED_VALUE.to_owned()),
                    }
                } else {
                    sanitize_payload(v)
                };
                sanitized.insert(k, next_val);
            }
            Value::Object(sanitized)
        }
        other => other,
    }
}

/// Sanitizes an entire [`TelemetryEvent`] at the single validation boundary
/// before dispatch (HTTP, custom callbacks, and debug logging).
pub fn sanitize_telemetry_event(event: TelemetryEvent) -> TelemetryEvent {
    TelemetryEvent {
        event_type: event.event_type,
        anonymous_id: event.anonymous_id.map(|id| sanitize_anonymous_id(&id)),
        payload: sanitize_payload(event.payload),
    }
}

type TrackCallbackFn =
    dyn Fn(TelemetryEvent) -> BoxFuture<'static, Result<(), TelemetryError>> + Send + Sync;

/// Asynchronous callback invoked to publish/track a [`TelemetryEvent`].
#[derive(Clone)]
pub struct TrackCallback(Arc<TrackCallbackFn>);

impl TrackCallback {
    /// Wraps an async tracking closure.
    pub fn from_async<F, Fut>(f: F) -> Self
    where
        F: Fn(TelemetryEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), TelemetryError>> + Send + 'static,
    {
        Self(Arc::new(move |event| Box::pin(f(event))))
    }

    /// Invokes the callback safely, catching both synchronous panics during
    /// future creation and asynchronous panics during polling.
    pub async fn call(&self, event: TelemetryEvent) -> Result<(), TelemetryError> {
        let fut = match catch_unwind(AssertUnwindSafe(|| (self.0)(event))) {
            Ok(fut) => fut,
            Err(_) => return Err(TelemetryError::Publish("callback_panic".to_owned())),
        };
        match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(result) => result,
            Err(_) => Err(TelemetryError::Publish("callback_panic".to_owned())),
        }
    }
}

impl fmt::Debug for TrackCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<function>")
    }
}

type ProjectIdResolverFn =
    dyn Fn(Option<String>) -> BoxFuture<'static, Result<String, TelemetryError>> + Send + Sync;

/// Optional resolver callback for generating an anonymous project ID.
#[derive(Clone)]
pub struct ProjectIdResolver(Arc<ProjectIdResolverFn>);

impl ProjectIdResolver {
    /// Wraps an async project ID resolver closure.
    pub fn from_async<F, Fut>(f: F) -> Self
    where
        F: Fn(Option<String>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, TelemetryError>> + Send + 'static,
    {
        Self(Arc::new(move |base_url| Box::pin(f(base_url))))
    }

    /// Invokes the resolver safely, catching both synchronous panics during
    /// future creation and asynchronous panics during polling.
    pub async fn call(&self, base_url: Option<String>) -> Result<String, TelemetryError> {
        let fut = match catch_unwind(AssertUnwindSafe(|| (self.0)(base_url))) {
            Ok(fut) => fut,
            Err(_) => return Err(TelemetryError::ProjectId("resolver_panic".to_owned())),
        };
        match AssertUnwindSafe(fut).catch_unwind().await {
            Ok(result) => result,
            Err(_) => Err(TelemetryError::ProjectId("resolver_panic".to_owned())),
        }
    }
}

impl fmt::Debug for ProjectIdResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<function>")
    }
}

/// Optional detector overrides for deterministic testing or custom host
/// environments.
#[derive(Clone, Default)]
pub struct DetectorOverrides {
    /// Override for [`crate::detectors::detect_runtime`].
    pub runtime: Option<DetectionInfo>,
    /// Override for [`crate::detectors::detect_database`].
    pub database: Option<Option<DetectionInfo>>,
    /// Override for [`crate::detectors::detect_framework`].
    pub framework: Option<Option<DetectionInfo>>,
    /// Override for [`crate::detectors::detect_environment`].
    pub environment: Option<String>,
    /// Override for [`crate::detectors::detect_system_info`].
    pub system_info: Option<Value>,
    /// Override for [`crate::detectors::detect_package_manager`].
    pub package_manager: Option<Option<DetectionInfo>>,
    /// Override for anonymous project ID generation.
    pub project_id_resolver: Option<ProjectIdResolver>,
}

impl fmt::Debug for DetectorOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetectorOverrides")
            .field("runtime", &self.runtime)
            .field("database", &self.database)
            .field("framework", &self.framework)
            .field("environment", &self.environment)
            .field("system_info", &self.system_info)
            .field("package_manager", &self.package_manager)
            .field("project_id_resolver", &self.project_id_resolver)
            .finish()
    }
}

/// Context passed alongside [`BetterAuthOptions`] when creating telemetry.
///
/// Mirrors upstream `TelemetryContext` plus optional isolated `env`, `endpoint`,
/// and detector overrides.
#[derive(Debug, Clone, Default)]
pub struct TelemetryContext {
    /// Custom tracking function (bypasses HTTP endpoint posting when set).
    pub custom_track: Option<TrackCallback>,
    /// Database identifier reported in `config.database`.
    pub database: Option<String>,
    /// Adapter identifier reported in `config.adapter`.
    pub adapter: Option<String>,
    /// When `true`, allows telemetry to run even when `is_test()` is true.
    pub skip_test_check: bool,
    /// Explicit endpoint override (otherwise read from `BETTER_AUTH_TELEMETRY_ENDPOINT`).
    pub endpoint: Option<String>,
    /// Environment source override. Defaults to [`Env::process`].
    pub env: Option<Env>,
    /// Optional detector overrides for custom runtimes or unit tests.
    pub detectors: DetectorOverrides,
}

/// Standalone telemetry configuration options.
///
/// Provides ergonomic construction of a telemetry client when configuring
/// `enabled`, `debug`, `endpoint`, and custom `publish` directly.
#[derive(Debug, Clone, Default)]
pub struct TelemetryOptions {
    /// Whether telemetry is enabled (`None` defers to `BETTER_AUTH_TELEMETRY`).
    pub enabled: Option<bool>,
    /// Whether debug logging mode is enabled (`None` defers to `BETTER_AUTH_TELEMETRY_DEBUG`).
    pub debug: Option<bool>,
    /// Telemetry endpoint URL override.
    pub endpoint: Option<String>,
    /// Custom publish override (same as `TelemetryContext::custom_track`).
    pub publish: Option<TrackCallback>,
    /// Optional [`BetterAuthOptions`] to inspect for the `init` payload.
    pub auth_options: Option<BetterAuthOptions>,
    /// Additional telemetry context (database/adapter names, env, test check).
    pub context: TelemetryContext,
}
