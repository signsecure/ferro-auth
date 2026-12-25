//! Configuration options and data types for the Passkey plugin.

use std::fmt;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::types::{AsyncCallback, Callback, ModelOptions};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::webauthn::{VerifiedAuthenticationResponse, VerifiedRegistrationResponse};

/// COSE algorithm identifier (e.g. `-8` EdDSA, `-7` ES256, `-35` ES384, `-36` ES512, `-257` RS256).
pub type CoseAlgorithmIdentifier = i32;

/// User descriptor returned by [`PasskeyRegistrationOptions::resolve_user`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegistrationUser {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Optional WebAuthn extensions resolver (static JSON object or async function).
#[derive(Clone)]
pub enum PasskeyExtensionsResolver {
    Static(Value),
    Dynamic(AsyncCallback<Arc<AuthEndpointContext>, Option<Value>>),
}

impl fmt::Debug for PasskeyExtensionsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(v) => f.debug_tuple("Static").field(v).finish(),
            Self::Dynamic(_) => f.write_str("Dynamic(<fn>)"),
        }
    }
}

/// Arguments passed to `registration.resolveUser`.
#[derive(Clone)]
pub struct ResolveUserArgs {
    pub ctx: Arc<AuthEndpointContext>,
    pub context: Option<String>,
}

impl fmt::Debug for ResolveUserArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolveUserArgs")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// Arguments passed to `registration.afterVerification`.
#[derive(Clone)]
pub struct AfterRegistrationVerificationArgs {
    pub ctx: Arc<AuthEndpointContext>,
    pub verification: VerifiedRegistrationResponse,
    pub user: PasskeyRegistrationUser,
    pub client_data: Value,
    pub context: Option<String>,
}

impl fmt::Debug for AfterRegistrationVerificationArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AfterRegistrationVerificationArgs")
            .field("user", &self.user)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// Optional overrides returned by `registration.afterVerification`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AfterRegistrationVerificationResult {
    /// Override the user ID to attribute the passkey to.
    pub user_id: Option<String>,
    /// Fallback display name when the client did not supply one.
    pub name: Option<String>,
}

/// Arguments passed to `authentication.afterVerification`.
#[derive(Clone)]
pub struct AfterAuthenticationVerificationArgs {
    pub ctx: Arc<AuthEndpointContext>,
    pub verification: VerifiedAuthenticationResponse,
    pub client_data: Value,
}

impl fmt::Debug for AfterAuthenticationVerificationArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AfterAuthenticationVerificationArgs")
            .field("verification", &self.verification)
            .finish_non_exhaustive()
    }
}

/// Registration behavior options.
#[derive(Clone, Default)]
pub struct PasskeyRegistrationOptions {
    /// Allowed COSE algorithm identifiers in preference order.
    pub supported_algorithm_ids: Option<Vec<CoseAlgorithmIdentifier>>,
    /// Require an authenticated session for passkey registration (default `true`).
    pub require_session: Option<bool>,
    /// Resolve the user when no session exists and `require_session` is `false`.
    pub resolve_user: Option<AsyncCallback<ResolveUserArgs, PasskeyRegistrationUser>>,
    /// Hook called after registration verification succeeds.
    pub after_verification: Option<
        AsyncCallback<
            AfterRegistrationVerificationArgs,
            Option<AfterRegistrationVerificationResult>,
        >,
    >,
    /// Optional WebAuthn extensions included in registration options.
    pub extensions: Option<PasskeyExtensionsResolver>,
}

impl fmt::Debug for PasskeyRegistrationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegistrationOptions")
            .field("supported_algorithm_ids", &self.supported_algorithm_ids)
            .field("require_session", &self.require_session)
            .finish_non_exhaustive()
    }
}

/// Authentication behavior options.
#[derive(Clone, Default)]
pub struct PasskeyAuthenticationOptions {
    /// Optional WebAuthn extensions included in authentication options.
    pub extensions: Option<PasskeyExtensionsResolver>,
    /// Hook called after authentication verification succeeds.
    pub after_verification: Option<AsyncCallback<AfterAuthenticationVerificationArgs, ()>>,
}

impl fmt::Debug for PasskeyAuthenticationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAuthenticationOptions")
            .finish_non_exhaustive()
    }
}

/// WebAuthn `authenticatorSelection` criteria.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_resident_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

/// Origin configuration for the passkey plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyOrigin {
    Single(String),
    Multiple(Vec<String>),
}

impl From<&str> for PasskeyOrigin {
    fn from(s: &str) -> Self {
        Self::Single(s.to_owned())
    }
}

impl From<String> for PasskeyOrigin {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}

impl From<Vec<String>> for PasskeyOrigin {
    fn from(v: Vec<String>) -> Self {
        Self::Multiple(v)
    }
}

/// Advanced passkey plugin options.
#[derive(Debug, Clone)]
pub struct PasskeyAdvancedOptions {
    /// Cookie name used to store the signed WebAuthn challenge ID (default `"better-auth-passkey"`).
    pub web_authn_challenge_cookie: String,
}

impl Default for PasskeyAdvancedOptions {
    fn default() -> Self {
        Self {
            web_authn_challenge_cookie: "better-auth-passkey".to_owned(),
        }
    }
}

/// Clock override callback for deterministic expiration tests.
pub type ClockFn = Callback<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Configuration options for the Passkey plugin.
#[derive(Clone, Default)]
pub struct PasskeyOptions {
    /// Relying Party ID (defaults to `baseURL` hostname or `"localhost"`).
    pub rp_id: Option<String>,
    /// Relying Party display name (defaults to `ctx.context.app_name`).
    pub rp_name: Option<String>,
    /// Explicit expected origin(s) without trailing `/`.
    pub origin: Option<PasskeyOrigin>,
    /// Authenticator selection criteria.
    pub authenticator_selection: Option<AuthenticatorSelectionCriteria>,
    /// Advanced options (challenge cookie name).
    pub advanced: Option<PasskeyAdvancedOptions>,
    /// Optional schema overrides.
    pub schema: IndexMap<String, ModelOptions>,
    /// Registration overrides.
    pub registration: Option<PasskeyRegistrationOptions>,
    /// Authentication overrides.
    pub authentication: Option<PasskeyAuthenticationOptions>,
    /// Optional clock override (defaults to `Utc::now()`).
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for PasskeyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyOptions")
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("origin", &self.origin)
            .field("authenticator_selection", &self.authenticator_selection)
            .field("advanced", &self.advanced)
            .finish_non_exhaustive()
    }
}

impl PasskeyOptions {
    /// Returns the challenge cookie name (defaults to `"better-auth-passkey"`).
    #[must_use]
    pub fn challenge_cookie_name(&self) -> &str {
        self.advanced
            .as_ref()
            .map(|a| a.web_authn_challenge_cookie.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("better-auth-passkey")
    }

    /// Returns current UTC timestamp (using clock override if set).
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        match &self.clock {
            Some(clock) => clock(),
            None => Utc::now(),
        }
    }
}

/// Stored Passkey record.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Passkey {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub public_key: String,
    pub user_id: String,
    #[serde(rename = "credentialID")]
    pub credential_id: String,
    pub counter: u32,
    pub device_type: String,
    pub backed_up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("public_key", &"[redacted]")
            .field("user_id", &self.user_id)
            .field("credential_id", &self.credential_id)
            .field("counter", &self.counter)
            .field("device_type", &self.device_type)
            .field("backed_up", &self.backed_up)
            .field("aaguid", &self.aaguid)
            .finish()
    }
}
