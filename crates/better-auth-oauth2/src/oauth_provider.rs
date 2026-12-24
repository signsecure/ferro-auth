//! Core OAuth2/OIDC provider types and async trait.
//!
//! Ported from `packages/core/src/oauth2/oauth-provider.ts`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::error::OAuth2Error;
use crate::jws::{Jwks, JwtHeader, MaxTokenAge};

/// Boxed async future helper.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How an ID token's `nonce` claim is compared to the expected nonce.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NonceComparison {
    /// Strict string equality (default).
    #[default]
    Exact,
    /// Matches either the raw nonce or its lowercase SHA-256 hex digest (Apple).
    ExactOrSha256,
}

/// Async key resolver function for ID token verification (mirrors jose `JWTVerifyGetKey`).
pub type JwksResolverFn =
    Arc<dyn Fn(&JwtHeader) -> BoxFuture<'static, Result<Jwks, OAuth2Error>> + Send + Sync>;

/// Custom claim verification callback applied after standard signature/claim checks pass.
pub type VerifyClaimsFn = Arc<dyn Fn(&Map<String, Value>) -> bool + Send + Sync>;

/// Custom async ID token verifier function.
pub type CustomIdTokenVerifierFn =
    Arc<dyn Fn(&str, Option<&str>) -> BoxFuture<'static, Result<bool, OAuth2Error>> + Send + Sync>;

/// Declarative JWKS-based ID token verification configuration.
#[derive(Clone)]
pub struct IdTokenJwksConfig {
    /// JWKS resolver or local key set.
    pub jwks: JwksResolver,
    /// Expected `iss` claim(s). Omit for multi-tenant issuers.
    pub issuer: Option<Vec<String>>,
    /// Expected `aud` claim(s), usually the client ID(s).
    pub audience: Vec<String>,
    /// Permitted JWS signing algorithms (e.g. `["RS256"]`).
    pub algorithms: Option<Vec<String>>,
    /// Maximum token age (e.g. `"1h"`).
    pub max_token_age: Option<MaxTokenAge>,
    /// Nonce comparison mode (`Exact` or `ExactOrSha256`).
    pub nonce_comparison: NonceComparison,
    /// Accept non-JWS (opaque) tokens without signature verification (e.g. Facebook Graph tokens).
    pub allow_opaque_token: bool,
    /// Optional provider-specific claim check (e.g. Google hosted domain `hd`).
    pub verify_claims: Option<VerifyClaimsFn>,
}

/// Key set source for [`IdTokenJwksConfig`].
#[derive(Clone)]
pub enum JwksResolver {
    Local(Jwks),
    RemoteUrl(String),
    Custom(JwksResolverFn),
}

/// Declarative `id_token` verification configuration for an OAuth provider.
#[derive(Clone)]
pub enum OAuthIdTokenConfig {
    /// Standard JWS verification against a JWKS.
    Jwks(IdTokenJwksConfig),
    /// Custom remote verifier (e.g. LINE verification endpoint).
    CustomVerify(CustomIdTokenVerifierFn),
}

/// Standard OAuth2 token response representation.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OAuth2Tokens {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// Raw token response from the provider preserving provider-specific fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Map<String, Value>>,
}

impl std::fmt::Debug for OAuth2Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2Tokens")
            .field("token_type", &self.token_type)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("refresh_token_expires_at", &self.refresh_token_expires_at)
            .field("scopes", &self.scopes)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("raw", &self.raw.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Mutable local-user attributes normalized from an OAuth provider profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2UserInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub email_verified: bool,
}

/// Verified provider data available when deriving a stable OAuth account key.
#[derive(Debug, Clone)]
pub struct OAuthAccountKeyContext<Profile = Value> {
    pub tokens: OAuth2Tokens,
    pub profile: Profile,
}

/// Request metadata available to provider refresh hooks.
#[derive(Debug, Clone, Default)]
pub struct OAuthRefreshContext {
    pub headers: Option<HeaderMap>,
    pub request_url: Option<String>,
}

/// Single or multi-platform client ID configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ClientIdConfig {
    Single(String),
    Multiple(Vec<String>),
}

impl ClientIdConfig {
    /// Returns the primary client ID (single string or index 0 of list), or `None` if empty.
    pub fn primary(&self) -> Option<&str> {
        let s = match self {
            Self::Single(s) => s.as_str(),
            Self::Multiple(list) => list.first().map(String::as_str).unwrap_or(""),
        };
        if s.is_empty() { None } else { Some(s) }
    }

    /// Returns all non-empty client IDs (useful as accepted ID token audiences).
    pub fn all(&self) -> Vec<String> {
        match self {
            Self::Single(s) => {
                if s.is_empty() {
                    Vec::new()
                } else {
                    vec![s.clone()]
                }
            }
            Self::Multiple(list) => list.iter().filter(|s| !s.is_empty()).cloned().collect(),
        }
    }
}

impl From<&str> for ClientIdConfig {
    fn from(s: &str) -> Self {
        Self::Single(s.to_string())
    }
}

impl From<String> for ClientIdConfig {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}

impl From<Vec<String>> for ClientIdConfig {
    fn from(v: Vec<String>) -> Self {
        Self::Multiple(v)
    }
}

/// Custom async `getUserInfo` hook on [`ProviderOptions`].
pub type ProviderGetUserInfoFn = Arc<
    dyn Fn(OAuth2Tokens) -> BoxFuture<'static, Result<Option<ProviderUserInfo>, OAuth2Error>>
        + Send
        + Sync,
>;

/// Custom async `refreshAccessToken` hook on [`ProviderOptions`].
pub type ProviderRefreshAccessTokenFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, Result<OAuth2Tokens, OAuth2Error>> + Send + Sync>;

/// Custom async `mapProfileToUser` hook on [`ProviderOptions`].
pub type MapProfileToUserFn =
    Arc<dyn Fn(Value) -> BoxFuture<'static, Result<Map<String, Value>, OAuth2Error>> + Send + Sync>;

/// Custom async `getAccountFields` hook on [`ProviderOptions`].
pub type GetAccountFieldsFn = Arc<
    dyn Fn(
            OAuth2Tokens,
            OAuth2UserInfo,
        ) -> BoxFuture<'static, Result<Option<Map<String, Value>>, OAuth2Error>>
        + Send
        + Sync,
>;

/// Provider-supplied user name object (e.g. Apple Sign-In `user.name`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderUserName {
    #[serde(rename = "firstName", skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(rename = "lastName", skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
}

/// Optional user object forwarded by providers like Apple alongside tokens.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderUserPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<ProviderUserName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// Input to [`OAuthProvider::get_user_info`].
#[derive(Debug, Clone, Default)]
pub struct GetUserInfoInput {
    pub tokens: OAuth2Tokens,
    pub expected_id_token_nonce: Option<String>,
    /// Optional provider-supplied user payload (e.g. Apple Sign-In `user` form field).
    pub user: Option<ProviderUserPayload>,
}

/// Provider configuration options.
#[derive(Clone, Default)]
pub struct ProviderOptions {
    pub client_id: Option<ClientIdConfig>,
    pub client_secret: Option<String>,
    pub scope: Option<Vec<String>>,
    pub disable_default_scope: bool,
    pub redirect_uri: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub client_key: Option<String>,
    pub disable_id_token_sign_in: bool,
    pub verify_id_token: Option<CustomIdTokenVerifierFn>,
    pub get_user_info: Option<ProviderGetUserInfoFn>,
    pub refresh_access_token: Option<ProviderRefreshAccessTokenFn>,
    pub map_profile_to_user: Option<MapProfileToUserFn>,
    pub get_account_fields: Option<GetAccountFieldsFn>,
    pub disable_implicit_sign_up: bool,
    pub disable_sign_up: bool,
    pub prompt: Option<String>,
    pub response_mode: Option<String>,
    pub override_user_info_on_sign_in: bool,
    pub require_email_verification: bool,
}

/// Input to [`OAuthProvider::create_authorization_url`].
#[derive(Debug, Clone)]
pub struct ProviderAuthUrlInput {
    pub state: String,
    pub code_verifier: String,
    pub scopes: Option<Vec<String>>,
    pub redirect_uri: String,
    pub display: Option<String>,
    pub login_hint: Option<String>,
    pub id_token_nonce: Option<String>,
    pub additional_params: Option<HashMap<String, String>>,
}

/// Input to [`OAuthProvider::validate_authorization_code`].
#[derive(Debug, Clone)]
pub struct ProviderValidateCodeInput {
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
    pub device_id: Option<String>,
}

/// User info returned by an [`OAuthProvider`].
#[derive(Debug, Clone)]
pub struct ProviderUserInfo {
    pub user: OAuth2UserInfo,
    pub data: Value,
}

/// Input to [`OAuthProvider::create_end_session_url`].
#[derive(Debug, Clone, Default)]
pub struct EndSessionUrlInput {
    pub id_token: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

/// Async trait implemented by every OAuth2 / OIDC social or generic provider.
#[async_trait]
pub trait OAuthProvider: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;

    fn callback_path(&self) -> Option<&str> {
        None
    }

    fn issuer(&self) -> Option<&str> {
        None
    }

    fn requires_id_token_nonce(&self) -> bool {
        false
    }

    fn disable_implicit_sign_up(&self) -> bool {
        false
    }

    fn disable_sign_up(&self) -> bool {
        false
    }

    fn allow_idp_initiated(&self) -> bool {
        false
    }

    fn id_token_config(&self) -> Option<&OAuthIdTokenConfig> {
        None
    }

    fn options(&self) -> Option<&ProviderOptions> {
        None
    }

    async fn create_authorization_url(
        &self,
        data: ProviderAuthUrlInput,
    ) -> Result<Url, OAuth2Error>;

    async fn account_subject(
        &self,
        ctx: &OAuthAccountKeyContext<Value>,
    ) -> Result<String, OAuth2Error>;

    async fn validate_authorization_code(
        &self,
        data: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>, OAuth2Error>;

    async fn get_user_info(
        &self,
        input: &GetUserInfoInput,
    ) -> Result<Option<ProviderUserInfo>, OAuth2Error>;

    async fn get_user_info_from_id_token(
        &self,
        _id_token: &str,
    ) -> Result<Option<ProviderUserInfo>, OAuth2Error> {
        Ok(None)
    }

    async fn refresh_access_token(
        &self,
        _refresh_token: &str,
        _ctx: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens, OAuth2Error> {
        Err(OAuth2Error::Unsupported(
            "Provider does not support refresh_access_token".to_string(),
        ))
    }

    async fn revoke_token(&self, _token: &str) -> Result<(), OAuth2Error> {
        Err(OAuth2Error::Unsupported(
            "Provider does not support revoke_token".to_string(),
        ))
    }

    async fn create_end_session_url(
        &self,
        _data: EndSessionUrlInput,
    ) -> Result<Option<Url>, OAuth2Error> {
        Ok(None)
    }
}
