//! The options, stored models, and extension points of the provider.

pub mod oauth;
pub mod zod;

use std::fmt;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::{Session, User};
use better_auth_core::error::Result;
use better_auth_core::types::{AsyncCallback, Callback};
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

pub use crate::provider::Provider;
use crate::token::OAuthProviderApi;

/// The endpoint a request is served by.
pub type SharedContext = Arc<AuthEndpointContext>;
/// The claims of a token, or the members of a document.
pub type Claims = Map<String, Value>;
/// The body of a token response.
pub type OAuthTokenResponse = Claims;

/// The kinds of values [`StoreTokens`] protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreTokenType {
    /// An opaque access token.
    AccessToken,
    /// A refresh token.
    RefreshToken,
    /// An authorization code.
    AuthorizationCode,
}

impl StoreTokenType {
    /// The name in the OAuth specifications.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessToken => "access_token",
            Self::RefreshToken => "refresh_token",
            Self::AuthorizationCode => "authorization_code",
        }
    }
}

/// How a token is bound to its holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Confirmation {
    /// The thumbprint of a DPoP key.
    Jkt {
        /// The JWK thumbprint.
        jkt: String,
    },
    /// The thumbprint of a TLS client certificate.
    Certificate {
        /// The certificate thumbprint.
        #[serde(rename = "x5t#S256")]
        x5t_s256: String,
    },
}

impl Confirmation {
    /// Binds a token to a DPoP key.
    pub fn jkt(jkt: impl Into<String>) -> Self {
        Self::Jkt { jkt: jkt.into() }
    }

    /// The thumbprint of the DPoP key, if the token is bound to one.
    pub fn as_jkt(&self) -> Option<&str> {
        match self {
            Self::Jkt { jkt } => Some(jkt),
            Self::Certificate { .. } => None,
        }
    }
}

/// A stored client.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[allow(missing_docs)]
pub struct Client {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_discovery_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_credentials_scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "id")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", with = "date")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "date")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "date")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contacts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tos: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_session_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    /// The JWK Set as JSON text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "requirePKCE")]
    pub require_pkce: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_bound_access_tokens: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_consent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_end_session: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
    /// An object, or its JSON text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl Client {
    /// Whether the client is disabled.
    pub fn is_disabled(&self) -> bool {
        self.disabled == Some(true)
    }

    /// Whether the client cannot keep a secret.
    pub fn is_public(&self) -> bool {
        self.token_endpoint_auth_method.as_deref() == Some("none")
    }

    /// The custom metadata.
    pub fn parsed_metadata(&self) -> Option<Claims> {
        match self.metadata.as_ref()? {
            Value::Object(metadata) => Some(metadata.clone()),
            Value::String(text) if !text.is_empty() => serde_json::from_str(text).ok(),
            _ => None,
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_discovery_id", &self.client_discovery_id)
            .field("disabled", &self.disabled)
            .field("scopes", &self.scopes)
            .field("redirect_uris", &self.redirect_uris)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("grant_types", &self.grant_types)
            .finish_non_exhaustive()
    }
}

/// A stored protected resource.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[allow(missing_docs)]
pub struct OAuthResource {
    #[serde(deserialize_with = "required_id")]
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub access_token_ttl: Option<i64>,
    pub refresh_token_ttl: Option<i64>,
    pub signing_algorithm: Option<String>,
    pub signing_key_id: Option<String>,
    pub allowed_scopes: Option<Vec<String>>,
    pub custom_claims: Option<Value>,
    pub dpop_bound_access_tokens_required: Option<bool>,
    pub disabled: Option<bool>,
    #[serde(with = "date")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(with = "date")]
    pub updated_at: Option<DateTime<Utc>>,
    pub policy_version: Option<i64>,
    pub metadata: Option<Value>,
}

/// A resource to configure at startup.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[allow(missing_docs)]
pub struct OAuthResourceInput {
    pub identifier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_ttl: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token_ttl: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_claims: Option<Claims>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_bound_access_tokens_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Claims>,
}

impl From<&str> for OAuthResourceInput {
    fn from(identifier: &str) -> Self {
        identifier.to_owned().into()
    }
}

impl From<String> for OAuthResourceInput {
    fn from(identifier: String) -> Self {
        Self {
            identifier,
            ..Default::default()
        }
    }
}

/// A stored opaque access token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct OAuthOpaqueAccessToken {
    #[serde(deserialize_with = "required_id")]
    pub id: String,
    pub token: String,
    pub client_id: String,
    #[serde(default, deserialize_with = "id")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "id")]
    pub user_id: Option<String>,
    pub reference_id: Option<String>,
    pub authorization_code_id: Option<String>,
    #[serde(default, deserialize_with = "id")]
    pub refresh_id: Option<String>,
    #[serde(default, with = "date")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub revoked: Option<DateTime<Utc>>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub resources: Option<Vec<String>>,
    pub requested_user_info_claims: Option<Vec<String>>,
    #[serde(default, deserialize_with = "confirmation")]
    pub confirmation: Option<Confirmation>,
}

/// A stored refresh token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct OAuthRefreshToken {
    #[serde(deserialize_with = "required_id")]
    pub id: String,
    pub token: String,
    #[serde(default, deserialize_with = "id")]
    pub session_id: Option<String>,
    #[serde(deserialize_with = "required_id")]
    pub user_id: String,
    pub reference_id: Option<String>,
    pub authorization_code_id: Option<String>,
    pub client_id: Option<String>,
    #[serde(default, with = "date")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub revoked: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub rotated_at: Option<DateTime<Utc>>,
    pub rotation_replay_response: Option<String>,
    #[serde(default, with = "date")]
    pub rotation_replay_expires_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub auth_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub resources: Option<Vec<String>>,
    pub requested_user_info_claims: Option<Vec<String>>,
    #[serde(default, deserialize_with = "confirmation")]
    pub confirmation: Option<Confirmation>,
}

macro_rules! redacted_token {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("id", &self.id)
                    .field("token", &"[REDACTED]")
                    .field("client_id", &self.client_id)
                    .field("scopes", &self.scopes)
                    .field("expires_at", &self.expires_at)
                    .field("revoked", &self.revoked)
                    .finish_non_exhaustive()
            }
        }
    };
}
redacted_token!(OAuthOpaqueAccessToken);
redacted_token!(OAuthRefreshToken);

/// A stored consent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct OAuthConsent {
    #[serde(deserialize_with = "required_id")]
    pub id: String,
    pub client_id: String,
    #[serde(default, deserialize_with = "id")]
    pub user_id: Option<String>,
    pub resources: Option<Vec<String>>,
    pub reference_id: Option<String>,
    pub requested_user_info_claims: Option<Vec<String>>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, with = "date")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "date")]
    pub updated_at: Option<DateTime<Utc>>,
}

fn id_text(value: Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(id_text(Value::deserialize(d)?))
}

fn required_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    id_text(Value::deserialize(d)?).ok_or_else(|| serde::de::Error::custom("missing id"))
}

fn confirmation<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Confirmation>, D::Error> {
    let value = match Value::deserialize(d)? {
        Value::Null => return Ok(None),
        Value::String(text) => serde_json::from_str(&text).map_err(serde::de::Error::custom)?,
        value => value,
    };
    serde_json::from_value(value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// Dates that a store may return as text or as a number.
mod date {
    use super::{DateTime, Deserialize, Utc, Value};

    #[allow(clippy::ref_option)]
    pub(super) fn serialize<S: serde::Serializer>(
        date: &Option<DateTime<Utc>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match date {
            Some(date) => s.serialize_str(&better_auth_core::db::format_date(date)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        Ok(crate::utils::normalize_timestamp_value(
            &Value::deserialize(d)?,
        ))
    }
}

/// What an authorization code stands for.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationValue {
    /// Always `authorization_code`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The parameters of the authorization request.
    pub query: IndexMap<String, Value>,
    /// The session the user authorized the client with.
    pub session_id: String,
    /// The user.
    pub user_id: String,
    /// The authorized resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Vec<String>>,
    /// The reference the consent belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
    /// When the user signed in, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<f64>,
}

impl VerificationValue {
    /// A text parameter of the authorization request.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).and_then(Value::as_str)
    }
}

impl fmt::Debug for VerificationValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationValue")
            .field("user_id", &self.user_id)
            .field("query", &self.query.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// A response of [`ClientMetadataResourceFetch`].
#[derive(Clone)]
pub struct FetchedResource {
    /// The HTTP status.
    pub status: u16,
    /// The response headers.
    pub headers: HeaderMap,
    /// The body, of at most the requested size.
    pub body: Vec<u8>,
}

/// Why a client metadata resource could not be read.
#[derive(Debug, Clone, thiserror::Error)]
pub enum FetchFailure {
    /// The network failed in a way that may pass.
    #[error("{0}")]
    Transient(String),
    /// This server refused to start the request for lack of capacity.
    #[error("{0}")]
    Capacity(String),
    /// The body is larger than allowed.
    #[error("response body exceeds {0} bytes")]
    TooLarge(usize),
    /// The request was refused or cannot succeed.
    #[error("{0}")]
    Refused(String),
}

/// A request for a client metadata resource, such as a JWK Set.
#[derive(Clone)]
pub struct ResourceFetchRequest {
    /// The resource.
    pub url: Url,
    /// The method.
    pub method: Method,
    /// The request headers.
    pub headers: HeaderMap,
    /// The form to send, if any.
    pub body: Option<String>,
    /// The largest body to read. With `0` the body is ignored.
    pub max_bytes: usize,
}

/// Sends the outbound requests of the provider, such as those of
/// the source that discovered a client.
#[async_trait::async_trait]
pub trait ClientMetadataResourceFetch: Send + Sync {
    /// Reads a resource without following redirects.
    async fn fetch(&self, request: ResourceFetchRequest) -> Result<FetchedResource, FetchFailure>;

    /// Whether logout tokens may also go to `http` servers at a loopback IP
    /// address. Only for tests.
    #[doc(hidden)]
    fn allows_insecure_loopback(&self) -> bool {
        false
    }
}

/// Resolves clients that did not register, such as those that publish a
/// metadata document.
#[async_trait::async_trait]
pub trait ClientDiscovery: Send + Sync {
    /// The unique id, which is stored with every client it resolves.
    fn id(&self) -> &str;

    /// Whether this source may know the client.
    fn matches(&self, client_id: &str) -> bool;

    /// Creates or refreshes the client.
    async fn resolve(
        &self,
        ctx: &SharedContext,
        provider: &Provider,
        client_id: &str,
        existing: Option<Client>,
    ) -> Result<Option<Client>>;

    /// How to read the resources a client of this source points to.
    fn metadata_resource_fetch(&self) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
        None
    }

    /// Whether a client may keep its keys on another origin.
    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        _ctx: &SharedContext,
        _client_id: &str,
        _jwks_uri: &str,
    ) -> Result<bool> {
        Ok(false)
    }

    /// For how many seconds stale keys may be used while their source fails.
    fn jwks_stale_if_error(&self) -> Option<f64> {
        None
    }

    /// Members to add to the discovery documents.
    fn discovery_metadata(&self) -> Claims {
        Claims::new()
    }
}

/// A client that proved its identity.
#[derive(Debug, Clone)]
pub struct OAuthAuthenticatedClient {
    /// The client id.
    pub client_id: String,
    /// The stored client.
    pub client: Client,
    /// How it authenticated.
    pub method: Option<String>,
    /// The key it proved to hold.
    pub confirmation: Option<Confirmation>,
}

/// Requirements for [`OAuthProviderApi::authenticate_client`].
#[derive(Debug, Clone, Default)]
pub struct OAuthClientAuthenticationRequest {
    /// Scopes the client must be allowed to request.
    pub scopes: Option<Vec<String>>,
    /// Whether public clients are rejected. Defaults to `true`.
    pub require_credentials: Option<bool>,
}

/// The tokens to issue.
#[derive(Clone, Default)]
#[allow(missing_docs)]
pub struct OAuthTokenIssueParams {
    pub client: Client,
    pub scopes: Vec<String>,
    pub user: Option<User>,
    pub reference_id: Option<String>,
    pub session_id: Option<String>,
    pub nonce: Option<String>,
    pub refresh_token: Option<OAuthRefreshToken>,
    pub auth_time: Option<DateTime<Utc>>,
    pub verification_value: Option<VerificationValue>,
    pub resources: Option<Vec<String>>,
    /// The resources a new refresh token may be used for.
    pub original_resources: Option<Vec<String>>,
    pub requested_user_info_claims: Option<Vec<String>>,
    pub access_token_claims: Option<Claims>,
    pub id_token_claims: Option<Claims>,
    /// Members to add to the token response.
    pub token_response: Option<Claims>,
    pub confirmation: Option<Confirmation>,
}

/// The input of a grant handler.
#[derive(Clone)]
pub struct OAuthExtensionGrantHandlerInput {
    /// The token request.
    pub ctx: SharedContext,
    /// The provider and its options.
    pub opts: Provider,
    /// The requested grant type.
    pub grant_type: String,
    /// Operations of the provider.
    pub provider: OAuthProviderApi,
}

/// Issues tokens for a custom grant type.
pub type OAuthExtensionGrantHandler =
    AsyncCallback<OAuthExtensionGrantHandlerInput, OAuthTokenResponse>;

/// The input of a client authentication strategy.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct OAuthClientAuthenticationInput {
    pub ctx: SharedContext,
    pub opts: Provider,
    pub assertion: String,
    pub assertion_type: String,
    pub client_id: Option<String>,
    pub expected_audience: Option<String>,
}

/// The client an assertion authenticates.
#[derive(Debug, Clone, Default)]
pub struct OAuthClientAuthenticationResult {
    /// The client id.
    pub client_id: String,
    /// The key the client proved to hold.
    pub confirmation: Option<Confirmation>,
}

/// Verifies a kind of client assertion.
#[derive(Clone)]
pub struct OAuthClientAuthenticationStrategy {
    /// The assertion types, or the method name when unset.
    pub assertion_types: Option<Vec<String>>,
    /// Verifies an assertion.
    pub authenticate:
        AsyncCallback<OAuthClientAuthenticationInput, OAuthClientAuthenticationResult>,
}

/// A discovery document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataType {
    /// RFC 8414 metadata.
    OAuthAuthorizationServer,
    /// OpenID Connect Discovery metadata.
    OpenIdConfiguration,
}

impl MetadataType {
    /// The well-known name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OAuthAuthorizationServer => "oauth-authorization-server",
            Self::OpenIdConfiguration => "openid-configuration",
        }
    }
}

/// The input of a metadata extension.
pub struct OAuthMetadataExtensionInput<'a> {
    /// The request.
    pub ctx: &'a AuthEndpointContext,
    /// The provider and its options.
    pub opts: &'a Provider,
    /// The requested document.
    pub kind: MetadataType,
    /// The document without extensions.
    pub document: &'a Claims,
}

/// The input of access and ID token claim extensions.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct OAuthClaimExtensionInput {
    pub ctx: SharedContext,
    pub opts: Provider,
    pub user: Option<User>,
    pub client: Client,
    pub scopes: Vec<String>,
    pub grant_type: Option<String>,
    pub reference_id: Option<String>,
    pub session_id: Option<String>,
    pub resources: Option<Vec<String>>,
    pub metadata: Option<Claims>,
}

/// The input of UserInfo claim extensions.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct OAuthUserInfoExtensionInput {
    pub ctx: SharedContext,
    pub opts: Provider,
    pub user: User,
    pub scopes: Vec<String>,
    pub jwt: Claims,
    pub client: Option<Client>,
    pub requested_claims: Vec<String>,
}

/// Contributes claims.
#[derive(Clone, Default)]
#[allow(missing_docs)]
pub struct OAuthClaimExtensions {
    pub access_token: Option<AsyncCallback<OAuthClaimExtensionInput, Claims>>,
    pub id_token: Option<AsyncCallback<OAuthClaimExtensionInput, Claims>>,
    pub user_info: Option<AsyncCallback<OAuthUserInfoExtensionInput, Claims>>,
}

/// Contributes members to a discovery document.
pub type MetadataExtensionFn =
    Callback<dyn Fn(&OAuthMetadataExtensionInput<'_>) -> Claims + Send + Sync>;

/// What another plugin adds to the provider.
#[derive(Clone, Default)]
pub struct OAuthProviderExtension {
    /// Handlers by grant type, which must be absolute URIs.
    pub grants: IndexMap<String, OAuthExtensionGrantHandler>,
    /// Strategies by token endpoint authentication method.
    pub client_authentication: IndexMap<String, OAuthClientAuthenticationStrategy>,
    /// Members for the discovery documents. Existing ones are kept.
    pub metadata: Option<MetadataExtensionFn>,
    /// Claims.
    pub claims: OAuthClaimExtensions,
    /// Sources of clients that did not register.
    pub client_discovery: Vec<Arc<dyn ClientDiscovery>>,
}

impl fmt::Debug for OAuthProviderExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthProviderExtension")
            .field("grants", &self.grants.keys().collect::<Vec<_>>())
            .field(
                "client_authentication",
                &self.client_authentication.keys().collect::<Vec<_>>(),
            )
            .field(
                "client_discovery",
                &self
                    .client_discovery
                    .iter()
                    .map(|d| d.id())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// What an initial access token allows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitialAccessTokenAuthorization {
    /// The owner of the registered client.
    pub reference_id: Option<String>,
}

/// The input of [`OAuthOptions::validate_initial_access_token`].
#[derive(Clone)]
#[allow(missing_docs)]
pub struct InitialAccessTokenInput {
    pub initial_access_token: String,
    pub headers: HeaderMap,
    pub client_metadata: Claims,
}

/// When something ends.
#[derive(Debug, Clone, PartialEq)]
pub enum Expiration {
    /// After this many seconds.
    Seconds(i64),
    /// After a duration such as `1h`.
    Duration(String),
    /// At this time.
    At(DateTime<Utc>),
}

impl Expiration {
    /// The end in seconds since the epoch, for something that starts at `iat`.
    ///
    /// # Errors
    ///
    /// Fails for a malformed duration.
    pub fn resolve(&self, iat: i64) -> Result<i64> {
        Ok(match self {
            Self::Seconds(seconds) => iat + seconds,
            Self::Duration(text) => {
                iat + better_auth_utils::time::sec(text)
                    .map_err(better_auth_core::error::Error::other)?
            }
            Self::At(date) => date.timestamp(),
        })
    }
}

/// Input of [`OAuthOptions::validate_redirect_uri`].
#[derive(Debug, Clone)]
pub struct RedirectUriInput {
    /// The requested URI.
    pub redirect_uri: String,
    /// The registered URIs.
    pub registered_uris: Vec<String>,
    /// What the default comparison decided.
    pub default_result: bool,
}

/// A user, their session, and what a client requests.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct InteractionInput {
    pub headers: HeaderMap,
    pub user: User,
    pub session: Session,
    pub scopes: Vec<String>,
    /// Whether the user comes back from the post-login page.
    pub is_continuation: bool,
}

/// The names of headers, whose values can hold credentials.
fn header_names(headers: &HeaderMap) -> Vec<&str> {
    headers.keys().map(http::HeaderName::as_str).collect()
}

impl std::fmt::Debug for InteractionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractionInput")
            .field("headers", &header_names(&self.headers))
            .field("user_id", &self.user.id)
            .field("scopes", &self.scopes)
            .field("is_continuation", &self.is_continuation)
            .finish_non_exhaustive()
    }
}

/// Where a user who has to sign up first goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignupRedirect {
    /// Nowhere: the request continues.
    No,
    /// To the configured page.
    Default,
    /// To this page.
    Page(String),
}

/// The registration step.
#[derive(Debug, Clone, Default)]
pub struct SignupOptions {
    /// The page. Defaults to the login page.
    pub page: Option<String>,
    /// Whether a signed-in user has to complete their registration.
    pub should_redirect: Option<AsyncCallback<InteractionInput, SignupRedirect>>,
}

/// The account selection step.
#[derive(Debug, Clone)]
pub struct SelectAccountOptions {
    /// The page. `prompt=select_account` is refused without one.
    pub page: Option<String>,
    /// Whether the user has to select an account.
    pub should_redirect: AsyncCallback<InteractionInput, bool>,
}

/// A step after sign-in, such as the selection of an organization.
#[derive(Debug, Clone)]
pub struct PostLoginOptions {
    /// The page.
    pub page: String,
    /// The reference a consent belongs to.
    pub consent_reference_id: AsyncCallback<ConsentReferenceInput, Option<String>>,
    /// Whether the user has to complete the step.
    pub should_redirect: AsyncCallback<InteractionInput, bool>,
}

/// Input of [`PostLoginOptions::consent_reference_id`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct ConsentReferenceInput {
    pub user: User,
    pub session: Session,
    pub scopes: Vec<String>,
}

/// A decoded refresh token.
#[derive(Clone, Default)]
pub struct DecodedRefreshToken {
    /// The session the token was issued for.
    pub session_id: Option<String>,
    /// The token.
    pub token: String,
}

/// How refresh tokens look to clients.
#[derive(Debug, Clone)]
pub struct FormatRefreshToken {
    /// Encodes a token with the id of its session.
    pub encrypt: AsyncCallback<(String, Option<String>), String>,
    /// Decodes a token.
    pub decrypt: AsyncCallback<String, DecodedRefreshToken>,
}

/// How client secrets are stored.
#[derive(Debug, Clone)]
pub enum StoreClientSecret {
    /// As a SHA-256 digest.
    Hashed,
    /// Encrypted with the secret of the instance.
    Encrypted,
    /// With a custom hash.
    CustomHash {
        /// Hashes a secret.
        hash: AsyncCallback<String, String>,
        /// Verifies a secret against its hash. Compares hashes when unset.
        verify: Option<AsyncCallback<(String, String), bool>>,
    },
    /// With a custom encryption.
    CustomEncryption {
        /// Encrypts a secret.
        encrypt: AsyncCallback<String, String>,
        /// Decrypts a stored secret.
        decrypt: AsyncCallback<String, String>,
    },
}

/// How tokens and codes are stored.
#[derive(Debug, Clone, Default)]
pub enum StoreTokens {
    /// As a SHA-256 digest.
    #[default]
    Hashed,
    /// With a custom hash.
    CustomHash(AsyncCallback<(String, StoreTokenType), String>),
}

/// Input of [`OAuthOptions::custom_user_info_claims`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct UserInfoClaimsInput {
    pub user: User,
    pub scopes: Vec<String>,
    pub jwt: Claims,
    pub requested_claims: Vec<String>,
}

/// Input of [`OAuthOptions::custom_id_token_claims`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct IdTokenClaimsInput {
    pub user: User,
    pub scopes: Vec<String>,
    pub metadata: Option<Claims>,
}

/// Input of [`OAuthOptions::custom_access_token_claims`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct CustomAccessTokenClaimsInput {
    pub user: Option<User>,
    pub reference_id: Option<String>,
    pub scopes: Vec<String>,
    pub resources: Option<Vec<String>>,
    pub metadata: Option<Claims>,
}

/// Input of [`OAuthOptions::custom_token_response_fields`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct TokenResponseFieldsInput {
    pub grant_type: String,
    pub user: Option<User>,
    pub scopes: Vec<String>,
    pub metadata: Option<Claims>,
    pub verification_value: Option<VerificationValue>,
}

/// Overrides of the discovery documents.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct AdvertisedMetadata {
    pub scopes_supported: Option<Vec<String>>,
    pub claims_supported: Option<Vec<String>>,
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// Prefixes of issued values, which secret scanners can recognize.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct Prefixes {
    pub opaque_access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub client_secret: Option<String>,
}

/// The rate limit of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EndpointRateLimit {
    /// The default limit.
    #[default]
    Default,
    /// No limit.
    Disabled,
    /// A custom limit.
    Limit {
        /// The window in seconds.
        window: u64,
        /// The number of requests in a window.
        max: u64,
    },
}

/// Rate limits by endpoint.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct RateLimits {
    pub token: EndpointRateLimit,
    pub authorize: EndpointRateLimit,
    pub introspect: EndpointRateLimit,
    pub revoke: EndpointRateLimit,
    pub register: EndpointRateLimit,
    pub rotate_client_keys: EndpointRateLimit,
    pub userinfo: EndpointRateLimit,
}

/// Input of [`OAuthOptions::request_uri_resolver`].
#[derive(Clone)]
#[allow(missing_docs)]
pub struct RequestUriInput {
    pub request_uri: String,
    pub client_id: String,
    pub ctx: SharedContext,
}

/// Settings of DPoP proofs.
#[derive(Debug, Clone, Default)]
pub struct DpopOptions {
    /// How old a proof may be, in seconds.
    pub proof_max_age_seconds: Option<i64>,
    /// The accepted algorithms.
    pub signing_algorithms: Option<Vec<String>>,
}

/// What a user wants to do with clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ClientAction {
    Create,
    Read,
    Update,
    Delete,
    List,
    Rotate,
    ConfigureClientCredentialsScopes,
}

/// What a user wants to do with resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ResourceAction {
    Create,
    Read,
    Update,
    Delete,
    List,
    Link,
    Unlink,
}

/// Input of [`OAuthOptions::client_privileges`].
#[derive(Clone)]
#[allow(missing_docs)]
pub struct ClientPrivilegesInput {
    pub headers: HeaderMap,
    pub action: ClientAction,
    pub user: Option<User>,
    pub session: Option<Session>,
    pub client_id: Option<String>,
}

impl std::fmt::Debug for ClientPrivilegesInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientPrivilegesInput")
            .field("headers", &header_names(&self.headers))
            .field("action", &self.action)
            .field("user_id", &self.user.as_ref().map(|user| &user.id))
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Input of [`OAuthOptions::resource_privileges`].
#[derive(Clone)]
#[allow(missing_docs)]
pub struct ResourcePrivilegesInput {
    pub headers: HeaderMap,
    pub action: ResourceAction,
    pub user: Option<User>,
    pub session: Option<Session>,
    pub resource_id: Option<String>,
}

impl std::fmt::Debug for ResourcePrivilegesInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourcePrivilegesInput")
            .field("headers", &header_names(&self.headers))
            .field("action", &self.action)
            .field("user_id", &self.user.as_ref().map(|user| &user.id))
            .field("resource_id", &self.resource_id)
            .finish_non_exhaustive()
    }
}

/// Input of [`OAuthOptions::client_reference`].
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct ClientReferenceInput {
    pub user: Option<User>,
    pub session: Option<Session>,
}

/// How configured resources update stored ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceSeedMode {
    /// Stored resources are not changed.
    #[default]
    InsertOnly,
    /// Configured fields are updated.
    Merge,
    /// Every field is updated.
    Overwrite,
}

/// How often resources are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceSeedScope {
    /// Once per database adapter.
    #[default]
    Adapter,
    /// Once per process.
    Process,
}

/// The application type of a client that registers without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultApplicationType {
    /// A web application.
    Web,
    /// A native application.
    Native,
    /// Decided by the redirect URIs.
    Infer,
}

/// Decides synchronously about a URL.
pub type UrlPredicate = Callback<dyn Fn(&Url) -> bool + Send + Sync>;
/// Generates a client id or secret.
pub type GenerateFn = Callback<dyn Fn() -> String + Send + Sync>;

/// The options of the provider.
#[derive(Clone, Default)]
pub struct OAuthOptions {
    /// Custom table and column names.
    pub schema: Option<better_auth_plugins_web::PluginSchemaOverrides>,
    /// The supported scopes. Defaults to
    /// [`DEFAULT_OAUTH_SCOPES`](crate::DEFAULT_OAUTH_SCOPES).
    pub scopes: Option<Vec<String>>,
    /// Rejects authorization requests without the `openid` scope.
    pub require_open_id: bool,
    /// Decides whether a redirect URI is accepted.
    pub validate_redirect_uri: Option<AsyncCallback<RedirectUriInput, bool>>,
    /// Accepts specific HTTP redirect URIs that do not use loopback hosts.
    pub allow_insecure_redirect_uri: Option<UrlPredicate>,
    /// Resources to store at startup.
    pub resources: Vec<OAuthResourceInput>,
    /// How `resources` update stored ones.
    pub resource_seed_mode: ResourceSeedMode,
    /// How often `resources` are written.
    pub resource_seed_scope: ResourceSeedScope,
    /// Identifiers of resources to keep in memory.
    pub cached_resources: Vec<String>,
    /// Whether clients must be linked to a resource. Defaults to `true`.
    pub enforce_per_client_resources: Option<bool>,
    /// Resources every registered client is linked to.
    pub client_registration_default_resources: Option<Vec<String>>,
    /// Resources a registration may request.
    pub client_registration_allowed_resources: Option<Vec<String>>,
    /// Decides whether a resource identifier is valid.
    pub identifier_validator: Option<AsyncCallback<String, bool>>,
    /// Decides who manages resources.
    pub resource_privileges: Option<AsyncCallback<ResourcePrivilegesInput, Option<bool>>>,
    /// Ids of clients to keep in memory. They cannot be changed by requests.
    pub cached_trusted_clients: Vec<String>,
    /// The lifetime of access tokens in seconds. Defaults to one hour.
    pub access_token_expires_in: Option<i64>,
    /// The lifetime of client credentials tokens in seconds. Defaults to one
    /// hour.
    pub m2m_access_token_expires_in: Option<i64>,
    /// The lifetime of ID tokens in seconds. Defaults to ten hours.
    pub id_token_expires_in: Option<i64>,
    /// The lifetime of refresh tokens in seconds. Defaults to 30 days.
    pub refresh_token_expires_in: Option<i64>,
    /// For how many seconds a repeated rotation returns the same tokens.
    pub refresh_token_reuse_interval: Option<i64>,
    /// The lifetime of authorization codes in seconds. Defaults to 10 minutes.
    pub code_expires_in: Option<i64>,
    /// The lifetime of the signed query the pages receive. Defaults to
    /// `code_expires_in`.
    pub signed_query_expires_in: Option<i64>,
    /// Shorter access token lifetimes by scope.
    pub scope_expirations: Option<IndexMap<String, Expiration>>,
    /// The longest accepted lifetime of a client assertion in seconds.
    /// Defaults to 5 minutes.
    pub assertion_max_lifetime: Option<i64>,
    /// The tolerated clock difference for client assertions in seconds, of at
    /// most one minute.
    pub assertion_clock_tolerance: Option<i64>,
    /// Lets clients replace their own keys.
    pub allow_client_key_rotation: bool,
    /// Lets the login page read the public fields of a client.
    pub allow_public_client_prelogin: bool,
    /// Lets anyone register a public client.
    pub allow_unauthenticated_client_registration: bool,
    /// Enables dynamic client registration.
    pub allow_dynamic_client_registration: bool,
    /// Verifies initial access tokens. `None` rejects the token.
    pub validate_initial_access_token:
        Option<AsyncCallback<InitialAccessTokenInput, Option<InitialAccessTokenAuthorization>>>,
    /// Extensions. Other plugins add more with
    /// [`extend_oauth_provider`](crate::extend_oauth_provider).
    pub extensions: Vec<Arc<OAuthProviderExtension>>,
    /// The scopes of a client that registers without any.
    pub client_registration_default_scopes: Option<Vec<String>>,
    /// Further scopes a registration may request.
    pub client_registration_allowed_scopes: Option<Vec<String>>,
    /// Whether registered confidential clients must use PKCE.
    pub client_registration_require_pkce: Option<bool>,
    /// The type of a client that registers without one.
    pub client_registration_default_application_type: Option<DefaultApplicationType>,
    /// When the secret of a registered client expires.
    pub client_registration_client_secret_expiration: Option<Expiration>,
    /// The reference that owns the clients a user creates.
    pub client_reference: Option<AsyncCallback<ClientReferenceInput, Option<String>>>,
    /// Decides who manages clients.
    pub client_privileges: Option<AsyncCallback<ClientPrivilegesInput, Option<bool>>>,
    /// The supported grant types.
    pub grant_types: Option<Vec<String>>,
    /// The login page.
    pub login_page: String,
    /// The consent page.
    pub consent_page: String,
    /// The registration step.
    pub signup: Option<SignupOptions>,
    /// The account selection step.
    pub select_account: Option<SelectAccountOptions>,
    /// A step after sign-in.
    pub post_login: Option<PostLoginOptions>,
    /// How refresh tokens look to clients.
    pub format_refresh_token: Option<FormatRefreshToken>,
    /// How client secrets are stored. Hashed by default, or encrypted without
    /// the JWT plugin.
    pub store_client_secret: Option<StoreClientSecret>,
    /// How tokens are stored.
    pub store_tokens: StoreTokens,
    /// Adds claims to UserInfo responses.
    pub custom_user_info_claims: Option<AsyncCallback<UserInfoClaimsInput, Claims>>,
    /// Adds claims to ID tokens.
    pub custom_id_token_claims: Option<AsyncCallback<IdTokenClaimsInput, Claims>>,
    /// Adds claims to access tokens.
    pub custom_access_token_claims: Option<AsyncCallback<CustomAccessTokenClaimsInput, Claims>>,
    /// Adds members to token responses.
    pub custom_token_response_fields: Option<AsyncCallback<TokenResponseFieldsInput, Claims>>,
    /// Overrides of the discovery documents.
    pub advertised_metadata: Option<AdvertisedMetadata>,
    /// Prefixes of issued values.
    pub prefix: Prefixes,
    /// Generates client ids.
    pub generate_client_id: Option<GenerateFn>,
    /// Generates client secrets.
    pub generate_client_secret: Option<GenerateFn>,
    /// Generates opaque access tokens.
    pub generate_opaque_access_token: Option<AsyncCallback<(), String>>,
    /// Generates refresh tokens.
    pub generate_refresh_token: Option<AsyncCallback<(), String>>,
    /// Works without the JWT plugin: access tokens are opaque and ID tokens are
    /// signed with client secrets.
    pub disable_jwt_plugin: bool,
    /// Rate limits.
    pub rate_limit: RateLimits,
    /// The secret of pairwise subject identifiers, of at least 32 characters.
    pub pairwise_secret: Option<String>,
    /// Resolves a `request_uri` to its parameters. `None` rejects it.
    pub request_uri_resolver:
        Option<AsyncCallback<RequestUriInput, Option<IndexMap<String, String>>>>,
    /// Settings of DPoP proofs.
    pub dpop: DpopOptions,
    /// Sends the requests for the keys of registered clients and the logout
    /// notifications. Defaults to an HTTP client that refuses redirects.
    pub fetch: Option<Arc<dyn ClientMetadataResourceFetch>>,
}

impl fmt::Debug for OAuthOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthOptions")
            .field("scopes", &self.scopes)
            .field("resources", &self.resources)
            .field("grant_types", &self.grant_types)
            .field("login_page", &self.login_page)
            .field("consent_page", &self.consent_page)
            .field("extensions", &self.extensions)
            .field("disable_jwt_plugin", &self.disable_jwt_plugin)
            .field(
                "pairwise_secret",
                &self.pairwise_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}
