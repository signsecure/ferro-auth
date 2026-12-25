//! Generic OAuth 2.0 / OIDC plugin.
//!
//! Registers arbitrary OAuth 2.0 / OIDC providers as first-class social providers
//! (working through `/sign-in/social`, `/callback/:id`, `/link-social`, `/get-access-token`,
//! and `/account-info`) and also exposes `/sign-in/oauth2`, `/oauth2/callback/:providerId`,
//! and `/oauth2/link` aliases.
//!
//! Ported from `packages/better-auth/src/plugins/generic-oauth/`.

pub mod providers;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use better_auth::api::routes::session::session_middleware;
use better_auth::cookies::set_session_cookie;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::define_error_codes;
use better_auth_core::error::{BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, Callback, EndSessionUrlInput, EndpointDef, EndpointMetadata,
    GetUserInfoInput, HookEndpointContext, HttpMethod, MiddlewareOutcome, OAuth2Tokens,
    OAuth2UserInfo, OAuthAccountKeyContext, OAuthRefreshContext, Plugin, PluginHook, PluginHooks,
    PluginInit, ProviderAuthUrlInput, ProviderInfo, ProviderUserInfo, ProviderValidateCodeInput,
    SocialProvider, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, IdTokenJwksConfig, Jwks, JwksResolver, OAuth2Error,
    OAuth2Tokens as OAuth2CrateTokens, OAuthIdTokenConfig, ProviderOptions,
    RefreshAccessTokenParams, TokenEndpointAuth, TokenEndpointSecretAuthentication,
    ValidateAuthorizationCodeParams, apply_default_access_token_expiry, create_authorization_url,
    decode_jwt_payload, parse_string_boolean, refresh_access_token, validate_authorization_code,
    verify_id_token,
};
use better_auth_social_providers::oauth2::{
    GenerateStateOptions, HandleOAuthUserInfo, LinkOAuthAccount, MissingEmailSource,
    OAuthAccountData, OAuthCallbackInput, StateLink, encrypt_link_session_token,
    exchange_oauth_callback, generate_id_token_nonce, generate_state, get_oauth_callback_path,
    handle_oauth_user_info, link_oauth_account, missing_email_log_message,
    oauth_callback_error_codes as cb_codes, parse_state, redirect_on_error,
    resolve_oauth_account_fields,
};
use http::StatusCode;
use http::header::LOCATION;
use indexmap::IndexMap;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use url::Url;

use crate::common::{body_flag, body_str, fail, redirect, require_session};

pub use providers::{
    Auth0Options, BaseOAuthProviderOptions, GumroadOptions, KeycloakOptions, LineOptions,
    MicrosoftEntraIdOptions, OktaOptions, PatreonOptions, auth0, gumroad, hubspot, keycloak, line,
    microsoft_entra_id, okta, patreon, slack, yandex,
};

const DISCOVERY_RETRY_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_OAUTH_HTTP_TIMEOUT_MS: u64 = 10_000;
/// Maximum allowed response body size for outbound OAuth discovery, JWKS, and UserInfo calls (5 MiB).
pub(crate) const MAX_OAUTH_HTTP_RESPONSE_BYTES: usize = 5 * 1024 * 1024;

define_error_codes! {
    /// Error codes returned by the generic OAuth plugin.
    pub struct GenericOAuthErrorCodes;
    /// Generic OAuth error codes.
    pub const GENERIC_OAUTH_ERROR_CODES;
    {
        INVALID_OAUTH_CONFIGURATION: "Invalid OAuth configuration",
        TOKEN_URL_NOT_FOUND: "Invalid OAuth configuration. Token URL not found.",
    }
}

/// Raw profile returned by a generic OAuth provider's `get_user_info` or discovery `userinfo_endpoint`.
#[derive(Debug, Clone, Default)]
pub struct GenericOAuthUserInfo {
    /// Plain OAuth provider user identifier.
    pub id: Option<String>,
    /// OIDC subject (`sub`).
    pub sub: Option<String>,
    /// Email address.
    pub email: Option<String>,
    /// Display name.
    pub name: Option<String>,
    /// Avatar URL.
    pub image: Option<String>,
    /// Whether the email address is verified.
    pub email_verified: bool,
    /// Raw JSON profile returned by the provider.
    pub raw: Value,
}

/// Custom refresh-token parameter supplier (static map or async per-request callback).
#[derive(Clone)]
pub enum RefreshTokenParams {
    /// Fixed extra form parameters merged into refresh token requests.
    Static(IndexMap<String, String>),
    /// Dynamic callback evaluated at refresh time with the triggering request context.
    Dynamic(AsyncCallback<Option<OAuthRefreshContext>, Option<IndexMap<String, String>>>),
}

impl std::fmt::Debug for RefreshTokenParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static(m) => f.debug_tuple("Static").field(m).finish(),
            Self::Dynamic(_) => f.write_str("Dynamic(<fn>)"),
        }
    }
}

/// Configuration for a single generic OAuth 2.0 / OIDC provider.
#[derive(Clone, Default)]
pub struct GenericOAuthConfig {
    /// Unique provider ID.
    pub provider_id: String,
    /// Optional human-readable display name (defaults to `provider_id`).
    pub name: Option<String>,
    /// Custom account subject resolver.
    pub account_subject: Option<AsyncCallback<OAuthAccountKeyContext, String>>,
    /// OIDC discovery document URL (`/.well-known/openid-configuration`).
    pub discovery_url: Option<String>,
    /// Require discovery to provide `issuer` and `jwks_uri` for verified ID tokens.
    pub require_id_token_verification: bool,
    /// Explicit authorization endpoint URL.
    pub authorization_url: Option<String>,
    /// Explicit token endpoint URL.
    pub token_url: Option<String>,
    /// Explicit userinfo endpoint URL.
    pub user_info_url: Option<String>,
    /// RP-initiated logout endpoint URL.
    pub end_session_endpoint: Option<String>,
    /// Default post-logout redirect URI.
    pub post_logout_redirect_uri: Option<String>,
    /// Disables automatic provider logout on sign-out.
    pub disable_provider_logout: bool,
    /// OAuth client ID.
    pub client_id: String,
    /// OAuth client secret.
    pub client_secret: Option<String>,
    /// Token endpoint authentication strategy (e.g. `private_key_jwt`).
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    /// OAuth scopes.
    pub scopes: Vec<String>,
    /// Custom redirect URI override.
    pub redirect_uri: Option<String>,
    /// OAuth response type (defaults to `"code"`).
    pub response_type: Option<String>,
    /// OAuth response mode (`query` or `form_post`).
    pub response_mode: Option<String>,
    /// Prompt parameter for the authorization request.
    pub prompt: Option<String>,
    /// Enable PKCE (`S256`). Defaults to `true`.
    pub pkce: Option<bool>,
    /// Access type (e.g. `"offline"`).
    pub access_type: Option<String>,
    /// Fallback access-token lifetime in seconds when the provider omits `expires_in`.
    pub access_token_expires_in: Option<i64>,
    /// Custom token exchange handler.
    pub get_token: Option<AsyncCallback<ProviderValidateCodeInput, OAuth2Tokens>>,
    /// Custom userinfo fetcher.
    pub get_user_info: Option<AsyncCallback<OAuth2Tokens, Option<GenericOAuthUserInfo>>>,
    /// Custom profile-to-user field mapper.
    pub map_profile_to_user: Option<AsyncCallback<GenericOAuthUserInfo, Map<String, Value>>>,
    /// Additional query parameters merged into the authorization URL.
    pub authorization_url_params: IndexMap<String, String>,
    /// Additional form parameters merged into the token request.
    pub token_url_params: IndexMap<String, String>,
    /// Additional form parameters merged into token refresh requests.
    pub refresh_token_params: Option<RefreshTokenParams>,
    /// Disable implicit sign-up for new users (require `requestSignUp: true`).
    pub disable_implicit_sign_up: bool,
    /// Disable sign-up completely.
    pub disable_sign_up: bool,
    /// Token endpoint secret authentication (`basic` or `post`).
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    /// Custom headers for discovery (and same-origin JWKS) requests.
    pub discovery_headers: Option<IndexMap<String, String>>,
    /// Explicit list of additional trusted JWKS origins (e.g. `https://keys.example.com`)
    /// allowed when discovery `jwks_uri` is hosted on a different origin from `discovery_url`.
    pub trusted_jwks_origins: Vec<String>,
    /// Custom headers for token exchange and refresh requests.
    pub authorization_headers: Option<IndexMap<String, String>>,
    /// Override user info on every sign-in.
    pub override_user_info: bool,
    /// Require verified email before issuing a session.
    pub require_email_verification: bool,
    /// Accept IdP-initiated stateless callbacks.
    pub allow_idp_initiated: bool,
    /// Disable OIDC `nonce` binding for discovered `id_token` verification.
    pub disable_id_token_nonce_binding: bool,
}

impl GenericOAuthConfig {
    /// Creates a minimal configuration with `provider_id` and `client_id`.
    pub fn new(provider_id: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            client_id: client_id.into(),
            ..Default::default()
        }
    }
}

impl std::fmt::Debug for GenericOAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenericOAuthConfig")
            .field("provider_id", &self.provider_id)
            .field("name", &self.name)
            .field("discovery_url", &self.discovery_url)
            .field("authorization_url", &self.authorization_url)
            .field("token_url", &self.token_url)
            .field("user_info_url", &self.user_info_url)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("pkce", &self.pkce)
            .finish_non_exhaustive()
    }
}

/// Options for the [`generic_oauth`] plugin.
#[derive(Debug, Clone, Default)]
pub struct GenericOAuthOptions {
    /// Configured generic OAuth / OIDC providers.
    pub config: Vec<GenericOAuthConfig>,
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    issuer: Option<String>,
    jwks_uri: Option<String>,
    end_session_endpoint: Option<String>,
    id_token_signing_alg_values_supported: Option<Vec<String>>,
    authorization_response_iss_parameter_supported: Option<bool>,
}

fn is_secretless_token_endpoint_auth(auth: Option<&TokenEndpointAuth>) -> bool {
    matches!(
        auth,
        Some(TokenEndpointAuth::PrivateKeyJwt { .. } | TokenEndpointAuth::None)
    )
}

fn is_client_secret_token_endpoint_auth(auth: Option<&TokenEndpointAuth>) -> bool {
    matches!(
        auth,
        Some(TokenEndpointAuth::ClientSecretBasic | TokenEndpointAuth::ClientSecretPost)
    )
}

fn validate_static_config(c: &GenericOAuthConfig) -> Result<()> {
    let has_secret = c
        .client_secret
        .as_deref()
        .is_some_and(|secret| !secret.is_empty());
    if has_secret && is_secretless_token_endpoint_auth(c.token_endpoint_auth.as_ref()) {
        let method = match c.token_endpoint_auth.as_ref() {
            Some(TokenEndpointAuth::PrivateKeyJwt { .. }) => "private_key_jwt",
            Some(TokenEndpointAuth::None) => "none",
            _ => "",
        };
        return Err(Error::msg(format!(
            "Provider \"{}\": tokenEndpointAuth.method \"{method}\" cannot be combined with clientSecret",
            c.provider_id
        )));
    }
    if !has_secret && is_client_secret_token_endpoint_auth(c.token_endpoint_auth.as_ref()) {
        let method = match c.token_endpoint_auth.as_ref() {
            Some(TokenEndpointAuth::ClientSecretBasic) => "client_secret_basic",
            Some(TokenEndpointAuth::ClientSecretPost) => "client_secret_post",
            _ => "",
        };
        return Err(Error::msg(format!(
            "Provider \"{}\": tokenEndpointAuth.method \"{method}\" requires clientSecret",
            c.provider_id
        )));
    }
    if !has_secret
        && c.token_endpoint_auth.is_none()
        && c.authentication == Some(TokenEndpointSecretAuthentication::Basic)
    {
        return Err(Error::msg(format!(
            "Provider \"{}\": authentication \"basic\" requires clientSecret",
            c.provider_id
        )));
    }
    if c.require_id_token_verification && c.discovery_url.is_none() {
        return Err(Error::msg(format!(
            "Provider \"{}\": requires verified ID tokens, but discovery did not provide a usable issuer and jwks_uri.",
            c.provider_id
        )));
    }
    Ok(())
}

/// Builds the shared outbound HTTP client for OAuth discovery, JWKS, and UserInfo calls.
///
/// Enforces an explicit timeout and refuses all HTTP redirects (`Policy::none()`).
pub(crate) fn build_outbound_http_client(timeout_ms: Option<u64>) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(
            timeout_ms.unwrap_or(DEFAULT_OAUTH_HTTP_TIMEOUT_MS),
        ))
        .build()
        .map_err(Error::other)
}

/// Reads an HTTP response body while enforcing a strict byte limit.
pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(Error::msg(format!(
            "Outbound OAuth HTTP response exceeded maximum allowed size of {max_bytes} bytes"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(Error::other)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Error::msg(format!(
                "Outbound OAuth HTTP response exceeded maximum allowed size of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Sends an outbound GET/POST request built with [`build_outbound_http_client`],
/// refuses redirects, enforces a bounded body size, and deserializes JSON on 2xx.
pub(crate) async fn fetch_bounded_json<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    max_bytes: usize,
) -> Result<Option<T>> {
    let resp = req.send().await.map_err(Error::other)?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(Error::msg(
            "Outbound OAuth HTTP request refused redirect response",
        ));
    }
    if !status.is_success() {
        return Ok(None);
    }
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    let parsed = serde_json::from_slice::<T>(&bytes).map_err(Error::other)?;
    Ok(Some(parsed))
}

/// Fetches an OIDC discovery document with explicit timeout, strict redirect refusal
/// (`Policy::none()`), and a bounded response size cap.
async fn fetch_discovery(
    url_str: &str,
    headers: Option<&IndexMap<String, String>>,
    timeout_ms: Option<u64>,
) -> Result<Option<DiscoveryDocument>> {
    let target = Url::parse(url_str).map_err(Error::other)?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err(Error::msg("Invalid discovery URL scheme"));
    }
    let client = build_outbound_http_client(timeout_ms)?;
    let mut req = client.get(target);
    if let Some(hdrs) = headers {
        for (k, v) in hdrs {
            req = req.header(k.as_str(), v.as_str());
        }
    }
    let resp = req.send().await.map_err(Error::other)?;
    let status = resp.status();
    if status.is_redirection() {
        let loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<unknown>");
        return Err(Error::msg(format!(
            "discovery redirected to {loc}; redirects are refused for OIDC discovery. Set discoveryUrl to the final URL."
        )));
    }
    if !status.is_success() {
        return Ok(None);
    }
    let bytes = read_bounded_bytes(resp, MAX_OAUTH_HTTP_RESPONSE_BYTES).await?;
    let doc: DiscoveryDocument = serde_json::from_slice(&bytes).map_err(Error::other)?;
    if let Some(ref issuer) = doc.issuer
        && Url::parse(issuer).is_err()
    {
        return Ok(None);
    }
    Ok(Some(doc))
}

fn core_to_oauth2_tokens(tokens: &OAuth2Tokens) -> OAuth2CrateTokens {
    OAuth2CrateTokens {
        token_type: tokens.token_type.clone(),
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        access_token_expires_at: tokens.access_token_expires_at,
        refresh_token_expires_at: tokens.refresh_token_expires_at,
        scopes: tokens.scopes.clone(),
        id_token: tokens.id_token.clone(),
        raw: tokens.raw.clone(),
    }
}

fn oauth2_to_core_tokens(tokens: OAuth2CrateTokens) -> OAuth2Tokens {
    OAuth2Tokens {
        token_type: tokens.token_type,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        access_token_expires_at: tokens.access_token_expires_at,
        refresh_token_expires_at: tokens.refresh_token_expires_at,
        scopes: tokens.scopes,
        id_token: tokens.id_token,
        raw: tokens.raw,
    }
}

fn value_as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn decode_id_token_claims(id_token: &str) -> Option<Map<String, Value>> {
    decode_jwt_payload(id_token).ok()
}

async fn fetch_default_user_info(
    tokens: &OAuth2Tokens,
    user_info_url: Option<&str>,
    id_token_claims: Option<&Map<String, Value>>,
) -> Result<Option<GenericOAuthUserInfo>> {
    if let Some(id_token) = &tokens.id_token {
        let decoded = id_token_claims
            .cloned()
            .or_else(|| decode_id_token_claims(id_token));
        if let Some(claims) = decoded {
            let sub = claims.get("sub").and_then(value_as_string);
            let email = claims
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let (Some(sub), Some(email)) = (sub, email) {
                let email_verified =
                    parse_string_boolean(claims.get("email_verified")).unwrap_or(false);
                let name = claims
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let image = claims
                    .get("picture")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let mut raw_map = claims;
                raw_map.insert("id".to_owned(), Value::String(sub.clone()));
                raw_map.insert("emailVerified".to_owned(), Value::Bool(email_verified));
                if let Some(ref img) = image {
                    raw_map.insert("image".to_owned(), Value::String(img.clone()));
                }
                return Ok(Some(GenericOAuthUserInfo {
                    id: Some(sub.clone()),
                    sub: Some(sub),
                    email: Some(email),
                    name,
                    image,
                    email_verified,
                    raw: Value::Object(raw_map),
                }));
            }
        }
    }

    let (Some(url), Some(access_token)) = (user_info_url, tokens.access_token.as_deref()) else {
        return Ok(None);
    };
    let client = build_outbound_http_client(None)?;
    let Some(raw) = fetch_bounded_json::<Value>(
        client.get(url).bearer_auth(access_token),
        MAX_OAUTH_HTTP_RESPONSE_BYTES,
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(obj) = raw.as_object() else {
        return Ok(None);
    };
    let id = obj.get("id").and_then(value_as_string);
    let sub = obj.get("sub").and_then(value_as_string);
    let email = obj.get("email").and_then(Value::as_str).map(str::to_owned);
    let name = obj.get("name").and_then(Value::as_str).map(str::to_owned);
    let image = obj
        .get("picture")
        .or_else(|| obj.get("image"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    // Trust ONLY canonical `email_verified` in the default UserInfo resolver.
    // Providers using non-canonical aliases must configure an explicit mapping.
    let email_verified = parse_string_boolean(obj.get("email_verified")).unwrap_or(false);
    Ok(Some(GenericOAuthUserInfo {
        id,
        sub,
        email,
        name,
        image,
        email_verified,
        raw,
    }))
}

#[derive(Clone)]
struct ResolvedEndpoints {
    authorization_url: Option<String>,
    token_url: Option<String>,
    user_info_url: Option<String>,
    end_session_endpoint: Option<String>,
    issuer: Option<String>,
    authorization_response_iss_parameter_supported: bool,
    is_oidc: bool,
    id_token_config: Option<IdTokenJwksConfig>,
}

fn is_jwks_origin_allowed(
    discovery_url: &Url,
    jwks_url: &Url,
    trusted_jwks_origins: &[String],
) -> bool {
    // Never downgrade HTTPS discovery to plaintext HTTP JWKS.
    if discovery_url.scheme() == "https" && jwks_url.scheme() != "https" {
        return false;
    }
    if jwks_url.origin() == discovery_url.origin() {
        return true;
    }
    if trusted_jwks_origins.is_empty() {
        return true;
    }
    let jwks_origin = jwks_url.origin();
    trusted_jwks_origins.iter().any(|allowed| {
        Url::parse(allowed)
            .map(|u| u.origin() == jwks_origin)
            .unwrap_or_else(|_| allowed.trim_end_matches('/') == jwks_origin.ascii_serialization())
    })
}

async fn resolve_provider_endpoints(
    c: &GenericOAuthConfig,
    ctx: &AuthContext,
    timeout_ms: Option<u64>,
) -> Result<Option<ResolvedEndpoints>> {
    validate_static_config(c)?;
    let mut authorization_url = c.authorization_url.clone();
    let mut token_url = c.token_url.clone();
    let mut user_info_url = c.user_info_url.clone();
    let mut end_session_endpoint = c.end_session_endpoint.clone();
    let mut issuer = None;
    let mut authorization_response_iss_parameter_supported = false;
    let mut is_oidc = false;
    let mut id_token_config = None;

    if let Some(ref discovery_url) = c.discovery_url {
        let discovered =
            match fetch_discovery(discovery_url, c.discovery_headers.as_ref(), timeout_ms).await {
                Ok(doc) => doc,
                Err(err) => {
                    ctx.logger.error(
                        &format!("Discovery fetch failed for \"{}\": {err}", c.provider_id),
                        &[],
                    );
                    None
                }
            };

        if let Some(doc) = discovered {
            authorization_url = authorization_url.or(doc.authorization_endpoint);
            token_url = token_url.or(doc.token_endpoint);
            user_info_url = user_info_url.or(doc.userinfo_endpoint);
            end_session_endpoint = end_session_endpoint.or(doc.end_session_endpoint);
            issuer = doc.issuer.clone();
            authorization_response_iss_parameter_supported = doc
                .authorization_response_iss_parameter_supported
                .unwrap_or(false);
            let signing_algs = doc.id_token_signing_alg_values_supported;
            is_oidc = signing_algs.as_ref().is_some_and(|a| !a.is_empty());

            if let (Some(jwks_uri_str), Some(iss)) = (doc.jwks_uri, doc.issuer) {
                let base = Url::parse(discovery_url).map_err(Error::other)?;
                let jwks_url = match base.join(&jwks_uri_str) {
                    Ok(u) if matches!(u.scheme(), "http" | "https") => u,
                    _ => {
                        ctx.logger.error(
                            &format!(
                                "Provider \"{}\": invalid jwks_uri \"{jwks_uri_str}\" in discovery document. Provider skipped.",
                                c.provider_id
                            ),
                            &[],
                        );
                        return Ok(None);
                    }
                };
                if !is_jwks_origin_allowed(&base, &jwks_url, &c.trusted_jwks_origins) {
                    ctx.logger.error(
                        &format!(
                            "Provider \"{}\": untrusted jwks_uri origin \"{}\" in discovery document. Provider skipped.",
                            c.provider_id,
                            jwks_url.origin().ascii_serialization()
                        ),
                        &[],
                    );
                    return Ok(None);
                }
                let same_origin_headers = if jwks_url.origin() == base.origin() {
                    c.discovery_headers.clone()
                } else {
                    None
                };
                let jwks_url_string = jwks_url.to_string();
                let headers_for_fetch = same_origin_headers.clone();
                let url_for_fetch = jwks_url_string.clone();
                let jwks_resolver = JwksResolver::Custom(Arc::new(move |_header| {
                    let url = url_for_fetch.clone();
                    let hdrs = headers_for_fetch.clone();
                    Box::pin(async move {
                        let client = build_outbound_http_client(None)
                            .map_err(|e| OAuth2Error::Http(e.to_string()))?;
                        let mut req = client.get(&url);
                        if let Some(hdrs) = hdrs {
                            for (k, v) in hdrs {
                                req = req.header(k.as_str(), v.as_str());
                            }
                        }
                        let resp = req
                            .send()
                            .await
                            .map_err(|e| OAuth2Error::Http(e.to_string()))?;
                        if resp.status().is_redirection() {
                            return Err(OAuth2Error::Http(
                                "JWKS request refused redirect response".to_owned(),
                            ));
                        }
                        if !resp.status().is_success() {
                            return Err(OAuth2Error::Http(format!(
                                "JWKS fetch failed with status {}",
                                resp.status()
                            )));
                        }
                        let bytes = read_bounded_bytes(resp, MAX_OAUTH_HTTP_RESPONSE_BYTES)
                            .await
                            .map_err(|e| OAuth2Error::Http(e.to_string()))?;
                        serde_json::from_slice::<Jwks>(&bytes)
                            .map_err(|e| OAuth2Error::Http(format!("Invalid JWKS JSON: {e}")))
                    })
                }));
                id_token_config = Some(IdTokenJwksConfig {
                    jwks: jwks_resolver,
                    issuer: Some(vec![iss]),
                    audience: vec![c.client_id.clone()],
                    algorithms: if is_oidc { signing_algs } else { None },
                    max_token_age: None,
                    nonce_comparison: better_auth_oauth2::NonceComparison::Exact,
                    allow_opaque_token: false,
                    verify_claims: None,
                });
            }
        }

        if authorization_url.is_none() || (token_url.is_none() && c.get_token.is_none()) {
            ctx.logger.error(
                &format!(
                    "Provider \"{}\": discovery left no usable authorization endpoint or token exchange. Provider skipped.",
                    c.provider_id
                ),
                &[],
            );
            return Ok(None);
        }
    }

    if c.require_id_token_verification && id_token_config.is_none() {
        ctx.logger.error(
            &format!(
                "Provider \"{}\": requires verified ID tokens, but discovery did not provide a usable issuer and jwks_uri. Provider skipped.",
                c.provider_id
            ),
            &[],
        );
        return Ok(None);
    }

    Ok(Some(ResolvedEndpoints {
        authorization_url,
        token_url,
        user_info_url,
        end_session_endpoint,
        issuer,
        authorization_response_iss_parameter_supported,
        is_oidc,
        id_token_config,
    }))
}

/// First-class [`SocialProvider`] implementation created by [`generic_oauth`].
pub struct GenericOAuthProvider {
    config: Arc<GenericOAuthConfig>,
    base_url: String,
    logger: better_auth_core::env::Logger,
    resolved: Arc<RwLock<Option<ResolvedEndpoints>>>,
    issuer_slot: OnceLock<String>,
}

impl GenericOAuthProvider {
    fn is_ready(&self) -> bool {
        self.resolved
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    fn snapshot_resolved(&self) -> Option<ResolvedEndpoints> {
        self.resolved
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn publish_resolved(&self, resolved: ResolvedEndpoints) {
        if let Some(ref iss) = resolved.issuer {
            let _ = self.issuer_slot.set(iss.clone());
        }
        let mut guard = self.resolved.write().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(resolved);
        }
    }

    /// Resolves local user fields and untouched provider profile data.
    ///
    /// Returns `(ProviderUserInfo, additional_user_fields)` where `ProviderUserInfo::data`
    /// ALWAYS preserves the original provider profile without any `map_profile_to_user`
    /// mutations so account identity (`account_subject`) can never be altered by profile mapping.
    async fn resolve_user_info_internal(
        &self,
        resolved: &ResolvedEndpoints,
        tokens: &OAuth2Tokens,
        id_token_claims: Option<&Map<String, Value>>,
    ) -> Result<Option<(ProviderUserInfo, Map<String, Value>)>> {
        let raw_info = match &self.config.get_user_info {
            Some(get_fn) => get_fn(tokens.clone()).await?,
            None => {
                fetch_default_user_info(tokens, resolved.user_info_url.as_deref(), id_token_claims)
                    .await?
            }
        };
        let Some(mut raw_info) = raw_info else {
            return Ok(None);
        };

        // Ensure raw JSON carries provider fields if `get_user_info` did not populate `raw`.
        if !raw_info.raw.is_object() {
            let mut m = Map::new();
            if let Some(ref id) = raw_info.id {
                m.insert("id".to_owned(), Value::String(id.clone()));
            }
            if let Some(ref sub) = raw_info.sub {
                m.insert("sub".to_owned(), Value::String(sub.clone()));
            }
            if let Some(ref email) = raw_info.email {
                m.insert("email".to_owned(), Value::String(email.clone()));
            }
            if let Some(ref name) = raw_info.name {
                m.insert("name".to_owned(), Value::String(name.clone()));
            }
            if let Some(ref image) = raw_info.image {
                m.insert("image".to_owned(), Value::String(image.clone()));
            }
            m.insert(
                "email_verified".to_owned(),
                Value::Bool(raw_info.email_verified),
            );
            raw_info.raw = Value::Object(m);
        }

        // Snapshot original provider profile BEFORE any mapping runs so account identity
        // (`account_subject`) is derived exclusively from the authentic provider response.
        let original_provider_profile = raw_info.raw.clone();

        let raw_sub = raw_info.sub.clone().or_else(|| {
            original_provider_profile
                .get("sub")
                .and_then(value_as_string)
        });
        let requires_subject_match = self.config.get_user_info.is_none() || raw_sub.is_some();
        if let Some(id_sub) = id_token_claims.and_then(|c| c.get("sub").and_then(Value::as_str))
            && requires_subject_match
            && raw_sub.as_deref() != Some(id_sub)
        {
            return Ok(None);
        }

        let mut email = raw_info.email.clone();
        let mut name = raw_info.name.clone();
        let mut image = raw_info.image.clone();
        let mut email_verified = raw_info.email_verified;
        let mut additional = Map::new();

        if let Some(mapper) = &self.config.map_profile_to_user {
            let mapped = mapper(raw_info).await?;
            for (k, v) in mapped {
                match k.as_str() {
                    "email" => {
                        if let Some(s) = v.as_str() {
                            email = Some(s.to_owned());
                        }
                    }
                    "name" => {
                        if let Some(s) = v.as_str() {
                            name = Some(s.to_owned());
                        }
                    }
                    "image" => {
                        image = v.as_str().map(str::to_owned);
                    }
                    "emailVerified" => {
                        if let Some(b) = parse_string_boolean(Some(&v)) {
                            email_verified = b;
                        }
                    }
                    // Never allow mapped fields to overwrite provider identity (`id`/`sub`)
                    // or mutate `original_provider_profile`.
                    "id" => {}
                    _ => {
                        additional.insert(k, v);
                    }
                }
            }
        }

        Ok(Some((
            ProviderUserInfo {
                user: OAuth2UserInfo {
                    name,
                    email,
                    image,
                    email_verified,
                },
                data: original_provider_profile,
            },
            additional,
        )))
    }

    async fn resolve_user_info(
        &self,
        resolved: &ResolvedEndpoints,
        tokens: &OAuth2Tokens,
        id_token_claims: Option<&Map<String, Value>>,
    ) -> Result<Option<ProviderUserInfo>> {
        Ok(self
            .resolve_user_info_internal(resolved, tokens, id_token_claims)
            .await?
            .map(|(info, _)| info))
    }
}

#[async_trait]
impl SocialProvider for GenericOAuthProvider {
    fn id(&self) -> &str {
        &self.config.provider_id
    }

    fn name(&self) -> &str {
        self.config
            .name
            .as_deref()
            .unwrap_or(&self.config.provider_id)
    }

    fn issuer(&self) -> Option<&str> {
        self.issuer_slot.get().map(String::as_str)
    }

    fn requires_id_token_nonce(&self) -> bool {
        self.snapshot_resolved().is_some_and(|r| {
            r.id_token_config.is_some() && !self.config.disable_id_token_nonce_binding
        })
    }

    fn disable_implicit_sign_up(&self) -> bool {
        self.config.disable_implicit_sign_up
    }

    fn disable_sign_up(&self) -> bool {
        self.config.disable_sign_up
    }

    fn allow_idp_initiated(&self) -> bool {
        self.config.allow_idp_initiated
    }

    fn override_user_info_on_sign_in(&self) -> bool {
        self.config.override_user_info
    }

    fn require_email_verification(&self) -> bool {
        self.config.require_email_verification
    }

    fn supports_id_token_sign_in(&self) -> bool {
        self.snapshot_resolved()
            .is_some_and(|r| r.id_token_config.is_some())
    }

    fn supports_token_refresh(&self) -> bool {
        self.snapshot_resolved()
            .is_some_and(|r| r.token_url.is_some())
    }

    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Err(fail(
                StatusCode::NOT_FOUND,
                BASE_ERROR_CODES.PROVIDER_NOT_FOUND,
            ));
        };
        let Some(auth_url) = resolved.authorization_url else {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                GENERIC_OAUTH_ERROR_CODES.INVALID_OAUTH_CONFIGURATION,
            ));
        };
        let mut merged_scopes: Vec<String> = input.scopes.unwrap_or_default();
        merged_scopes.extend(self.config.scopes.clone());
        if resolved.is_oidc && !merged_scopes.iter().any(|s| s == "openid") {
            merged_scopes.insert(0, "openid".to_owned());
        }
        let mut additional = IndexMap::new();
        for (k, v) in &self.config.authorization_url_params {
            additional.insert(k.clone(), v.clone());
        }
        if let Some(extra) = input.additional_params {
            for (k, v) in extra {
                additional.insert(k, v);
            }
        }
        let use_pkce = self.config.pkce.unwrap_or(true);
        let nonce = if self.requires_id_token_nonce() {
            input.id_token_nonce
        } else {
            None
        };
        create_authorization_url(&CreateAuthorizationUrlParams {
            id: self.config.provider_id.clone(),
            options: ProviderOptions {
                client_id: Some(better_auth_oauth2::ClientIdConfig::Single(
                    self.config.client_id.clone(),
                )),
                client_secret: self.config.client_secret.clone(),
                redirect_uri: self.config.redirect_uri.clone(),
                ..Default::default()
            },
            authorization_endpoint: auth_url,
            state: input.state,
            code_verifier: use_pkce.then_some(input.code_verifier),
            scopes: Some(merged_scopes),
            redirect_uri: input.redirect_uri,
            prompt: self.config.prompt.clone(),
            access_type: self.config.access_type.clone(),
            response_type: self.config.response_type.clone(),
            response_mode: self.config.response_mode.clone(),
            nonce,
            additional_params: (!additional.is_empty()).then_some(additional),
            login_hint: input.login_hint,
            ..Default::default()
        })
        .map_err(Error::other)
    }

    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Err(fail(
                StatusCode::NOT_FOUND,
                BASE_ERROR_CODES.PROVIDER_NOT_FOUND,
            ));
        };
        if let Some(get_token) = &self.config.get_token {
            let tokens = get_token(input).await?;
            let crate_tokens = apply_default_access_token_expiry(
                core_to_oauth2_tokens(&tokens),
                self.config.access_token_expires_in,
            );
            return Ok(Some(oauth2_to_core_tokens(crate_tokens)));
        }
        let Some(token_url) = resolved.token_url else {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                GENERIC_OAUTH_ERROR_CODES.TOKEN_URL_NOT_FOUND,
            ));
        };
        let use_pkce = self.config.pkce.unwrap_or(true);
        let tokens = validate_authorization_code(&ValidateAuthorizationCodeParams {
            code: input.code,
            redirect_uri: input.redirect_uri,
            options: ProviderOptions {
                client_id: Some(better_auth_oauth2::ClientIdConfig::Single(
                    self.config.client_id.clone(),
                )),
                client_secret: self.config.client_secret.clone(),
                redirect_uri: self.config.redirect_uri.clone(),
                ..Default::default()
            },
            token_endpoint: token_url,
            code_verifier: if use_pkce { input.code_verifier } else { None },
            device_id: input.device_id,
            authentication: self.config.authentication,
            token_endpoint_auth: self.config.token_endpoint_auth.clone(),
            headers: self.config.authorization_headers.clone(),
            additional_params: self.config.token_url_params.clone(),
            resource: Vec::new(),
        })
        .await
        .map_err(Error::other)?;
        let tokens = apply_default_access_token_expiry(tokens, self.config.access_token_expires_in);
        Ok(Some(oauth2_to_core_tokens(tokens)))
    }

    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Ok(None);
        };
        let Some(ref id_token) = input.tokens.id_token else {
            // Fail closed when verified ID tokens are required and none was supplied.
            if self.config.require_id_token_verification {
                self.logger.error(
                    &format!(
                        "Provider \"{}\": requires a verified id_token, but none was returned",
                        self.config.provider_id
                    ),
                    &[],
                );
                return Ok(None);
            }
            return self.resolve_user_info(&resolved, &input.tokens, None).await;
        };
        let Some(ref id_token_cfg) = resolved.id_token_config else {
            if self.config.require_id_token_verification {
                self.logger.error(
                    &format!(
                        "Provider \"{}\": requires verified ID tokens, but discovery JWKS config is unavailable",
                        self.config.provider_id
                    ),
                    &[],
                );
                return Ok(None);
            }
            return self.resolve_user_info(&resolved, &input.tokens, None).await;
        };
        // During authorization callback processing, `exchange_oauth_callback` guarantees
        // `expected_id_token_nonce` is `Some(non_empty)` whenever `requires_id_token_nonce()` is true.
        // During `/account-info` retrieval on stored/refreshed tokens, `expected_id_token_nonce` is `None`,
        // so we still verify signature, issuer, audience, and expiration without requiring the login nonce.
        let expected_nonce = if self.requires_id_token_nonce() {
            match input.expected_id_token_nonce.as_deref() {
                Some("") => {
                    self.logger.error(
                        &format!(
                            "Provider \"{}\": empty expected id_token nonce rejected",
                            self.config.provider_id
                        ),
                        &[],
                    );
                    return Ok(None);
                }
                other => other,
            }
        } else {
            None
        };
        match verify_id_token(id_token, id_token_cfg, expected_nonce).await {
            Ok(verified) => {
                self.resolve_user_info(&resolved, &input.tokens, Some(&verified.payload))
                    .await
            }
            Err(_) => {
                self.logger.error(
                    &format!(
                        "Provider \"{}\": id_token failed verification against the discovery JWKS or expected nonce",
                        self.config.provider_id
                    ),
                    &[],
                );
                Ok(None)
            }
        }
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        if let Some(resolver) = &self.config.account_subject {
            return resolver(context.clone()).await;
        }
        let Some(resolved) = self.snapshot_resolved() else {
            return Ok(String::new());
        };
        if !resolved.is_oidc {
            return Ok(context
                .profile
                .get("id")
                .and_then(value_as_string)
                .unwrap_or_default());
        }
        if resolved.id_token_config.is_some()
            && let Some(ref id_token) = context.tokens.id_token
            && let Some(sub) = decode_id_token_claims(id_token)
                .and_then(|c| c.get("sub").and_then(value_as_string))
        {
            return Ok(sub);
        }
        Ok(context
            .profile
            .get("sub")
            .and_then(value_as_string)
            .unwrap_or_default())
    }

    async fn get_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<ProviderUserInfo>> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Ok(None);
        };
        let Some(ref id_token_cfg) = resolved.id_token_config else {
            if self.config.require_id_token_verification {
                return Err(fail(
                    StatusCode::UNAUTHORIZED,
                    BASE_ERROR_CODES.INVALID_TOKEN,
                ));
            }
            return Ok(None);
        };
        // Cryptographically verify the ID token before trusting its claims; fail closed on invalid tokens
        // rather than returning `Ok(None)` (which could trigger a fallback to unverified UserInfo).
        let verified = verify_id_token(id_token, id_token_cfg, None)
            .await
            .map_err(|_| fail(StatusCode::UNAUTHORIZED, BASE_ERROR_CODES.INVALID_TOKEN))?;
        let tokens = OAuth2Tokens {
            id_token: Some(id_token.to_owned()),
            ..Default::default()
        };
        let info = self
            .resolve_user_info(&resolved, &tokens, Some(&verified.payload))
            .await?;
        if info.is_none() && self.config.get_user_info.is_none() {
            // Valid ID token lacked required email/profile fields; allow caller with access_token
            // to call `get_user_info` (which re-verifies the ID token and enforces `sub` equality).
            return Ok(None);
        }
        if info.is_none() {
            // Custom profile resolution rejected the verified ID token (e.g., subject mismatch or missing oid):
            // fail closed rather than falling back.
            return Err(fail(
                StatusCode::UNAUTHORIZED,
                BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO,
            ));
        }
        Ok(info)
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
        _context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Ok(false);
        };
        let Some(ref cfg) = resolved.id_token_config else {
            return Ok(false);
        };
        let effective_nonce = match nonce {
            Some("") => return Ok(false),
            Some(n) if self.requires_id_token_nonce() => Some(n),
            Some(n) => Some(n),
            None => None,
        };
        Ok(verify_id_token(id_token, cfg, effective_nonce)
            .await
            .is_ok())
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        context: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens> {
        let Some(resolved) = self.snapshot_resolved() else {
            return Err(fail(
                StatusCode::NOT_FOUND,
                BASE_ERROR_CODES.PROVIDER_NOT_FOUND,
            ));
        };
        let Some(token_url) = resolved.token_url else {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                GENERIC_OAUTH_ERROR_CODES.TOKEN_URL_NOT_FOUND,
            ));
        };
        let extra_params = match &self.config.refresh_token_params {
            Some(RefreshTokenParams::Static(map)) => Some(map.clone()),
            Some(RefreshTokenParams::Dynamic(cb)) => cb(context.cloned()).await?,
            None => None,
        };
        let tokens = refresh_access_token(&RefreshAccessTokenParams {
            refresh_token: refresh_token.to_owned(),
            options: ProviderOptions {
                client_id: Some(better_auth_oauth2::ClientIdConfig::Single(
                    self.config.client_id.clone(),
                )),
                client_secret: self.config.client_secret.clone(),
                ..Default::default()
            },
            token_endpoint: token_url,
            authentication: self.config.authentication,
            token_endpoint_auth: self.config.token_endpoint_auth.clone(),
            extra_params,
            resource: Vec::new(),
            headers: self.config.authorization_headers.clone(),
        })
        .await
        .map_err(Error::other)?;
        let tokens = apply_default_access_token_expiry(tokens, self.config.access_token_expires_in);
        Ok(oauth2_to_core_tokens(tokens))
    }

    async fn create_end_session_url(&self, input: EndSessionUrlInput) -> Result<Option<Url>> {
        if self.config.disable_provider_logout {
            return Ok(None);
        }
        let Some(resolved) = self.snapshot_resolved() else {
            return Ok(None);
        };
        let Some(endpoint) = resolved.end_session_endpoint else {
            return Ok(None);
        };
        let Ok(mut url) = Url::parse(&endpoint) else {
            return Ok(None);
        };
        if let Some(ref id_token) = input.id_token
            && !id_token.is_empty()
        {
            url.query_pairs_mut().append_pair("id_token_hint", id_token);
        }
        let configured_redirect = input
            .post_logout_redirect_uri
            .as_deref()
            .or(self.config.post_logout_redirect_uri.as_deref());
        if let Some(redirect_uri) = configured_redirect {
            let resolved_redirect = match Url::parse(redirect_uri) {
                Ok(u) => u.to_string(),
                Err(_) => Url::parse(&self.base_url)
                    .and_then(|b| b.join(redirect_uri))
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| redirect_uri.to_owned()),
            };
            url.query_pairs_mut()
                .append_pair("post_logout_redirect_uri", &resolved_redirect);
            url.query_pairs_mut()
                .append_pair("client_id", &self.config.client_id);
            if let Some(ref state) = input.state
                && !state.is_empty()
            {
                url.query_pairs_mut().append_pair("state", state);
            }
        } else if input.id_token.as_deref().is_none_or(str::is_empty) {
            url.query_pairs_mut()
                .append_pair("client_id", &self.config.client_id);
        }
        Ok(Some(url))
    }
}

/// Wrapper that carries the legacy `/oauth2/callback/{providerId}` callback path
/// into `exchange_oauth_callback` so token exchange uses the exact same `redirect_uri`
/// that `/sign-in/oauth2` and `/oauth2/link` sent to the authorization endpoint (RFC 6749 §4.1.3).
struct LegacyCallbackRedirectProvider {
    inner: Arc<dyn SocialProvider>,
    legacy_callback_path: String,
}

#[async_trait]
impl SocialProvider for LegacyCallbackRedirectProvider {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn callback_path(&self) -> Option<&str> {
        Some(&self.legacy_callback_path)
    }
    fn issuer(&self) -> Option<&str> {
        self.inner.issuer()
    }
    fn requires_id_token_nonce(&self) -> bool {
        self.inner.requires_id_token_nonce()
    }
    fn disable_implicit_sign_up(&self) -> bool {
        self.inner.disable_implicit_sign_up()
    }
    fn disable_sign_up(&self) -> bool {
        self.inner.disable_sign_up()
    }
    fn allow_idp_initiated(&self) -> bool {
        self.inner.allow_idp_initiated()
    }
    fn override_user_info_on_sign_in(&self) -> bool {
        self.inner.override_user_info_on_sign_in()
    }
    fn require_email_verification(&self) -> bool {
        self.inner.require_email_verification()
    }
    fn supports_id_token_sign_in(&self) -> bool {
        self.inner.supports_id_token_sign_in()
    }
    fn supports_token_refresh(&self) -> bool {
        self.inner.supports_token_refresh()
    }
    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        self.inner.create_authorization_url(input).await
    }
    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        self.inner.validate_authorization_code(input).await
    }
    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        self.inner.get_user_info(input).await
    }
    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        self.inner.account_subject(context).await
    }
    async fn get_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<ProviderUserInfo>> {
        self.inner.get_user_info_from_id_token(id_token).await
    }
    async fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
        context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        self.inner.verify_id_token(id_token, nonce, context).await
    }
    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        context: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens> {
        self.inner
            .refresh_access_token(refresh_token, context)
            .await
    }
    async fn create_end_session_url(&self, input: EndSessionUrlInput) -> Result<Option<Url>> {
        self.inner.create_end_session_url(input).await
    }
}

/// Extension stored on `AuthContext` tracking providers whose startup discovery failed
/// so subsequent requests can retry and install them.
#[derive(Clone, Default)]
struct PendingDiscoveryStore {
    entries: Arc<RwLock<HashMap<String, Arc<GenericOAuthProvider>>>>,
}

fn requested_provider_id(ctx: &AuthEndpointContext) -> Option<String> {
    ctx.body
        .get("provider")
        .or_else(|| ctx.body.get("providerId"))
        .and_then(Value::as_str)
        .or_else(|| ctx.query.get("provider").and_then(Value::as_str))
        .or_else(|| ctx.params.get("id").map(String::as_str))
        .or_else(|| ctx.params.get("providerId").map(String::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Checks if a [`SocialProvider`] is a pending (unresolved) generic OAuth provider.
pub(crate) fn is_provider_ready(provider: &dyn SocialProvider) -> bool {
    let any: &dyn std::any::Any = provider;
    if let Some(p) = any.downcast_ref::<GenericOAuthProvider>() {
        return p.is_ready();
    }
    true
}

fn downcast_generic_provider(provider: &dyn SocialProvider) -> Option<&GenericOAuthProvider> {
    let any: &dyn std::any::Any = provider;
    any.downcast_ref::<GenericOAuthProvider>()
}

/// The generic OAuth 2.0 / OIDC plugin.
#[derive(Debug, Clone)]
pub struct GenericOAuthPlugin {
    options: Arc<GenericOAuthOptions>,
}

/// Creates a new [`GenericOAuthPlugin`].
pub fn generic_oauth(options: GenericOAuthOptions) -> GenericOAuthPlugin {
    GenericOAuthPlugin {
        options: Arc::new(options),
    }
}

#[async_trait]
impl Plugin for GenericOAuthPlugin {
    fn id(&self) -> &str {
        "generic-oauth"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        let mut seen = HashSet::new();
        let mut duplicates = Vec::new();
        for c in &self.options.config {
            if !seen.insert(c.provider_id.as_str()) {
                duplicates.push(c.provider_id.as_str());
            }
        }
        if !duplicates.is_empty() {
            ctx.logger.warn(
                &format!("Duplicate provider IDs found: {}", duplicates.join(", ")),
                &[],
            );
        }

        let existing_ids: HashSet<String> = ctx
            .social_providers
            .iter()
            .map(|p| p.id().to_owned())
            .collect();

        let pending_store = PendingDiscoveryStore::default();
        let mut built_providers: Vec<Arc<dyn SocialProvider>> = Vec::new();

        for config in &self.options.config {
            let resolved = resolve_provider_endpoints(config, ctx, None).await?;
            let issuer_slot = OnceLock::new();
            if let Some(ref iss) = resolved.as_ref().and_then(|r| r.issuer.clone()) {
                let _ = issuer_slot.set(iss.clone());
            }
            let inner = Arc::new(GenericOAuthProvider {
                config: Arc::new(config.clone()),
                base_url: ctx.base_url.clone(),
                logger: ctx.logger.clone(),
                resolved: Arc::new(RwLock::new(resolved)),
                issuer_slot,
            });
            if inner.is_ready() {
                if existing_ids.contains(&config.provider_id) {
                    ctx.logger.warn(
                        &format!(
                            "Generic OAuth provider \"{}\" shadows a built-in social provider with the same ID",
                            config.provider_id
                        ),
                        &[],
                    );
                }
            } else {
                pending_store
                    .entries
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(config.provider_id.clone(), inner.clone());
            }
            built_providers.push(inner);
        }

        Ok(PluginInit {
            context: Some(Box::new(move |ctx| {
                let mut combined = built_providers;
                combined.append(&mut ctx.social_providers);
                ctx.social_providers = combined;
                ctx.extensions.insert(pending_store);
            })),
            options: None,
        })
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();

        // POST /sign-in/oauth2
        let sign_in_oauth2 = create_auth_endpoint(
            "/sign-in/oauth2",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("signInWithOAuth2".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Sign in with OAuth2 provider",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "providerId": { "type": "string" },
                                            "callbackURL": { "type": "string" },
                                            "errorCallbackURL": { "type": "string" },
                                            "newUserCallbackURL": { "type": "string" },
                                            "disableRedirect": { "type": "boolean" },
                                            "scopes": { "type": "array", "items": { "type": "string" } },
                                            "requestSignUp": { "type": "boolean" },
                                            "loginHint": { "type": "string" }
                                        },
                                        "required": ["providerId"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "OAuth2 authorization URL",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "url": { "type": "string" },
                                                "redirect": { "type": "boolean" }
                                            },
                                            "required": ["url", "redirect"]
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            |ctx| Box::pin(handle_sign_in_oauth2(ctx, false)),
        );
        endpoints.insert("signInWithOAuth2".to_owned(), sign_in_oauth2);

        // POST /oauth2/link
        let oauth2_link = create_auth_endpoint(
            "/oauth2/link",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("oauth2Link".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Link an OAuth2 account to the current user",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "providerId": { "type": "string" },
                                            "callbackURL": { "type": "string" },
                                            "scopes": { "type": "array", "items": { "type": "string" } }
                                        },
                                        "required": ["providerId"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "OAuth2 link authorization URL",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "url": { "type": "string" },
                                                "redirect": { "type": "boolean" }
                                            },
                                            "required": ["url", "redirect"]
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: vec![session_middleware()],
            },
            |ctx| Box::pin(handle_sign_in_oauth2(ctx, true)),
        );
        endpoints.insert("oauth2Link".to_owned(), oauth2_link);

        // GET /oauth2/callback/:providerId
        let oauth2_callback = create_auth_endpoint(
            "/oauth2/callback/:providerId",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("oAuth2Callback".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "OAuth2 callback handler",
                        "parameters": [
                            { "name": "code", "in": "query", "required": false, "schema": { "type": "string" } },
                            { "name": "state", "in": "query", "required": false, "schema": { "type": "string" } },
                            { "name": "error", "in": "query", "required": false, "schema": { "type": "string" } },
                            { "name": "error_description", "in": "query", "required": false, "schema": { "type": "string" } },
                            { "name": "iss", "in": "query", "required": false, "schema": { "type": "string" } }
                        ]
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            |ctx| Box::pin(handle_oauth2_callback(ctx)),
        );
        endpoints.insert("oAuth2Callback".to_owned(), oauth2_callback);

        endpoints
    }

    fn hooks(&self) -> PluginHooks {
        let retry_hook = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                let Some(provider_id) = requested_provider_id(ctx) else {
                    return false;
                };
                ctx.context
                    .extensions
                    .get::<PendingDiscoveryStore>()
                    .is_some_and(|store| {
                        store
                            .entries
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains_key(&provider_id)
                    })
            })),
            handler: AsyncCallback::from_async(|ctx: HookEndpointContext| {
                Box::pin(async move {
                    let Some(provider_id) = requested_provider_id(&ctx) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(store) = ctx.context.extensions.get::<PendingDiscoveryStore>() else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let pending = store
                        .entries
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&provider_id)
                        .cloned();
                    if let Some(provider) = pending {
                        let resolved = resolve_provider_endpoints(
                            &provider.config,
                            &ctx.context,
                            Some(DISCOVERY_RETRY_TIMEOUT_MS),
                        )
                        .await
                        .ok()
                        .flatten();
                        if let Some(resolved) = resolved {
                            provider.publish_resolved(resolved);
                            store
                                .entries
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&provider_id);
                        } else if matches!(
                            ctx.path.as_str(),
                            "/sign-in/social" | "/link-social" | "/sign-in/oauth2" | "/oauth2/link"
                        ) {
                            return Err(fail(
                                StatusCode::NOT_FOUND,
                                BASE_ERROR_CODES.PROVIDER_NOT_FOUND,
                            ));
                        }
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        // RFC 9207 §2.4: When discovery advertises `authorization_response_iss_parameter_supported: true`,
        // reject authorization responses on `/callback/:id` that omit the `iss` parameter.
        let rfc9207_iss_hook = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/callback/:id"
            })),
            handler: AsyncCallback::from_async(|ctx: HookEndpointContext| {
                Box::pin(async move {
                    let param = |name: &str| {
                        ctx.query
                            .get(name)
                            .and_then(Value::as_str)
                            .or_else(|| ctx.body.get(name).and_then(Value::as_str))
                            .filter(|s| !s.is_empty())
                    };
                    if param("error").is_some() || param("code").is_none() {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    let Some(provider_id) = ctx.params.get("id").map(String::as_str) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(provider) = find_ready_provider(&ctx, provider_id) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(generic) = downcast_generic_provider(&*provider) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(resolved) = generic.snapshot_resolved() else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    if !resolved.authorization_response_iss_parameter_supported
                        || resolved.issuer.is_none()
                    {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    if param("iss").is_none() {
                        let default_error_url = ctx
                            .context
                            .options
                            .on_api_error
                            .error_url
                            .as_deref()
                            .filter(|u| !u.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("{}/error", ctx.context.base_url));
                        let error_url = if param("state").is_some() {
                            parse_state(&ctx)
                                .await
                                .ok()
                                .and_then(|s| s.error_url)
                                .filter(|u| !u.is_empty())
                                .unwrap_or(default_error_url)
                        } else {
                            default_error_url
                        };
                        ctx.context.logger.error(
                            "OAuth authorization response missing required RFC 9207 iss parameter",
                            &[json!({ "providerId": provider_id }).into()],
                        );
                        return Err(redirect_on_error(
                            &error_url,
                            cb_codes::ISSUER_MISMATCH,
                            None,
                        ));
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: vec![retry_hook, rfc9207_iss_hook],
            after: Vec::new(),
        }
    }

    fn error_codes(&self) -> &[RawError] {
        GenericOAuthErrorCodes::ALL
    }
}

fn find_ready_provider(ctx: &AuthEndpointContext, id: &str) -> Option<Arc<dyn SocialProvider>> {
    ctx.context
        .social_providers
        .iter()
        .find(|p| p.id() == id && is_provider_ready(p.as_ref()))
        .cloned()
}

async fn handle_sign_in_oauth2(ctx: Arc<AuthEndpointContext>, is_link: bool) -> Result<Value> {
    let provider_id = body_str(&ctx, "providerId")
        .or_else(|| body_str(&ctx, "provider"))
        .unwrap_or_default();
    let Some(provider) = find_ready_provider(&ctx, provider_id) else {
        return Err(fail(
            StatusCode::NOT_FOUND,
            BASE_ERROR_CODES.PROVIDER_NOT_FOUND,
        ));
    };

    let link = if is_link {
        let session = require_session(&ctx)?;
        let encrypted = encrypt_link_session_token(&ctx, &session.session.token)?;
        Some(StateLink {
            email: session.user.email,
            user_id: session.user.id,
            encrypted_session_token: Some(encrypted),
        })
    } else {
        None
    };

    let id_token_nonce = generate_id_token_nonce(&*provider)?;
    let generated = generate_state(
        &ctx,
        GenerateStateOptions {
            link,
            additional_data: ctx.body["additionalData"].as_object().cloned(),
            id_token_nonce: id_token_nonce.clone(),
            ..Default::default()
        },
    )
    .await?;

    let scopes = ctx.body["scopes"].as_array().map(|arr| {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    });
    let additional_params = ctx.body["additionalParams"].as_object().map(|obj| {
        obj.iter()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
            .collect::<HashMap<_, _>>()
    });
    let redirect_uri = format!("{}/oauth2/callback/{}", ctx.context.base_url, provider.id());
    let url = provider
        .create_authorization_url(ProviderAuthUrlInput {
            state: generated.state,
            code_verifier: generated.code_verifier,
            redirect_uri,
            scopes,
            login_hint: body_str(&ctx, "loginHint").map(str::to_owned),
            id_token_nonce,
            additional_params,
            ..Default::default()
        })
        .await?;

    let redirects = body_flag(&ctx, "disableRedirect") != Some(true);
    if redirects && let Ok(loc) = http::HeaderValue::try_from(url.as_str()) {
        ctx.set_header(LOCATION, loc);
    }
    Ok(json!({ "url": url.as_str(), "redirect": redirects }))
}

async fn handle_oauth2_callback(ctx: Arc<AuthEndpointContext>) -> Result<Value> {
    let context = &ctx.context;
    let logger = &context.logger;
    let param = |name: &str| ctx.query.get(name).and_then(Value::as_str);
    let non_empty = |name: &str| param(name).filter(|v| !v.is_empty());
    let provider_id = ctx
        .params
        .get("providerId")
        .map(String::as_str)
        .unwrap_or_default();

    let default_error_url = context
        .options
        .on_api_error
        .error_url
        .as_deref()
        .filter(|u| !u.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}/error", context.base_url));

    if non_empty("state").is_none() {
        return Err(redirect_on_error(
            &default_error_url,
            "state_not_found",
            None,
        ));
    }

    let state = parse_state(&ctx).await?;
    let error_url = state
        .error_url
        .as_deref()
        .filter(|u| !u.is_empty())
        .map(str::to_owned)
        .unwrap_or(default_error_url);
    let fail_redirect = |code: &str| redirect_on_error(&error_url, code, None);

    if let Some(error) = non_empty("error") {
        return Err(redirect_on_error(
            &error_url,
            error,
            param("error_description"),
        ));
    }
    let Some(code) = non_empty("code") else {
        return Err(fail_redirect(cb_codes::NO_CODE));
    };
    let Some(provider) = find_ready_provider(&ctx, provider_id) else {
        return Err(fail_redirect(cb_codes::PROVIDER_NOT_FOUND));
    };

    // RFC 9207 §2.4: Reject missing `iss` if discovery advertised `authorization_response_iss_parameter_supported`.
    if let Some(generic) = downcast_generic_provider(&*provider)
        && let Some(resolved) = generic.snapshot_resolved()
        && resolved.authorization_response_iss_parameter_supported
        && resolved.issuer.is_some()
        && non_empty("iss").is_none()
    {
        logger.error(
            "OAuth2 callback missing required RFC 9207 iss parameter",
            &[json!({ "providerId": provider_id }).into()],
        );
        return Err(fail_redirect(cb_codes::ISSUER_MISMATCH));
    }

    let legacy_provider = LegacyCallbackRedirectProvider {
        legacy_callback_path: format!("/oauth2/callback/{}", provider.id()),
        inner: provider.clone(),
    };

    let identity = exchange_oauth_callback(
        &ctx,
        &legacy_provider,
        OAuthCallbackInput {
            code: code.to_owned(),
            code_verifier: state.code_verifier.clone(),
            iss: param("iss").map(str::to_owned),
            device_id: param("device_id").map(str::to_owned),
            user: param("user").map(str::to_owned),
            id_token_nonce: state.id_token_nonce.clone(),
        },
    )
    .await?
    .map_err(&fail_redirect)?;

    if state.callback_url.is_empty() {
        return Err(fail_redirect(cb_codes::NO_CALLBACK_URL));
    }

    let user_info = identity.user_info;
    let account = OAuthAccountData::new(identity.account_key, &identity.tokens);
    let account_fields =
        resolve_oauth_account_fields(&ctx, &*provider, &identity.tokens, &user_info.info)
            .await
            .map_err(|_| fail_redirect(cb_codes::UNABLE_TO_GET_USER_INFO))?;

    if let Some(link) = state.link {
        let linked = link_oauth_account(
            &ctx,
            LinkOAuthAccount {
                link,
                user_info,
                account,
                profile: identity.provider_profile,
                scopes: identity.tokens.scopes,
                account_fields,
            },
        )
        .await?;
        return Err(match linked {
            Ok(()) => redirect(&ctx, &state.callback_url),
            Err(failure) => {
                redirect_on_error(&error_url, &failure.code, failure.message.as_deref())
            }
        });
    }

    if user_info.info.email.as_deref().is_none_or(str::is_empty) {
        let message = missing_email_log_message(provider.id(), MissingEmailSource::Profile);
        logger.error(&message, &[]);
        return Err(fail_redirect(cb_codes::EMAIL_NOT_FOUND));
    }

    let requires_request =
        provider.disable_implicit_sign_up() && state.request_sign_up != Some(true);
    let outcome = handle_oauth_user_info(
        &ctx,
        HandleOAuthUserInfo {
            user_info,
            account,
            account_fields,
            callback_url: Some(state.callback_url.clone()),
            disable_sign_up: requires_request || provider.disable_sign_up(),
            override_user_info: provider.override_user_info_on_sign_in(),
            source: Some(UserProvisioningSource {
                method: ValidateUserInfoMethod::OAuth,
                oauth: Some(ProviderInfo {
                    provider_id: provider.id().to_owned(),
                    profile: Some(identity.provider_profile),
                }),
                sso: None,
            }),
            ..Default::default()
        },
    )
    .await?;

    if let Some(err) = outcome.error() {
        return Err(fail_redirect(&err.code()));
    }
    let Some(signed_in) = outcome.signed_in() else {
        return Err(fail_redirect(cb_codes::UNABLE_TO_GET_USER_INFO));
    };
    set_session_cookie(&ctx, signed_in.session, None).await?;
    let target = match state.new_user_url {
        Some(url) if signed_in.is_register && !url.is_empty() => url,
        _ => state.callback_url,
    };
    Err(redirect(&ctx, &target))
}

/// Ensures unused imports stay referenced.
#[allow(dead_code)]
fn _keep_imports() {
    let _ = get_oauth_callback_path;
    let _: Option<OAuthIdTokenConfig> = None;
}
