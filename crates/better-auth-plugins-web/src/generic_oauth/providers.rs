//! Pre-configured OAuth provider helpers for [`super::generic_oauth`].
//!
//! Ported from `packages/better-auth/src/plugins/generic-oauth/providers/`.

use std::sync::LazyLock;

use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, OAuth2Tokens, OAuthAccountKeyContext};
use better_auth_oauth2::{decode_jwt_payload, parse_string_boolean};
use better_auth_utils::email::{PlaceholderEmailOptions, create_placeholder_email};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    GenericOAuthConfig, GenericOAuthUserInfo, MAX_OAUTH_HTTP_RESPONSE_BYTES,
    build_outbound_http_client, fetch_bounded_json,
};

static MICROSOFT_TENANT_GUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
});

/// RFC 3986 unreserved-only path segment percent-encoding set (`A-Z a-z 0-9 - . _ ~` stay unencoded).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Base options shared across provider helper constructors.
#[derive(Clone, Default)]
pub struct BaseOAuthProviderOptions {
    /// OAuth client ID.
    pub client_id: String,
    /// OAuth client secret.
    pub client_secret: Option<String>,
    /// Token endpoint client authentication method.
    pub token_endpoint_auth: Option<better_auth_oauth2::TokenEndpointAuth>,
    /// OAuth scopes.
    pub scopes: Option<Vec<String>>,
    /// Custom redirect URI.
    pub redirect_uri: Option<String>,
    /// RP-initiated logout endpoint.
    pub end_session_endpoint: Option<String>,
    /// Post-logout redirect URI.
    pub post_logout_redirect_uri: Option<String>,
    /// Disables provider logout on sign-out.
    pub disable_provider_logout: bool,
    /// Whether PKCE is enabled (default `true`).
    pub pkce: Option<bool>,
    /// Disables implicit sign-up.
    pub disable_implicit_sign_up: bool,
    /// Disables sign-up completely.
    pub disable_sign_up: bool,
    /// Overrides user info on every sign-in.
    pub override_user_info: bool,
}

fn apply_base(mut cfg: GenericOAuthConfig, base: BaseOAuthProviderOptions) -> GenericOAuthConfig {
    cfg.client_id = base.client_id;
    cfg.client_secret = base.client_secret;
    cfg.token_endpoint_auth = base.token_endpoint_auth;
    if let Some(scopes) = base.scopes {
        cfg.scopes = scopes;
    }
    cfg.redirect_uri = base.redirect_uri;
    cfg.end_session_endpoint = base.end_session_endpoint;
    cfg.post_logout_redirect_uri = base.post_logout_redirect_uri;
    cfg.disable_provider_logout = base.disable_provider_logout;
    cfg.pkce = base.pkce;
    cfg.disable_implicit_sign_up = base.disable_implicit_sign_up;
    cfg.disable_sign_up = base.disable_sign_up;
    cfg.override_user_info = base.override_user_info;
    cfg
}

/// Okta provider options.
#[derive(Clone, Default)]
pub struct OktaOptions {
    /// Base provider options.
    pub base: BaseOAuthProviderOptions,
    /// Okta issuer URL (e.g., `https://dev-xxxxx.okta.com/oauth2/default`).
    pub issuer: String,
}

/// Creates a [`GenericOAuthConfig`] for Okta.
pub fn okta(options: OktaOptions) -> GenericOAuthConfig {
    let issuer = options.issuer.trim_end_matches('/');
    let mut cfg = GenericOAuthConfig::new("okta", &options.base.client_id);
    cfg.discovery_url = Some(format!("{issuer}/.well-known/openid-configuration"));
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    apply_base(cfg, options.base)
}

/// Auth0 provider options.
#[derive(Clone, Default)]
pub struct Auth0Options {
    /// Base provider options.
    pub base: BaseOAuthProviderOptions,
    /// Auth0 domain (e.g., `dev-xxx.eu.auth0.com` or `https://dev-xxx.eu.auth0.com`).
    pub domain: String,
}

/// Creates a [`GenericOAuthConfig`] for Auth0.
pub fn auth0(options: Auth0Options) -> GenericOAuthConfig {
    let domain_url =
        if options.domain.starts_with("http://") || options.domain.starts_with("https://") {
            options.domain.clone()
        } else {
            format!("https://{}", options.domain)
        };
    let host = Url::parse(&domain_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| options.domain.trim_end_matches('/').to_owned());
    let mut cfg = GenericOAuthConfig::new("auth0", &options.base.client_id);
    cfg.discovery_url = Some(format!("https://{host}/.well-known/openid-configuration"));
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    apply_base(cfg, options.base)
}

/// Keycloak provider options.
#[derive(Clone, Default)]
pub struct KeycloakOptions {
    /// Base provider options.
    pub base: BaseOAuthProviderOptions,
    /// Keycloak issuer URL including realm (e.g., `https://my-domain/realms/MyRealm`).
    pub issuer: String,
}

/// Creates a [`GenericOAuthConfig`] for Keycloak.
pub fn keycloak(options: KeycloakOptions) -> GenericOAuthConfig {
    let issuer = options.issuer.trim_end_matches('/');
    let mut cfg = GenericOAuthConfig::new("keycloak", &options.base.client_id);
    cfg.discovery_url = Some(format!("{issuer}/.well-known/openid-configuration"));
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    apply_base(cfg, options.base)
}

/// Microsoft Entra ID options.
#[derive(Clone, Default)]
pub struct MicrosoftEntraIdOptions {
    /// Base provider options.
    pub base: BaseOAuthProviderOptions,
    /// Concrete Microsoft Entra ID tenant GUID.
    ///
    /// Multi-tenant authorities (`common`, `organizations`, `consumers`) and non-GUID values
    /// are rejected because they cannot provide a stable single-tenant issuer.
    pub tenant_id: Option<String>,
    /// Optional override for the Microsoft Graph UserInfo endpoint
    /// (defaults to `https://graph.microsoft.com/oidc/userinfo`).
    pub user_info_url: Option<String>,
}

fn microsoft_profile_name(profile: &Map<String, Value>) -> Option<String> {
    if let Some(name) = profile
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(name.to_owned());
    }
    let given = profile
        .get("given_name")
        .or_else(|| profile.get("givenname"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let family = profile
        .get("family_name")
        .or_else(|| profile.get("familyname"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let combined = format!("{given} {family}").trim().to_owned();
    (!combined.is_empty()).then_some(combined)
}

/// Creates a [`GenericOAuthConfig`] for Microsoft Entra ID (Azure AD).
///
/// Requires a concrete Microsoft Entra tenant GUID, enforces verified ID tokens via
/// OIDC discovery metadata, resolves account identity from verified `oid` claims,
/// validates Microsoft Graph UserInfo responses against the verified `sub`, and falls
/// back to a non-routable placeholder email when no email claim is present.
pub fn microsoft_entra_id(options: MicrosoftEntraIdOptions) -> Result<GenericOAuthConfig> {
    let tenant_id = options
        .tenant_id
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !MICROSOFT_TENANT_GUID_RE.is_match(&tenant_id) {
        return Err(Error::msg(
            "The generic microsoft_entra_id helper requires a concrete Microsoft Entra tenant GUID. Use the built-in Microsoft provider for common, organizations, or consumers.",
        ));
    }

    let authorization_url =
        format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize");
    let token_url = format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token");
    let discovery_url = format!(
        "https://login.microsoftonline.com/{tenant_id}/v2.0/.well-known/openid-configuration"
    );
    let user_info_url = options
        .user_info_url
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://graph.microsoft.com/oidc/userinfo".to_owned());
    let graph_url = user_info_url.clone();

    let mut cfg = GenericOAuthConfig::new("microsoft-entra-id", &options.base.client_id);
    cfg.discovery_url = Some(discovery_url);
    cfg.require_id_token_verification = true;
    cfg.authorization_url = Some(authorization_url);
    cfg.token_url = Some(token_url);
    cfg.user_info_url = Some(user_info_url);
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("oid")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(move |tokens: OAuth2Tokens| {
        let graph_url = graph_url.clone();
        async move {
            let Some(ref id_token) = tokens.id_token else {
                return Ok(None);
            };
            let Ok(token_profile) = decode_jwt_payload(id_token) else {
                return Ok(None);
            };
            let Some(oid) = token_profile
                .get("oid")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
            else {
                return Ok(None);
            };

            let token_sub = token_profile
                .get("sub")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let token_email = token_profile
                .get("email")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let token_email_verified = parse_string_boolean(token_profile.get("email_verified"));
            let placeholder_email = || {
                create_placeholder_email(&PlaceholderEmailOptions {
                    identifier: &oid,
                    namespace: "microsoft-entra-id",
                })
                .map_err(Error::other)
            };

            let token_user_info = GenericOAuthUserInfo {
                id: None,
                sub: token_sub.clone(),
                name: microsoft_profile_name(&token_profile),
                email: Some(match &token_email {
                    Some(e) => e.clone(),
                    None => placeholder_email()?,
                }),
                image: token_profile
                    .get("picture")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                email_verified: if token_email.is_some() {
                    token_email_verified.unwrap_or(false)
                } else {
                    false
                },
                raw: Value::Object(token_profile.clone()),
            };

            let Some(ref access_token) = tokens.access_token else {
                return Ok(Some(token_user_info));
            };

            let Ok(client) = build_outbound_http_client(None) else {
                return Ok(Some(token_user_info));
            };
            let graph_res = fetch_bounded_json::<Value>(
                client.get(&graph_url).bearer_auth(access_token),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await;
            let Ok(Some(Value::Object(graph_profile))) = graph_res else {
                return Ok(Some(token_user_info));
            };

            // Graph response MUST match the verified ID token's `sub` claim.
            let graph_sub = graph_profile.get("sub").and_then(Value::as_str);
            if token_sub.is_none() || graph_sub != token_sub.as_deref() {
                return Ok(Some(token_user_info));
            }

            // Merge Graph profile with verified ID-token claims taking precedence
            // (so `oid`, `sub`, `tid`, etc. from the verified token can never be overridden).
            let mut merged = graph_profile.clone();
            for (k, v) in &token_profile {
                merged.insert(k.clone(), v.clone());
            }

            let graph_email = graph_profile
                .get("email")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let graph_email_verified = parse_string_boolean(graph_profile.get("email_verified"));
            let email_claim = token_email.or(graph_email);
            let email_verified = if email_claim.is_some() {
                token_email_verified
                    .or(graph_email_verified)
                    .unwrap_or(false)
            } else {
                false
            };
            let email = match email_claim {
                Some(e) => e,
                None => placeholder_email()?,
            };
            let name = microsoft_profile_name(&token_profile)
                .or_else(|| microsoft_profile_name(&graph_profile));
            let image = token_profile
                .get("picture")
                .or_else(|| graph_profile.get("picture"))
                .and_then(Value::as_str)
                .map(str::to_owned);

            Ok(Some(GenericOAuthUserInfo {
                id: None,
                sub: token_sub,
                email: Some(email),
                name,
                image,
                email_verified,
                raw: Value::Object(merged),
            }))
        }
    }));
    Ok(apply_base(cfg, options.base))
}

#[derive(Debug, Deserialize)]
struct HubSpotProfile {
    user: String,
    user_id: Option<Value>,
    signed_access_token: Option<Value>,
}

/// Encodes a HubSpot access token as a single safe URL path segment.
pub(crate) fn encode_hubspot_access_token_path(access_token: &str) -> String {
    let encoded = utf8_percent_encode(access_token, PATH_SEGMENT_ENCODE_SET);
    format!("https://api.hubapi.com/oauth/v1/access-tokens/{encoded}")
}

/// Creates a [`GenericOAuthConfig`] for HubSpot.
pub fn hubspot(options: BaseOAuthProviderOptions) -> GenericOAuthConfig {
    let mut cfg = GenericOAuthConfig::new("hubspot", &options.client_id);
    cfg.authorization_url = Some("https://app.hubspot.com/oauth/authorize".to_owned());
    cfg.token_url = Some("https://api.hubapi.com/oauth/v1/token".to_owned());
    cfg.scopes = vec!["oauth".into()];
    cfg.authentication = Some(better_auth_oauth2::TokenEndpointSecretAuthentication::Post);
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("id")
                .and_then(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .unwrap_or_default())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let Some(access_token) = tokens.access_token else {
                return Ok(None);
            };
            let url = encode_hubspot_access_token_path(&access_token);
            let client = build_outbound_http_client(None)?;
            let Some(profile) = fetch_bounded_json::<HubSpotProfile>(
                client.get(url).header("Content-Type", "application/json"),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            let id = profile
                .user_id
                .or_else(|| {
                    profile
                        .signed_access_token
                        .and_then(|s| s.get("userId").cloned())
                })
                .and_then(|v| match v {
                    Value::String(s) => Some(s),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });
            let Some(id) = id else {
                return Ok(None);
            };
            Ok(Some(GenericOAuthUserInfo {
                id: Some(id.clone()),
                sub: None,
                email: Some(profile.user.clone()),
                name: Some(profile.user),
                image: None,
                email_verified: false,
                raw: json!({ "id": id }),
            }))
        },
    ));
    apply_base(cfg, options)
}

/// Creates a [`GenericOAuthConfig`] for Slack OIDC.
pub fn slack(options: BaseOAuthProviderOptions) -> GenericOAuthConfig {
    let mut cfg = GenericOAuthConfig::new("slack", &options.client_id);
    cfg.authorization_url = Some("https://slack.com/openid/connect/authorize".to_owned());
    cfg.token_url = Some("https://slack.com/api/openid.connect.token".to_owned());
    cfg.user_info_url = Some("https://slack.com/api/openid.connect.userInfo".to_owned());
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let Some(access_token) = tokens.access_token else {
                return Ok(None);
            };
            let client = build_outbound_http_client(None)?;
            let Some(raw) = fetch_bounded_json::<Value>(
                client
                    .get("https://slack.com/api/openid.connect.userInfo")
                    .bearer_auth(access_token),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            let sub = raw.get("sub").and_then(Value::as_str).map(str::to_owned);
            let name = raw.get("name").and_then(Value::as_str).map(str::to_owned);
            let email = raw.get("email").and_then(Value::as_str).map(str::to_owned);
            let image = raw
                .get("picture")
                .or_else(|| raw.get("https://slack.com/user_image_512"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let email_verified = raw
                .get("email_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(Some(GenericOAuthUserInfo {
                id: None,
                sub,
                email,
                name,
                image,
                email_verified,
                raw,
            }))
        },
    ));
    apply_base(cfg, options)
}

/// Creates a [`GenericOAuthConfig`] for Yandex OAuth.
pub fn yandex(options: BaseOAuthProviderOptions) -> GenericOAuthConfig {
    let mut cfg = GenericOAuthConfig::new("yandex", &options.client_id);
    cfg.authorization_url = Some("https://oauth.yandex.com/authorize".to_owned());
    cfg.token_url = Some("https://oauth.yandex.com/token".to_owned());
    cfg.scopes = vec![
        "login:info".into(),
        "login:email".into(),
        "login:avatar".into(),
    ];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let Some(access_token) = tokens.access_token else {
                return Ok(None);
            };
            let client = build_outbound_http_client(None)?;
            let Some(raw) = fetch_bounded_json::<Value>(
                client
                    .get("https://login.yandex.ru/info?format=json")
                    .header("Authorization", format!("OAuth {access_token}")),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            let email = raw
                .get("default_email")
                .and_then(Value::as_str)
                .or_else(|| {
                    raw.get("emails")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                })
                .map(str::to_owned);
            let Some(email) = email else {
                return Ok(None);
            };
            let id = raw.get("id").and_then(Value::as_str).map(str::to_owned);
            let name = raw
                .get("display_name")
                .or_else(|| raw.get("real_name"))
                .or_else(|| raw.get("first_name"))
                .or_else(|| raw.get("login"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_avatar_empty = raw
                .get("is_avatar_empty")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = if !is_avatar_empty {
                raw.get("default_avatar_id")
                    .and_then(Value::as_str)
                    .map(|avatar_id| {
                        format!("https://avatars.yandex.net/get-yapic/{avatar_id}/islands-200")
                    })
            } else {
                None
            };
            Ok(Some(GenericOAuthUserInfo {
                id,
                sub: None,
                email: Some(email),
                name,
                image,
                email_verified: false,
                raw,
            }))
        },
    ));
    apply_base(cfg, options)
}

/// Gumroad provider options.
pub type GumroadOptions = BaseOAuthProviderOptions;

#[derive(Debug, Deserialize)]
struct GumroadUser {
    user_id: String,
    name: Option<String>,
    email: Option<String>,
    profile_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GumroadProfile {
    success: bool,
    user: Option<GumroadUser>,
}

/// Creates a [`GenericOAuthConfig`] for Gumroad OAuth.
pub fn gumroad(options: GumroadOptions) -> GenericOAuthConfig {
    let mut cfg = GenericOAuthConfig::new("gumroad", &options.client_id);
    cfg.authorization_url = Some("https://gumroad.com/oauth/authorize".to_owned());
    cfg.token_url = Some("https://api.gumroad.com/oauth/token".to_owned());
    cfg.scopes = vec!["view_profile".into()];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let Some(access_token) = tokens.access_token else {
                return Ok(None);
            };
            let client = build_outbound_http_client(None)?;
            let Some(profile) = fetch_bounded_json::<GumroadProfile>(
                client
                    .get("https://api.gumroad.com/v2/user")
                    .bearer_auth(access_token),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            if !profile.success {
                return Ok(None);
            }
            let Some(user) = profile.user else {
                return Ok(None);
            };
            Ok(Some(GenericOAuthUserInfo {
                id: Some(user.user_id.clone()),
                sub: None,
                name: user.name.clone(),
                email: user.email.clone(),
                image: user.profile_url.clone(),
                email_verified: false,
                raw: json!({
                    "id": user.user_id,
                    "name": user.name,
                    "email": user.email,
                    "image": user.profile_url,
                }),
            }))
        },
    ));
    apply_base(cfg, options)
}

/// LINE OAuth provider options.
#[derive(Clone, Default)]
pub struct LineOptions {
    /// Base provider options.
    pub base: BaseOAuthProviderOptions,
    /// Unique provider identifier for this LINE channel (defaults to `"line"`).
    pub provider_id: Option<String>,
}

/// Creates a [`GenericOAuthConfig`] for LINE OAuth.
pub fn line(options: LineOptions) -> GenericOAuthConfig {
    let provider_id = options
        .provider_id
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "line".to_owned());
    let mut cfg = GenericOAuthConfig::new(provider_id, &options.base.client_id);
    cfg.authorization_url = Some("https://access.line.me/oauth2/v2.1/authorize".to_owned());
    cfg.token_url = Some("https://api.line.me/oauth2/v2.1/token".to_owned());
    cfg.user_info_url = Some("https://api.line.me/oauth2/v2.1/userinfo".to_owned());
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let mut profile: Option<Map<String, Value>> = None;
            if let Some(ref id_token) = tokens.id_token
                && let Ok(claims) = decode_jwt_payload(id_token)
            {
                profile = Some(claims);
            }
            if profile.is_none()
                && let Some(ref access_token) = tokens.access_token
            {
                let client = build_outbound_http_client(None)?;
                if let Some(Value::Object(obj)) = fetch_bounded_json::<Value>(
                    client
                        .get("https://api.line.me/oauth2/v2.1/userinfo")
                        .bearer_auth(access_token),
                    MAX_OAUTH_HTTP_RESPONSE_BYTES,
                )
                .await?
                {
                    profile = Some(obj);
                }
            }
            let Some(profile) = profile else {
                return Ok(None);
            };
            let sub = profile
                .get("sub")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let name = profile
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let email = profile
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let image = profile
                .get("picture")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Ok(Some(GenericOAuthUserInfo {
                id: None,
                sub,
                email,
                name,
                image,
                email_verified: false,
                raw: Value::Object(profile),
            }))
        },
    ));
    apply_base(cfg, options.base)
}

/// Patreon provider options.
pub type PatreonOptions = BaseOAuthProviderOptions;

#[derive(Debug, Deserialize)]
struct PatreonAttributes {
    full_name: Option<String>,
    email: Option<String>,
    image_url: Option<String>,
    #[serde(default)]
    is_email_verified: bool,
}

#[derive(Debug, Deserialize)]
struct PatreonData {
    id: String,
    attributes: PatreonAttributes,
}

#[derive(Debug, Deserialize)]
struct PatreonProfile {
    data: PatreonData,
}

/// Creates a [`GenericOAuthConfig`] for Patreon OAuth.
pub fn patreon(options: PatreonOptions) -> GenericOAuthConfig {
    let mut cfg = GenericOAuthConfig::new("patreon", &options.client_id);
    cfg.authorization_url = Some("https://www.patreon.com/oauth2/authorize".to_owned());
    cfg.token_url = Some("https://www.patreon.com/api/oauth2/token".to_owned());
    cfg.scopes = vec!["identity[email]".into()];
    cfg.account_subject = Some(AsyncCallback::from_async(
        |ctx: OAuthAccountKeyContext| async move {
            Ok(ctx
                .profile
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    ));
    cfg.get_user_info = Some(AsyncCallback::from_async(
        |tokens: OAuth2Tokens| async move {
            let Some(access_token) = tokens.access_token else {
                return Ok(None);
            };
            let client = build_outbound_http_client(None)?;
            let Some(profile) = fetch_bounded_json::<PatreonProfile>(
                client
                    .get("https://www.patreon.com/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified")
                    .bearer_auth(access_token),
                MAX_OAUTH_HTTP_RESPONSE_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            Ok(Some(GenericOAuthUserInfo {
                id: Some(profile.data.id.clone()),
                sub: None,
                name: profile.data.attributes.full_name.clone(),
                email: profile.data.attributes.email.clone(),
                image: profile.data.attributes.image_url.clone(),
                email_verified: profile.data.attributes.is_email_verified,
                raw: json!({
                    "id": profile.data.id,
                    "name": profile.data.attributes.full_name,
                    "email": profile.data.attributes.email,
                    "image": profile.data.attributes.image_url,
                    "emailVerified": profile.data.attributes.is_email_verified,
                }),
            }))
        },
    ));
    apply_base(cfg, options)
}

#[cfg(test)]
mod tests {
    use super::encode_hubspot_access_token_path;

    #[test]
    fn hubspot_access_token_path_is_url_segment_encoded() {
        let encoded = encode_hubspot_access_token_path("tok/../../admin?foo=bar#baz");
        assert_eq!(
            encoded,
            "https://api.hubapi.com/oauth/v1/access-tokens/tok%2F..%2F..%2Fadmin%3Ffoo%3Dbar%23baz"
        );
    }
}
