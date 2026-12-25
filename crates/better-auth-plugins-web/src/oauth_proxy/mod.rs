//! Cross-environment OAuth callback proxy plugin for preview deployments.
//!
//! Ported from `packages/better-auth/src/plugins/oauth-proxy/`.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::middlewares::origin_check::origin_check;
use better_auth::cookies::{
    expire_cookie, get_signed_cookie, parse_set_cookie_header, secret_key, set_session_cookie,
    set_signed_cookie,
};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::AccountKey;
use better_auth_core::error::{BASE_ERROR_CODES, Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, BaseUrlConfig, Callback, CookieOptions, EndpointContextPatch,
    EndpointDef, EndpointMetadata, EndpointResponse, EndpointScope, HookEndpointContext,
    HttpMethod, MiddlewareOutcome, OAuth2Tokens, Plugin, PluginHook, PluginHooks, PluginInit,
    ProviderInfo, SecretConfig, StoreStateStrategy, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::{
    EncryptionPurpose, SecretConfig as CryptoSecretConfig, SecretKey, derive_purpose_key,
    symmetric_decrypt, symmetric_encrypt,
};
use better_auth_oauth2::OAuth2UserInfo;
use better_auth_social_providers::SocialUser;
use better_auth_social_providers::oauth2::{
    HandleOAuthUserInfo, LinkOAuthAccount, OAuthAccountData, OAuthCallbackInput, StateData,
    StateSettings, exchange_oauth_callback, get_oauth_state, handle_oauth_user_info,
    link_oauth_account, parse_generic_state, redirect_on_error, set_oauth_state,
};
use better_auth_utils::state::get_auth_state_verification_identifier;
use better_auth_utils::url::{get_origin, trim_trailing_slashes};
use chrono::{DateTime, Utc};
use http::StatusCode;
use http::header::{LOCATION, SET_COOKIE};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::common::{fail, query_str, redirect};

const PROXY_BROWSER_PROOF_COOKIE: &str = "oauth_proxy_proof";
const DEFAULT_PROXY_MAX_AGE_SECS: i64 = 60;
const MAX_ALLOWED_PROXY_MAX_AGE_SECS: i64 = 86_400;

/// Dedicated secret configuration for [`OAuthProxyOptions::secret`].
#[derive(Clone)]
pub enum ProxySecret {
    /// Single shared proxy secret string.
    Single(String),
    /// Rotated secret configuration.
    Rotated(SecretConfig),
}

impl std::fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl From<String> for ProxySecret {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}

impl From<&str> for ProxySecret {
    fn from(s: &str) -> Self {
        Self::Single(s.to_owned())
    }
}

/// Options for the [`oauth_proxy`] plugin.
#[derive(Debug, Clone, Default)]
pub struct OAuthProxyOptions {
    /// Current environment URL (e.g. preview deployment URL).
    pub current_url: Option<String>,
    /// Production URL where OAuth provider callbacks are registered.
    pub production_url: Option<String>,
    /// Maximum age in seconds for encrypted passthrough payloads. Defaults to `60`.
    pub max_age: Option<i64>,
    /// Dedicated shared secret for proxy encryption across environments.
    pub secret: Option<ProxySecret>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OAuthProxyStatePackage {
    state: String,
    state_cookie: String,
    #[serde(rename = "isOAuthProxy")]
    is_oauth_proxy: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PassthroughUserInfo {
    id: String,
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PassthroughAccount {
    provider_id: String,
    account_id: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    refresh_token_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PassthroughPayload {
    user_info: PassthroughUserInfo,
    account: PassthroughAccount,
    #[serde(default)]
    profile: Option<Map<String, Value>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    state: String,
    #[serde(rename = "callbackURL")]
    callback_url: String,
    #[serde(rename = "newUserURL", default)]
    new_user_url: Option<String>,
    #[serde(rename = "errorURL", default)]
    error_url: Option<String>,
    #[serde(default)]
    disable_sign_up: Option<bool>,
    timestamp: i64,
}

fn encryption_key(
    ctx: &AuthEndpointContext,
    opts: &OAuthProxyOptions,
    purpose: EncryptionPurpose,
) -> SecretKey {
    let base_key = match &opts.secret {
        Some(ProxySecret::Single(s)) => SecretKey::Single(s.clone()),
        Some(ProxySecret::Rotated(cfg)) => SecretKey::Rotated(CryptoSecretConfig {
            keys: cfg.keys.clone(),
            current_version: cfg.current_version,
            legacy_secret: cfg.legacy_secret.clone(),
        }),
        None => secret_key(&ctx.context),
    };
    derive_purpose_key(&base_key, purpose)
}

fn get_vendor_base_url() -> Option<String> {
    if let Ok(v) = std::env::var("VERCEL_URL")
        && !v.is_empty()
    {
        return Some(format!("https://{v}"));
    }
    for key in [
        "NETLIFY_URL",
        "RENDER_URL",
        "AWS_LAMBDA_FUNCTION_NAME",
        "GOOGLE_CLOUD_FUNCTION_NAME",
        "AZURE_FUNCTION_NAME",
    ] {
        if let Ok(v) = std::env::var(key)
            && !v.is_empty()
        {
            return Some(v);
        }
    }
    None
}

fn resolve_current_url(ctx: &AuthEndpointContext, opts: &OAuthProxyOptions) -> Option<Url> {
    if let Some(ref explicit) = opts.current_url
        && let Ok(u) = Url::parse(explicit)
    {
        return Some(u);
    }
    if let Some(ref req) = ctx.request {
        let req_url = req.uri().to_string();
        if let Some(origin) = get_origin(&req_url)
            && ctx.context.is_trusted_origin(&origin, false)
            && let Ok(u) = Url::parse(&req_url)
        {
            return Some(u);
        }
    }
    if let Some(vendor) = get_vendor_base_url()
        && get_origin(&vendor).is_some()
        && let Ok(u) = Url::parse(&vendor)
    {
        return Some(u);
    }
    Url::parse(&ctx.context.base_url).ok()
}

fn check_skip_proxy(ctx: &AuthEndpointContext, opts: &OAuthProxyOptions) -> bool {
    if ctx
        .request
        .as_ref()
        .is_some_and(|r| r.headers().contains_key("x-skip-oauth-proxy"))
    {
        return true;
    }
    let env_url = std::env::var("BETTER_AUTH_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let production_url = opts
        .production_url
        .as_deref()
        .or(env_url.as_deref())
        .unwrap_or(&ctx.context.base_url);
    if production_url.is_empty() {
        return false;
    }
    let req_url = ctx.request.as_ref().map(|r| r.uri().to_string());
    let vendor = get_vendor_base_url();
    let current_url = opts
        .current_url
        .as_deref()
        .or(req_url.as_deref())
        .or(vendor.as_deref());
    let Some(current_url) = current_url else {
        return false;
    };
    let prod_origin = get_origin(production_url);
    let curr_origin = get_origin(current_url);
    prod_origin.is_some() && prod_origin == curr_origin
}

fn base_path_of(ctx: &AuthEndpointContext) -> &str {
    ctx.context
        .options
        .base_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or("/api/auth")
}

/// Validates `max_age` configuration: must be a positive duration within `1..=86_400` seconds.
fn validate_max_age(max_age: Option<i64>) -> Result<i64> {
    let val = max_age.unwrap_or(DEFAULT_PROXY_MAX_AGE_SECS);
    if val <= 0 || val > MAX_ALLOWED_PROXY_MAX_AGE_SECS {
        return Err(Error::msg(format!(
            "OAuthProxy max_age must be between 1 and {MAX_ALLOWED_PROXY_MAX_AGE_SECS} seconds, got {val}"
        )));
    }
    Ok(val)
}

/// Returns whether `url` is a safe relative path (starts with `/` and never `//`, no `\`, no control chars).
fn is_safe_relative_url(url: &str) -> bool {
    !url.is_empty()
        && url.starts_with('/')
        && !url.starts_with("//")
        && !url.contains('\\')
        && !url.chars().any(char::is_control)
}

/// Validates that a redirect destination is either a safe relative path or an `http(s)` URL
/// whose origin is trusted by this Better Auth instance.
fn is_safe_redirect_target(ctx: &AuthEndpointContext, url: &str) -> bool {
    if url.is_empty() || url.contains('\\') || url.chars().any(char::is_control) {
        return false;
    }
    if url.starts_with('/') {
        return is_safe_relative_url(url);
    }
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    ctx.context.is_trusted_origin(url, false)
}

/// Validates that a redirect target on the preview environment is either a safe relative path,
/// same-origin with the authenticated preview proxy URL, or trusted by this instance.
fn is_safe_preview_target(ctx: &AuthEndpointContext, target: &str, preview_url: &Url) -> bool {
    if target.is_empty() || target.contains('\\') || target.chars().any(char::is_control) {
        return false;
    }
    if target.starts_with('/') {
        return is_safe_relative_url(target);
    }
    let Ok(parsed) = Url::parse(target) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    parsed.origin() == preview_url.origin() || ctx.context.is_trusted_origin(target, false)
}

/// Checks whether `url` matches an exact OAuth proxy callback path for `provider_id`.
fn is_exact_proxy_callback_url(url: &Url, base_path: &str, provider_id: &str) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let prefix = trim_trailing_slashes(base_path);
    let expected_provider_path = format!("{prefix}/callback/{provider_id}/oauth-proxy");
    let expected_legacy_path = format!("{prefix}/oauth-proxy-callback");
    let path = trim_trailing_slashes(url.path());
    path == expected_provider_path || path == expected_legacy_path
}

async fn restore_oauth_proxy_state(ctx: &AuthEndpointContext, state: &str) -> Option<StateData> {
    if state.is_empty() {
        return None;
    }
    let proof_cookie = ctx
        .context
        .create_auth_cookie
        .as_ref()
        .map(|create| create(PROXY_BROWSER_PROOF_COOKIE, None));

    if ctx.context.oauth_config.store_state_strategy == StoreStateStrategy::Cookie {
        let settings = StateSettings {
            cookie_name: None,
            skip_state_cookie_check: Some(false),
        };
        let state_data = match parse_generic_state(ctx, Some(state), settings).await {
            Ok(data) => data,
            Err(err) => {
                ctx.context
                    .logger
                    .warn("OAuth proxy cookie state missing or invalid", &[err.into()]);
                return None;
            }
        };
        if let Some(ref pc) = proof_cookie {
            let _ = expire_cookie(ctx, pc);
        }
        let _ = set_oauth_state(Some(state_data.clone()));
        return Some(state_data);
    }

    // Database mode: require signed initiating-browser proof cookie bound to `state`,
    // then atomically consume the database state row ONCE so concurrent replays cannot
    // redeem the same proxy callback more than once.
    let proof_cookie = proof_cookie?;
    let Some(proof_val) = get_signed_cookie(ctx, &proof_cookie.name) else {
        ctx.context.logger.warn(
            "OAuth proxy database completion missing initiating browser proof cookie",
            &[],
        );
        return None;
    };
    if proof_val != state {
        ctx.context.logger.warn(
            "OAuth proxy initiating browser proof cookie does not match state",
            &[],
        );
        return None;
    }

    let adapter = ctx.context.require_internal_adapter().ok()?;
    let identifier = get_auth_state_verification_identifier(state);
    let verification = match adapter.consume_verification_value(&identifier).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            ctx.context.logger.warn(
                "OAuth proxy database state missing, expired, or already redeemed",
                &[],
            );
            return None;
        }
        Err(err) => {
            ctx.context.logger.warn(
                "Failed to consume OAuth proxy database state",
                &[err.into()],
            );
            return None;
        }
    };
    let _ = expire_cookie(ctx, &proof_cookie);

    if verification.expires_at <= Utc::now() {
        return None;
    }
    let state_data: StateData = serde_json::from_str(&verification.value).ok()?;
    if state_data
        .oauth_state
        .as_deref()
        .is_some_and(|stored| stored != state)
    {
        return None;
    }
    if state_data.expires_at <= Utc::now().timestamp_millis() {
        return None;
    }
    let _ = set_oauth_state(Some(state_data.clone()));
    Some(state_data)
}

async fn handle_proxy_completion(
    ctx: Arc<AuthEndpointContext>,
    opts: Arc<OAuthProxyOptions>,
    check_provider_param: bool,
) -> Result<Value> {
    let max_age = validate_max_age(opts.max_age)?;
    let base_url_str = match &ctx.context.options.base_url {
        Some(BaseUrlConfig::Static(s)) if !s.is_empty() => s.clone(),
        _ => get_origin(&ctx.context.base_url).unwrap_or_default(),
    };
    let default_error_url = ctx
        .context
        .options
        .on_api_error
        .error_url
        .as_deref()
        .filter(|u| !u.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}/api/auth/error", trim_trailing_slashes(&base_url_str)));

    if let Some(query_cb) = query_str(&ctx, "callbackURL")
        && !is_safe_redirect_target(&ctx, query_cb)
    {
        return Err(redirect_on_error(
            &default_error_url,
            "invalid_callback_url",
            None,
        ));
    }

    let Some(encrypted_profile) = query_str(&ctx, "profile") else {
        ctx.context
            .logger
            .error("OAuth proxy callback missing profile data", &[]);
        return Err(redirect_on_error(
            &default_error_url,
            "missing_profile",
            None,
        ));
    };

    let decrypted = match symmetric_decrypt(
        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyProfile),
        encrypted_profile,
    ) {
        Ok(s) => s,
        Err(err) => {
            ctx.context.logger.error(
                "Failed to decrypt OAuth proxy profile",
                &[Error::other(err).into()],
            );
            return Err(redirect_on_error(
                &default_error_url,
                "invalid_profile",
                None,
            ));
        }
    };

    let payload: PassthroughPayload = match serde_json::from_str(&decrypted) {
        Ok(p) => p,
        Err(err) => {
            ctx.context.logger.error(
                "Failed to parse OAuth proxy payload",
                &[Error::other(err).into()],
            );
            return Err(redirect_on_error(
                &default_error_url,
                "invalid_payload",
                None,
            ));
        }
    };

    if payload.state.is_empty()
        || payload.callback_url.is_empty()
        || payload.user_info.email.is_empty()
        || payload.account.provider_id.is_empty()
        || payload.account.account_id.is_empty()
    {
        return Err(redirect_on_error(
            &default_error_url,
            "invalid_payload",
            None,
        ));
    }

    // Validate every final destination from the decrypted payload against trusted origins / safe relative URLs.
    let error_url = payload
        .error_url
        .as_deref()
        .filter(|s| !s.is_empty() && is_safe_redirect_target(&ctx, s))
        .map(str::to_owned)
        .unwrap_or(default_error_url);

    if !is_safe_redirect_target(&ctx, &payload.callback_url) {
        ctx.context
            .logger
            .warn("OAuth proxy completion rejected untrusted callbackURL", &[]);
        return Err(redirect_on_error(&error_url, "invalid_callback_url", None));
    }

    if let Some(ref new_user_url) = payload.new_user_url
        && !new_user_url.is_empty()
        && !is_safe_redirect_target(&ctx, new_user_url)
    {
        ctx.context.logger.warn(
            "OAuth proxy completion rejected untrusted newUserCallbackURL",
            &[],
        );
        return Err(redirect_on_error(&error_url, "invalid_callback_url", None));
    }

    if check_provider_param
        && ctx.path.starts_with("/callback/")
        && ctx.params.get("id").map(String::as_str) != Some(payload.account.provider_id.as_str())
    {
        ctx.context
            .logger
            .warn("OAuth proxy callback provider mismatch", &[]);
        return Err(redirect_on_error(&error_url, "provider_mismatch", None));
    }

    let now_ms = i128::from(Utc::now().timestamp_millis());
    let payload_ts = i128::from(payload.timestamp);
    let elapsed_ms = now_ms - payload_ts;
    let max_age_ms = i128::from(max_age) * 1000;
    if elapsed_ms > max_age_ms || elapsed_ms < -10_000 {
        ctx.context.logger.error(
            &format!(
                "OAuth proxy payload expired or invalid (elapsed_ms: {elapsed_ms}, maxAge: {max_age}s)"
            ),
            &[],
        );
        return Err(redirect_on_error(&error_url, "payload_expired", None));
    }

    let Some(state_data) = restore_oauth_proxy_state(&ctx, &payload.state).await else {
        return Err(redirect_on_error(&error_url, "state_mismatch", None));
    };

    let user_info = SocialUser {
        info: OAuth2UserInfo {
            name: payload.user_info.name.clone(),
            email: Some(payload.user_info.email.clone()),
            image: payload.user_info.image.clone(),
            email_verified: payload.user_info.email_verified,
        },
        additional: Map::new(),
    };

    let account_key = AccountKey {
        provider_id: payload.account.provider_id.clone(),
        account_id: payload.account.account_id.clone(),
    };
    let tokens = OAuth2Tokens {
        token_type: None,
        access_token: payload.account.access_token.clone(),
        refresh_token: payload.account.refresh_token.clone(),
        id_token: payload.account.id_token.clone(),
        access_token_expires_at: payload.account.access_token_expires_at,
        refresh_token_expires_at: payload.account.refresh_token_expires_at,
        scopes: payload.scopes.clone().or_else(|| {
            payload
                .account
                .scope
                .as_ref()
                .map(|s| s.split(',').map(str::to_owned).collect())
        }),
        raw: None,
    };
    let account_data = OAuthAccountData::new(account_key, &tokens);

    if let Some(link) = state_data.link {
        let linked = link_oauth_account(
            &ctx,
            LinkOAuthAccount {
                link,
                user_info,
                account: account_data,
                profile: payload.profile.unwrap_or_default(),
                scopes: tokens.scopes,
                account_fields: Default::default(),
            },
        )
        .await?;
        return Err(match linked {
            Ok(()) => redirect(&ctx, &payload.callback_url),
            Err(failure) => {
                redirect_on_error(&error_url, &failure.code, failure.message.as_deref())
            }
        });
    }

    let outcome = handle_oauth_user_info(
        &ctx,
        HandleOAuthUserInfo {
            user_info,
            account: account_data,
            account_fields: Default::default(),
            callback_url: Some(payload.callback_url.clone()),
            disable_sign_up: payload.disable_sign_up.unwrap_or(false),
            override_user_info: false,
            source: Some(UserProvisioningSource {
                method: ValidateUserInfoMethod::OAuth,
                oauth: Some(ProviderInfo {
                    provider_id: payload.account.provider_id.clone(),
                    profile: payload.profile.clone(),
                }),
                sso: None,
            }),
            ..Default::default()
        },
    )
    .await;

    let outcome = match outcome {
        Ok(o) => o,
        Err(err) => {
            if let Some(api_err) = err.as_api_error()
                && let Some(code) = api_err.code()
            {
                return Err(redirect_on_error(&error_url, code, Some(api_err.message())));
            }
            return Err(err);
        }
    };

    if let Some(err) = outcome.error() {
        let code = err.code();
        ctx.context
            .logger
            .error("OAuth proxy callback error", &[code.clone().into()]);
        return Err(redirect_on_error(&error_url, &code.replace(' ', "_"), None));
    }

    let Some(signed_in) = outcome.signed_in() else {
        ctx.context
            .logger
            .error("OAuth proxy callback missing session data", &[]);
        return Err(redirect_on_error(&error_url, "user_creation_failed", None));
    };

    set_session_cookie(&ctx, signed_in.session, None).await?;
    let final_url = if signed_in.is_register {
        payload
            .new_user_url
            .filter(|u| !u.is_empty())
            .unwrap_or(payload.callback_url)
    } else {
        payload.callback_url
    };

    Err(redirect(&ctx, &final_url))
}

/// The OAuth proxy plugin.
#[derive(Debug, Clone)]
pub struct OAuthProxyPlugin {
    options: Arc<OAuthProxyOptions>,
}

/// Creates a new [`OAuthProxyPlugin`].
pub fn oauth_proxy(options: OAuthProxyOptions) -> OAuthProxyPlugin {
    OAuthProxyPlugin {
        options: Arc::new(options),
    }
}

#[async_trait]
impl Plugin for OAuthProxyPlugin {
    fn id(&self) -> &str {
        "oauth-proxy"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, _ctx: &AuthContext) -> Result<PluginInit> {
        validate_max_age(self.options.max_age)?;
        Ok(PluginInit::default())
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();
        let origin_mw = || {
            origin_check(|ctx| {
                query_str(ctx, "callbackURL")
                    .map(|u| vec![u.to_owned()])
                    .unwrap_or_default()
            })
        };

        let opts_comp = self.options.clone();
        let completion = create_auth_endpoint(
            "/callback/:id/oauth-proxy",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("oauthProxyCompletion".to_owned()),
                metadata: EndpointMetadata {
                    scope: Some(EndpointScope::Http),
                    ..Default::default()
                },
                middlewares: vec![origin_mw()],
            },
            move |ctx| {
                let opts = opts_comp.clone();
                Box::pin(handle_proxy_completion(ctx, opts, true))
            },
        );
        endpoints.insert("oAuthProxyCompletion".to_owned(), completion);

        let opts_legacy = self.options.clone();
        let legacy = create_auth_endpoint(
            "/oauth-proxy-callback",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("oauthProxyCallback".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "operationId": "oauthProxyCallback",
                        "deprecated": true,
                        "description": "OAuth Proxy Callback",
                    })),
                    ..Default::default()
                },
                middlewares: vec![origin_mw()],
            },
            move |ctx| {
                let opts = opts_legacy.clone();
                Box::pin(handle_proxy_completion(ctx, opts, false))
            },
        );
        endpoints.insert("oAuthProxy".to_owned(), legacy);

        endpoints
    }

    fn hooks(&self) -> PluginHooks {
        // BEFORE 1: Rewrite callbackURL on preview sign-in/link-social
        let opts_before_signin = self.options.clone();
        let before_signin = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path.starts_with("/sign-in/social") || ctx.path == "/link-social"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts_before_signin.clone();
                Box::pin(async move {
                    if check_skip_proxy(&ctx, &opts) {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    let Some(provider_id) = ctx
                        .body
                        .get("provider")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(current_url) = resolve_current_url(&ctx, &opts) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let original_callback = ctx
                        .body
                        .get("callbackURL")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&ctx.context.base_url);
                    if !is_safe_redirect_target(&ctx, original_callback) {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            BASE_ERROR_CODES.INVALID_CALLBACK_URL,
                        ));
                    }
                    if let Some(err_cb) = ctx
                        .body
                        .get("errorCallbackURL")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        && !is_safe_redirect_target(&ctx, err_cb)
                    {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            BASE_ERROR_CODES.INVALID_ERROR_CALLBACK_URL,
                        ));
                    }
                    if let Some(new_cb) = ctx
                        .body
                        .get("newUserCallbackURL")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        && !is_safe_redirect_target(&ctx, new_cb)
                    {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            BASE_ERROR_CODES.INVALID_NEW_USER_CALLBACK_URL,
                        ));
                    }
                    let encoded_cb: String =
                        url::form_urlencoded::byte_serialize(original_callback.as_bytes())
                            .collect();
                    let new_callback = format!(
                        "{}{}/callback/{provider_id}/oauth-proxy?callbackURL={encoded_cb}",
                        trim_trailing_slashes(&current_url.origin().ascii_serialization()),
                        base_path_of(&ctx),
                    );
                    Ok(MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
                        body: Some(json!({ "callbackURL": new_callback })),
                        ..Default::default()
                    })))
                })
            }),
        };

        // BEFORE 2: Intercept /callback/:id on production to run passthrough
        let opts_before_cb = self.options.clone();
        let before_callback = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/callback/:id"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts_before_cb.clone();
                Box::pin(async move {
                    let param = |name: &str| -> Option<String> {
                        ctx.query
                            .get(name)
                            .and_then(Value::as_str)
                            .or_else(|| ctx.body.get(name).and_then(Value::as_str))
                            .map(str::to_owned)
                    };
                    let Some(state) = param("state").filter(|s| !s.is_empty()) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let decrypted_pkg = match symmetric_decrypt(
                        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyPackage),
                        &state,
                    ) {
                        Ok(s) => s,
                        Err(_) => {
                            ctx.context.logger.debug(
                                "OAuth proxy: could not decrypt state package, falling back to regular callback",
                                &[],
                            );
                            return Ok(MiddlewareOutcome::Continue);
                        }
                    };
                    let Ok(state_pkg) =
                        serde_json::from_str::<OAuthProxyStatePackage>(&decrypted_pkg)
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    if !state_pkg.is_oauth_proxy
                        || state_pkg.state.is_empty()
                        || state_pkg.state_cookie.is_empty()
                    {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let decrypted_state = match symmetric_decrypt(
                        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyState),
                        &state_pkg.state_cookie,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            ctx.context.logger.error(
                                "Failed to decrypt OAuth proxy state cookie:",
                                &[Error::other(err).into()],
                            );
                            return Ok(MiddlewareOutcome::Continue);
                        }
                    };
                    let Ok(state_data) = serde_json::from_str::<StateData>(&decrypted_state) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let default_prod_error_url = ctx
                        .context
                        .options
                        .on_api_error
                        .error_url
                        .as_deref()
                        .filter(|u| !u.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{}/error", ctx.context.base_url));

                    let provider_id = ctx.params.get("id").map(String::as_str).unwrap_or_default();

                    let mut proxy_callback_url = match Url::parse(&state_data.callback_url) {
                        Ok(u)
                            if is_exact_proxy_callback_url(&u, base_path_of(&ctx), provider_id) =>
                        {
                            u
                        }
                        _ => {
                            ctx.context.logger.warn(
                                "OAuth proxy production callback rejected invalid proxy destination",
                                &[],
                            );
                            return Err(redirect_on_error(
                                &default_prod_error_url,
                                "invalid_callback_url",
                                None,
                            ));
                        }
                    };

                    let error_url = state_data
                        .error_url
                        .as_deref()
                        .filter(|u| {
                            !u.is_empty() && is_safe_preview_target(&ctx, u, &proxy_callback_url)
                        })
                        .map(str::to_owned)
                        .unwrap_or(default_prod_error_url);

                    if let Some(ref inner_state) = state_data.oauth_state
                        && inner_state != &state_pkg.state
                    {
                        return Err(redirect_on_error(&error_url, "state_mismatch", None));
                    }

                    if let Some(err) = param("error").filter(|s| !s.is_empty()) {
                        return Err(redirect_on_error(&error_url, &err, None));
                    }
                    let Some(code) = param("code").filter(|s| !s.is_empty()) else {
                        return Err(redirect_on_error(&error_url, "no_code", None));
                    };

                    let final_callback_url = proxy_callback_url
                        .query_pairs()
                        .find(|(k, _)| k == "callbackURL")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_else(|| state_data.callback_url.clone());

                    if !is_safe_preview_target(&ctx, &final_callback_url, &proxy_callback_url) {
                        ctx.context.logger.warn(
                            "OAuth proxy production callback rejected untrusted nested callbackURL",
                            &[],
                        );
                        return Err(redirect_on_error(&error_url, "invalid_callback_url", None));
                    }
                    if let Some(ref new_user_url) = state_data.new_user_url
                        && !new_user_url.is_empty()
                        && !is_safe_preview_target(&ctx, new_user_url, &proxy_callback_url)
                    {
                        ctx.context.logger.warn(
                            "OAuth proxy production callback rejected untrusted newUserCallbackURL",
                            &[],
                        );
                        return Err(redirect_on_error(&error_url, "invalid_callback_url", None));
                    }

                    let Some(provider) = ctx
                        .context
                        .social_providers
                        .iter()
                        .find(|p| p.id() == provider_id)
                        .cloned()
                    else {
                        return Err(redirect_on_error(
                            &error_url,
                            "oauth_provider_not_found",
                            None,
                        ));
                    };

                    let exchanged = exchange_oauth_callback(
                        &ctx,
                        &*provider,
                        OAuthCallbackInput {
                            code,
                            code_verifier: state_data.code_verifier.clone(),
                            iss: param("iss"),
                            device_id: param("device_id"),
                            user: param("user"),
                            id_token_nonce: state_data.id_token_nonce.clone(),
                        },
                    )
                    .await?;
                    let identity = match exchanged {
                        Ok(id) => id,
                        Err(code) => return Err(redirect_on_error(&error_url, code, None)),
                    };

                    let Some(email) = identity
                        .user_info
                        .info
                        .email
                        .clone()
                        .filter(|e| !e.is_empty())
                    else {
                        return Err(redirect_on_error(&error_url, "email_not_found", None));
                    };

                    let disable_sign_up = (provider.disable_implicit_sign_up()
                        && state_data.request_sign_up != Some(true))
                        || provider.disable_sign_up();

                    let payload = PassthroughPayload {
                        user_info: PassthroughUserInfo {
                            id: identity.account_key.account_id.clone(),
                            email,
                            name: Some(identity.user_info.info.name.clone().unwrap_or_default()),
                            image: identity.user_info.info.image.clone(),
                            email_verified: identity.user_info.info.email_verified,
                        },
                        profile: Some(identity.provider_profile),
                        scopes: identity.tokens.scopes.clone(),
                        account: PassthroughAccount {
                            provider_id: identity.account_key.provider_id.clone(),
                            account_id: identity.account_key.account_id.clone(),
                            issuer: provider.issuer().map(str::to_owned),
                            access_token: identity.tokens.access_token.clone(),
                            refresh_token: identity.tokens.refresh_token.clone(),
                            id_token: identity.tokens.id_token.clone(),
                            access_token_expires_at: identity.tokens.access_token_expires_at,
                            refresh_token_expires_at: identity.tokens.refresh_token_expires_at,
                            scope: identity.tokens.scopes.as_ref().map(|s| s.join(",")),
                        },
                        state: state_pkg.state,
                        callback_url: final_callback_url,
                        new_user_url: state_data.new_user_url,
                        error_url: state_data.error_url,
                        disable_sign_up: Some(disable_sign_up),
                        timestamp: Utc::now().timestamp_millis(),
                    };

                    let encrypted_payload = symmetric_encrypt(
                        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyProfile),
                        &serde_json::to_string(&payload)?,
                    )
                    .map_err(Error::other)?;

                    proxy_callback_url
                        .query_pairs_mut()
                        .append_pair("profile", &encrypted_payload);

                    Err(redirect(&ctx, proxy_callback_url.as_str()))
                })
            }),
        };

        // AFTER 1: Package state and rewrite redirect_uri (if productionURL set) on preview sign-in/link-social
        let opts_after_signin = self.options.clone();
        let after_signin = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path.starts_with("/sign-in/social") || ctx.path == "/link-social"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts_after_signin.clone();
                Box::pin(async move {
                    if check_skip_proxy(&ctx, &opts) {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    let Some(Ok(EndpointResponse::Json(mut body))) = ctx.returned.clone() else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(provider_url) = body
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Ok(mut oauth_url) = Url::parse(provider_url) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let original_state = oauth_url
                        .query_pairs()
                        .find(|(k, _)| k == "state")
                        .map(|(_, v)| v.into_owned());
                    let Some(original_state) = original_state.filter(|s| !s.is_empty()) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let plaintext_state = if ctx.context.oauth_config.store_state_strategy
                        == StoreStateStrategy::Cookie
                    {
                        let set_cookie_joined = ctx
                            .response_headers
                            .as_ref()
                            .map(|h| {
                                h.get_all(SET_COOKIE)
                                    .iter()
                                    .filter_map(|v| v.to_str().ok())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_default();
                        let state_cookie_name = ctx
                            .context
                            .create_auth_cookie
                            .as_ref()
                            .map(|create| create("oauth_state", None).name)
                            .unwrap_or_else(|| "better-auth.oauth_state".to_owned());
                        let encrypted_val = parse_set_cookie_header(&set_cookie_joined)
                            .get(&state_cookie_name)
                            .map(|c| c.value.clone());
                        encrypted_val.and_then(|val| {
                            let key = derive_purpose_key(
                                &secret_key(&ctx.context),
                                EncryptionPurpose::OAuthStateCookie,
                            );
                            symmetric_decrypt(&key, &val).ok()
                        })
                    } else {
                        let adapter = ctx.context.require_internal_adapter()?;
                        adapter
                            .find_verification_value(&get_auth_state_verification_identifier(
                                &original_state,
                            ))
                            .await?
                            .map(|v| v.value)
                    };

                    let Some(plaintext_state) = plaintext_state else {
                        ctx.context
                            .logger
                            .warn("No OAuth state found for proxy", &[]);
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let state_cookie = match symmetric_encrypt(
                        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyState),
                        &plaintext_state,
                    ) {
                        Ok(s) => s,
                        Err(_) => return Ok(MiddlewareOutcome::Continue),
                    };
                    let pkg = OAuthProxyStatePackage {
                        state: original_state.clone(),
                        state_cookie,
                        is_oauth_proxy: true,
                    };
                    let Ok(pkg_json) = serde_json::to_string(&pkg) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Ok(encrypted_pkg) = symmetric_encrypt(
                        &encryption_key(&ctx, &opts, EncryptionPurpose::OAuthProxyPackage),
                        &pkg_json,
                    ) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    // Bind database-mode proxy completion to the initiating browser via a signed cookie.
                    if let Some(create) = ctx.context.create_auth_cookie.as_ref() {
                        let proof_cookie = create(
                            PROXY_BROWSER_PROOF_COOKIE,
                            Some(&CookieOptions {
                                max_age: Some(10 * 60),
                                http_only: Some(true),
                                ..Default::default()
                            }),
                        );
                        set_signed_cookie(&ctx, &proof_cookie, &original_state)?;
                    }

                    // Rewrite `state` and (when productionURL is configured) `redirect_uri`.
                    let mut pairs: Vec<(String, String)> = oauth_url
                        .query_pairs()
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    let prod_base = opts.production_url.as_deref().map(|prod| {
                        format!("{}{}", trim_trailing_slashes(prod), base_path_of(&ctx))
                    });
                    for (k, v) in &mut pairs {
                        if k == "state" {
                            *v = encrypted_pkg.clone();
                        } else if k == "redirect_uri"
                            && let Some(ref prod_base) = prod_base
                            && let Some(rest) = v.strip_prefix(&ctx.context.base_url)
                        {
                            *v = format!("{prod_base}{rest}");
                        }
                    }
                    {
                        let mut qp = oauth_url.query_pairs_mut();
                        qp.clear();
                        for (k, v) in &pairs {
                            qp.append_pair(k, v);
                        }
                    }

                    let new_url = oauth_url.to_string();
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("url".to_owned(), Value::String(new_url.clone()));
                    }
                    if ctx
                        .response_headers
                        .as_ref()
                        .is_some_and(|h| h.contains_key(LOCATION))
                        && let Ok(loc) = http::HeaderValue::try_from(new_url)
                    {
                        ctx.set_header(LOCATION, loc);
                    }
                    Ok(MiddlewareOutcome::Respond(EndpointResponse::Json(body)))
                })
            }),
        };

        // AFTER 2: Unwrap same-origin proxy redirect on /callback/:id ONLY when path, provider,
        // authenticated transaction state, and nested destination all validate cleanly.
        let opts_after_cb = self.options.clone();
        let after_callback = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/callback/:id"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts_after_cb.clone();
                Box::pin(async move {
                    let location = ctx
                        .response_headers
                        .as_ref()
                        .and_then(|h| h.get(LOCATION))
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let Some(location) = location else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Ok(loc_url) = Url::parse(&location) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let provider_id = ctx.params.get("id").map(String::as_str).unwrap_or_default();
                    if provider_id.is_empty()
                        || !is_exact_proxy_callback_url(&loc_url, base_path_of(&ctx), provider_id)
                    {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    // Require authenticated transaction state (active callback state or newly established session).
                    let has_oauth_state = get_oauth_state().await.ok().flatten().is_some();
                    if ctx.new_session().is_none() && !has_oauth_state {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    let production_url = opts
                        .production_url
                        .as_deref()
                        .or(match &ctx.context.options.base_url {
                            Some(BaseUrlConfig::Static(s)) if !s.is_empty() => Some(s.as_str()),
                            _ => None,
                        })
                        .unwrap_or(&ctx.context.base_url);
                    let production_origin = get_origin(production_url);
                    if Some(loc_url.origin().ascii_serialization()) != production_origin {
                        return Ok(MiddlewareOutcome::Continue);
                    }
                    let Some((_, new_loc)) =
                        loc_url.query_pairs().find(|(k, _)| k == "callbackURL")
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    if !is_safe_redirect_target(&ctx, new_loc.as_ref()) {
                        let default_error_url = ctx
                            .context
                            .options
                            .on_api_error
                            .error_url
                            .as_deref()
                            .filter(|u| !u.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("{}/error", ctx.context.base_url));
                        ctx.context.logger.warn(
                            "OAuth proxy after_callback rejected untrusted nested callbackURL",
                            &[],
                        );
                        return Err(redirect_on_error(
                            &default_error_url,
                            "invalid_callback_url",
                            None,
                        ));
                    }
                    if let Ok(val) = http::HeaderValue::try_from(new_loc.as_ref()) {
                        ctx.set_header(LOCATION, val);
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: vec![before_signin, before_callback],
            after: vec![after_signin, after_callback],
        }
    }
}
