//! CAPTCHA / bot protection plugin supporting Cloudflare Turnstile, Google reCAPTCHA,
//! hCaptcha, CaptchaFox, Vercel BotID, and Cap (custom siteverify endpoint).
//!
//! Ported from `packages/better-auth/src/plugins/captcha/`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use better_auth::api::get_request_ip;
use better_auth_core::define_error_codes;
use better_auth_core::error::{Error, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthRequest, AuthResponse, Plugin, PluginInit, RequestOutcome,
};
use better_auth_utils::url::normalize_pathname;
use better_auth_utils::wildcard::wildcard_match;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

/// Upper bound (in milliseconds) for a single provider verification request.
pub const CAPTCHA_VERIFY_TIMEOUT_MS: u64 = 10_000;

/// Maximum response body size (in bytes) accepted from a CAPTCHA siteverify endpoint (256 KiB).
pub const CAPTCHA_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default protected endpoints when `endpoints` is not configured.
pub const DEFAULT_CAPTCHA_ENDPOINTS: &[&str] = &[
    "/sign-up/email",
    "/sign-in/email",
    "/request-password-reset",
];

/// Default siteverify URLs for each HTTP-based CAPTCHA provider.
pub mod site_verify_urls {
    /// Cloudflare Turnstile verification endpoint.
    pub const CLOUDFLARE_TURNSTILE: &str =
        "https://challenges.cloudflare.com/turnstile/v0/siteverify";
    /// Google reCAPTCHA verification endpoint.
    pub const GOOGLE_RECAPTCHA: &str = "https://www.google.com/recaptcha/api/siteverify";
    /// hCaptcha verification endpoint.
    pub const HCAPTCHA: &str = "https://api.hcaptcha.com/siteverify";
    /// CaptchaFox verification endpoint.
    pub const CAPTCHAFOX: &str = "https://api.captchafox.com/siteverify";
}

define_error_codes! {
    /// External error codes returned to clients by the CAPTCHA plugin.
    pub struct CaptchaErrorCodes;
    /// CAPTCHA external error codes.
    pub const CAPTCHA_ERROR_CODES;
    {
        VERIFICATION_FAILED: "Captcha verification failed",
        MISSING_RESPONSE: "Missing CAPTCHA response",
        UNKNOWN_ERROR: "Something went wrong",
    }
}

define_error_codes! {
    /// Internal error codes logged server-side by the CAPTCHA plugin.
    pub struct CaptchaInternalErrorCodes;
    /// CAPTCHA internal error codes.
    pub const CAPTCHA_INTERNAL_ERROR_CODES;
    {
        MISSING_SECRET_KEY: "Missing secret key",
        SERVICE_UNAVAILABLE: "CAPTCHA service unavailable",
    }
}

/// BotID verification verdict returned by Vercel BotID.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotIdVerification {
    /// Whether the request was classified as a bot.
    pub is_bot: bool,
    /// Whether the bot is a verified bot.
    pub is_verified_bot: Option<bool>,
    /// Name of the verified bot, if any.
    pub verified_bot_name: Option<String>,
    /// Category of the verified bot, if any.
    pub verified_bot_category: Option<String>,
}

/// Context passed to [`CaptchaProvider::VercelBotId`]'s `validate_request` callback.
#[derive(Debug, Clone)]
pub struct ValidateBotIdRequestContext {
    /// The incoming HTTP request.
    pub request: Arc<AuthRequest>,
    /// The BotID verdict.
    pub verification: BotIdVerification,
}

/// Provider-specific configuration for [`CaptchaOptions`].
#[derive(Clone)]
pub enum CaptchaProvider {
    /// Cloudflare Turnstile.
    CloudflareTurnstile {
        /// Provider secret key.
        secret_key: String,
        /// Optional expected `action` bound to the widget token.
        expected_action: Option<String>,
        /// Optional allow-list of hostnames the token must have been issued for.
        allowed_hostnames: Option<Vec<String>>,
    },
    /// Google reCAPTCHA (v2 and v3).
    GoogleRecaptcha {
        /// Provider secret key.
        secret_key: String,
        /// Minimum v3 score threshold (defaults to `0.5`).
        min_score: Option<f64>,
        /// Optional expected v3 `action`.
        expected_action: Option<String>,
        /// Optional allow-list of hostnames.
        allowed_hostnames: Option<Vec<String>>,
    },
    /// hCaptcha.
    HCaptcha {
        /// Provider secret key.
        secret_key: String,
        /// Optional site key.
        site_key: Option<String>,
    },
    /// CaptchaFox.
    CaptchaFox {
        /// Provider secret key.
        secret_key: String,
        /// Optional site key.
        site_key: Option<String>,
    },
    /// Cap (self-hosted proof-of-work CAPTCHA using a custom `siteverify` endpoint).
    Cap {
        /// Provider secret key.
        secret_key: String,
        /// Verification endpoint URL (can also be supplied via `site_verify_url_override`).
        site_verify_url: Option<String>,
    },
    /// Vercel BotID server-side check.
    VercelBotId {
        /// Callback running BotID's server verification.
        check_bot_id: AsyncCallback<(), BotIdVerification>,
        /// Optional custom predicate deciding whether to allow the request.
        validate_request: Option<AsyncCallback<ValidateBotIdRequestContext, bool>>,
    },
}

impl std::fmt::Debug for CaptchaProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CloudflareTurnstile {
                expected_action,
                allowed_hostnames,
                ..
            } => f
                .debug_struct("CloudflareTurnstile")
                .field("expected_action", expected_action)
                .field("allowed_hostnames", allowed_hostnames)
                .finish_non_exhaustive(),
            Self::GoogleRecaptcha {
                min_score,
                expected_action,
                allowed_hostnames,
                ..
            } => f
                .debug_struct("GoogleRecaptcha")
                .field("min_score", min_score)
                .field("expected_action", expected_action)
                .field("allowed_hostnames", allowed_hostnames)
                .finish_non_exhaustive(),
            Self::HCaptcha { site_key, .. } => f
                .debug_struct("HCaptcha")
                .field("site_key", site_key)
                .finish_non_exhaustive(),
            Self::CaptchaFox { site_key, .. } => f
                .debug_struct("CaptchaFox")
                .field("site_key", site_key)
                .finish_non_exhaustive(),
            Self::Cap {
                site_verify_url, ..
            } => f
                .debug_struct("Cap")
                .field("site_verify_url", site_verify_url)
                .finish_non_exhaustive(),
            Self::VercelBotId {
                validate_request, ..
            } => f
                .debug_struct("VercelBotId")
                .field("has_validate_request", &validate_request.is_some())
                .finish_non_exhaustive(),
        }
    }
}

/// Options for the [`captcha`] plugin.
#[derive(Debug, Clone)]
pub struct CaptchaOptions {
    /// Selected CAPTCHA provider and its credentials/settings.
    pub provider: CaptchaProvider,
    /// Protected endpoints relative to the auth base path (supports `*` and `**` wildcards).
    /// Defaults to `["/sign-up/email", "/sign-in/email", "/request-password-reset"]`.
    pub endpoints: Option<Vec<String>>,
    /// Override the provider verification URL (used by Cap and offline test mock servers).
    pub site_verify_url_override: Option<String>,
    /// Verification timeout in milliseconds. Defaults to [`CAPTCHA_VERIFY_TIMEOUT_MS`] (`10_000`).
    pub timeout_ms: Option<u64>,
    /// Whether to trust an explicit `x-captcha-user-remote-ip` request header ahead of
    /// Better Auth's shared trusted IP resolver (`get_request_ip`).
    ///
    /// Defaults to `false` so untrusted callers cannot spoof their remote IP.
    pub trust_remote_ip_header: bool,
}

impl CaptchaOptions {
    /// Creates options for the given provider with default endpoints and timeout.
    pub fn new(provider: CaptchaProvider) -> Self {
        Self {
            provider,
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }
    }
}

/// Validates [`CaptchaOptions`] (including finite `min_score` in `0.0..=1.0`).
pub fn validate_captcha_options(options: &CaptchaOptions) -> Result<()> {
    if let CaptchaProvider::GoogleRecaptcha {
        min_score: Some(score),
        ..
    } = &options.provider
        && (!score.is_finite() || !(0.0..=1.0).contains(score))
    {
        return Err(Error::msg(format!(
            "Google reCAPTCHA min_score must be a finite number between 0.0 and 1.0, got {score}"
        )));
    }
    Ok(())
}

async fn read_bounded_captcha_json<T: DeserializeOwned>(mut resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    if status.is_redirection() || !status.is_success() {
        return Err(Error::msg(
            CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message,
        ));
    }
    if let Some(len) = resp.content_length()
        && len > CAPTCHA_MAX_RESPONSE_BYTES as u64
    {
        return Err(Error::msg(
            CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message,
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?
    {
        if buf.len().saturating_add(chunk.len()) > CAPTCHA_MAX_RESPONSE_BYTES {
            return Err(Error::msg(
                CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&buf)
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))
}

fn middleware_response(status: StatusCode, code: &str, message: &str) -> AuthResponse {
    let body = json!({
        "code": code,
        "message": message,
    })
    .to_string();
    let mut response = AuthResponse::new(Bytes::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn verification_failed_response() -> AuthResponse {
    middleware_response(
        StatusCode::FORBIDDEN,
        CAPTCHA_ERROR_CODES.VERIFICATION_FAILED.code,
        CAPTCHA_ERROR_CODES.VERIFICATION_FAILED.message,
    )
}

fn resolve_request_url(request: &AuthRequest, base_url: &str) -> String {
    let uri = request.uri().to_string();
    if uri.starts_with("http://") || uri.starts_with("https://") {
        return uri;
    }
    if let Ok(base) = Url::parse(base_url)
        && let Ok(joined) = base.join(&uri)
    {
        return joined.to_string();
    }
    format!("http://localhost{uri}")
}

fn extract_remote_ip(
    request: &AuthRequest,
    ctx: &AuthContext,
    trust_remote_ip_header: bool,
) -> Option<String> {
    if trust_remote_ip_header
        && let Some(explicit) = request
            .headers()
            .get("x-captcha-user-remote-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_owned());
    }
    get_request_ip(ctx, request)
}

#[derive(Debug, Deserialize)]
struct TurnstileResponse {
    success: bool,
    #[serde(rename = "error-codes", default)]
    error_codes: Option<Vec<String>>,
    hostname: Option<String>,
    action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RecaptchaResponse {
    success: bool,
    score: Option<f64>,
    hostname: Option<String>,
    action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BasicSiteVerifyResponse {
    success: bool,
}

#[allow(clippy::too_many_arguments)]
async fn verify_turnstile(
    client: &reqwest::Client,
    url: &str,
    secret_key: &str,
    captcha_response: &str,
    remote_ip: Option<&str>,
    expected_action: Option<&str>,
    allowed_hostnames: Option<&[String]>,
    ctx: &AuthContext,
) -> Result<Option<AuthResponse>> {
    let mut payload = Map::new();
    payload.insert("secret".to_owned(), Value::String(secret_key.to_owned()));
    payload.insert(
        "response".to_owned(),
        Value::String(captcha_response.to_owned()),
    );
    if let Some(ip) = remote_ip {
        payload.insert("remoteip".to_owned(), Value::String(ip.to_owned()));
    }

    let resp = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .json(&Value::Object(payload))
        .send()
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?;
    let data: TurnstileResponse = read_bounded_captcha_json(resp).await?;

    let fail_with_log = |details: Map<String, Value>| {
        let mut obj = Map::new();
        obj.insert(
            "provider".to_owned(),
            Value::String("cloudflare-turnstile".to_owned()),
        );
        obj.extend(details);
        ctx.logger.warn(
            "Cloudflare Turnstile verification failed",
            &[Value::Object(obj).into()],
        );
        Some(verification_failed_response())
    };

    if !data.success {
        let mut details = Map::new();
        details.insert(
            "reason".to_owned(),
            Value::String("siteverify_rejected".to_owned()),
        );
        details.insert(
            "errorCodes".to_owned(),
            json!(data.error_codes.unwrap_or_default()),
        );
        if let Some(hostname) = data.hostname.filter(|s| !s.is_empty()) {
            details.insert("hostname".to_owned(), Value::String(hostname));
        }
        if let Some(action) = data.action.filter(|s| !s.is_empty()) {
            details.insert("action".to_owned(), Value::String(action));
        }
        return Ok(fail_with_log(details));
    }

    if let Some(expected) = expected_action
        && !expected.is_empty()
        && data.action.as_deref() != Some(expected)
    {
        let mut details = Map::new();
        details.insert(
            "reason".to_owned(),
            Value::String("action_mismatch".to_owned()),
        );
        details.insert(
            "expectedAction".to_owned(),
            Value::String(expected.to_owned()),
        );
        details.insert("actualAction".to_owned(), json!(data.action));
        return Ok(fail_with_log(details));
    }

    if let Some(allowed) = allowed_hostnames
        && !allowed.is_empty()
        && !data
            .hostname
            .as_deref()
            .is_some_and(|h| allowed.iter().any(|a| a == h))
    {
        let mut details = Map::new();
        details.insert(
            "reason".to_owned(),
            Value::String("hostname_mismatch".to_owned()),
        );
        details.insert("allowedHostnames".to_owned(), json!(allowed));
        details.insert("actualHostname".to_owned(), json!(data.hostname));
        return Ok(fail_with_log(details));
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn verify_recaptcha(
    client: &reqwest::Client,
    url: &str,
    secret_key: &str,
    captcha_response: &str,
    remote_ip: Option<&str>,
    min_score: f64,
    expected_action: Option<&str>,
    allowed_hostnames: Option<&[String]>,
) -> Result<Option<AuthResponse>> {
    let mut form = vec![("secret", secret_key), ("response", captcha_response)];
    if let Some(ip) = remote_ip {
        form.push(("remoteip", ip));
    }
    let encoded = serde_urlencoded::to_string(&form).map_err(Error::other)?;
    let resp = client
        .post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?;
    let data: RecaptchaResponse = read_bounded_captcha_json(resp).await?;

    if !data.success || data.score.is_some_and(|score| score < min_score) {
        return Ok(Some(verification_failed_response()));
    }
    if let Some(expected) = expected_action
        && !expected.is_empty()
        && data.action.as_deref() != Some(expected)
    {
        return Ok(Some(verification_failed_response()));
    }
    if let Some(allowed) = allowed_hostnames
        && !allowed.is_empty()
        && !data
            .hostname
            .as_deref()
            .is_some_and(|h| allowed.iter().any(|a| a == h))
    {
        return Ok(Some(verification_failed_response()));
    }
    Ok(None)
}

async fn verify_form_provider(
    client: &reqwest::Client,
    url: &str,
    secret_key: &str,
    captcha_response: &str,
    site_key: Option<&str>,
    remote_ip: Option<&str>,
    remote_ip_field: &str,
) -> Result<Option<AuthResponse>> {
    let mut form = vec![("secret", secret_key), ("response", captcha_response)];
    if let Some(sk) = site_key.filter(|s| !s.is_empty()) {
        form.push(("sitekey", sk));
    }
    if let Some(ip) = remote_ip {
        form.push((remote_ip_field, ip));
    }
    let encoded = serde_urlencoded::to_string(&form).map_err(Error::other)?;
    let resp = client
        .post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?;
    let data: BasicSiteVerifyResponse = read_bounded_captcha_json(resp).await?;
    if !data.success {
        return Ok(Some(verification_failed_response()));
    }
    Ok(None)
}

async fn verify_cap(
    client: &reqwest::Client,
    url: &str,
    secret_key: &str,
    captcha_response: &str,
) -> Result<Option<AuthResponse>> {
    let resp = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .json(&json!({
            "secret": secret_key,
            "response": captcha_response,
        }))
        .send()
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?;
    let data: BasicSiteVerifyResponse = read_bounded_captcha_json(resp).await?;
    if !data.success {
        return Ok(Some(verification_failed_response()));
    }
    Ok(None)
}

/// Runs Vercel BotID verification with the shared verification timeout.
pub async fn verify_vercel_bot_id(
    request: Arc<AuthRequest>,
    check_bot_id: &AsyncCallback<(), BotIdVerification>,
    validate_request: Option<&AsyncCallback<ValidateBotIdRequestContext, bool>>,
    timeout_ms: u64,
) -> Result<Option<AuthResponse>> {
    let fut = async {
        let verification = check_bot_id(()).await?;
        let is_valid = match validate_request {
            Some(validator) => {
                validator(ValidateBotIdRequestContext {
                    request,
                    verification,
                })
                .await?
            }
            None => !verification.is_bot,
        };
        Ok::<bool, Error>(is_valid)
    };
    let is_valid = tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?
        .map_err(|_| Error::msg(CAPTCHA_INTERNAL_ERROR_CODES.SERVICE_UNAVAILABLE.message))?;

    if is_valid {
        Ok(None)
    } else {
        Ok(Some(verification_failed_response()))
    }
}

/// The CAPTCHA anti-abuse plugin.
#[derive(Debug, Clone)]
pub struct CaptchaPlugin {
    options: Arc<CaptchaOptions>,
}

/// Creates a new [`CaptchaPlugin`].
pub fn captcha(options: CaptchaOptions) -> CaptchaPlugin {
    CaptchaPlugin {
        options: Arc::new(options),
    }
}

impl CaptchaPlugin {
    async fn handle_request(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext,
    ) -> Result<Option<AuthResponse>> {
        let endpoints: Vec<&str> = match &self.options.endpoints {
            Some(list) if !list.is_empty() => list.iter().map(String::as_str).collect(),
            _ => DEFAULT_CAPTCHA_ENDPOINTS.to_vec(),
        };

        let base_path = Url::parse(&ctx.base_url)
            .map(|u| u.path().to_owned())
            .unwrap_or_else(|_| {
                ctx.options
                    .base_path
                    .clone()
                    .unwrap_or_else(|| "/api/auth".to_owned())
            });
        let request_url = resolve_request_url(request, &ctx.base_url);
        let pathname = normalize_pathname(&request_url, &base_path);

        let matched = endpoints.iter().any(|endpoint| {
            if endpoint.contains('*') {
                wildcard_match(endpoint).is_match(&pathname)
            } else {
                *endpoint == pathname
            }
        });
        if !matched {
            return Ok(None);
        }

        let timeout_ms = self.options.timeout_ms.unwrap_or(CAPTCHA_VERIFY_TIMEOUT_MS);

        if let CaptchaProvider::VercelBotId {
            check_bot_id,
            validate_request,
        } = &self.options.provider
        {
            return verify_vercel_bot_id(
                Arc::new(request.clone()),
                check_bot_id,
                validate_request.as_ref(),
                timeout_ms,
            )
            .await;
        }

        let secret_key = match &self.options.provider {
            CaptchaProvider::CloudflareTurnstile { secret_key, .. }
            | CaptchaProvider::GoogleRecaptcha { secret_key, .. }
            | CaptchaProvider::HCaptcha { secret_key, .. }
            | CaptchaProvider::CaptchaFox { secret_key, .. }
            | CaptchaProvider::Cap { secret_key, .. } => secret_key.as_str(),
            CaptchaProvider::VercelBotId { .. } => unreachable!(),
        };
        if secret_key.is_empty() {
            return Err(Error::msg(
                CAPTCHA_INTERNAL_ERROR_CODES.MISSING_SECRET_KEY.message,
            ));
        }

        let captcha_response = request
            .headers()
            .get("x-captcha-response")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty());
        let Some(captcha_response) = captcha_response else {
            return Ok(Some(middleware_response(
                StatusCode::BAD_REQUEST,
                CAPTCHA_ERROR_CODES.MISSING_RESPONSE.code,
                CAPTCHA_ERROR_CODES.MISSING_RESPONSE.message,
            )));
        };

        let remote_ip = extract_remote_ip(request, ctx, self.options.trust_remote_ip_header);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(Error::other)?;

        match &self.options.provider {
            CaptchaProvider::CloudflareTurnstile {
                secret_key,
                expected_action,
                allowed_hostnames,
            } => {
                let url = self
                    .options
                    .site_verify_url_override
                    .as_deref()
                    .unwrap_or(site_verify_urls::CLOUDFLARE_TURNSTILE);
                verify_turnstile(
                    &client,
                    url,
                    secret_key,
                    captcha_response,
                    remote_ip.as_deref(),
                    expected_action.as_deref(),
                    allowed_hostnames.as_deref(),
                    ctx,
                )
                .await
            }
            CaptchaProvider::GoogleRecaptcha {
                secret_key,
                min_score,
                expected_action,
                allowed_hostnames,
            } => {
                let url = self
                    .options
                    .site_verify_url_override
                    .as_deref()
                    .unwrap_or(site_verify_urls::GOOGLE_RECAPTCHA);
                verify_recaptcha(
                    &client,
                    url,
                    secret_key,
                    captcha_response,
                    remote_ip.as_deref(),
                    min_score.unwrap_or(0.5),
                    expected_action.as_deref(),
                    allowed_hostnames.as_deref(),
                )
                .await
            }
            CaptchaProvider::HCaptcha {
                secret_key,
                site_key,
            } => {
                let url = self
                    .options
                    .site_verify_url_override
                    .as_deref()
                    .unwrap_or(site_verify_urls::HCAPTCHA);
                verify_form_provider(
                    &client,
                    url,
                    secret_key,
                    captcha_response,
                    site_key.as_deref(),
                    remote_ip.as_deref(),
                    "remoteip",
                )
                .await
            }
            CaptchaProvider::CaptchaFox {
                secret_key,
                site_key,
            } => {
                let url = self
                    .options
                    .site_verify_url_override
                    .as_deref()
                    .unwrap_or(site_verify_urls::CAPTCHAFOX);
                verify_form_provider(
                    &client,
                    url,
                    secret_key,
                    captcha_response,
                    site_key.as_deref(),
                    remote_ip.as_deref(),
                    "remoteIp",
                )
                .await
            }
            CaptchaProvider::Cap {
                secret_key,
                site_verify_url,
            } => {
                let url = self
                    .options
                    .site_verify_url_override
                    .as_deref()
                    .or(site_verify_url.as_deref())
                    .ok_or_else(|| {
                        Error::msg(
                            "Cap provider requires site_verify_url or site_verify_url_override",
                        )
                    })?;
                verify_cap(&client, url, secret_key, captcha_response).await
            }
            CaptchaProvider::VercelBotId { .. } => unreachable!(),
        }
    }
}

#[async_trait]
impl Plugin for CaptchaPlugin {
    fn id(&self) -> &str {
        "captcha"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, _context: &AuthContext) -> Result<PluginInit> {
        validate_captcha_options(&self.options)?;
        Ok(PluginInit::default())
    }

    async fn on_request(
        &self,
        request: AuthRequest,
        context: &AuthContext,
    ) -> Result<RequestOutcome> {
        match Box::pin(self.handle_request(&request, context)).await {
            Ok(Some(response)) => Ok(RequestOutcome::Respond(response)),
            Ok(None) => Ok(RequestOutcome::Continue(request)),
            Err(err) => {
                context.logger.error(
                    &err.to_string(),
                    &[json!({
                        "endpoint": request.uri().to_string(),
                        "message": err.to_string(),
                    })
                    .into()],
                );
                Ok(RequestOutcome::Respond(middleware_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    CAPTCHA_ERROR_CODES.UNKNOWN_ERROR.code,
                    CAPTCHA_ERROR_CODES.UNKNOWN_ERROR.message,
                )))
            }
        }
    }

    fn error_codes(&self) -> &[RawError] {
        CaptchaErrorCodes::ALL
    }
}
