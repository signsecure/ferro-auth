//! Have I Been Pwned password breach checker plugin.
//!
//! Ported from `packages/better-auth/src/plugins/haveibeenpwned/`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use better_auth_core::context::try_current_endpoint_context;
use better_auth_core::define_error_codes;
use better_auth_core::error::{ApiError, Error, RawError, Result, is_api_error};
use better_auth_core::types::{AsyncCallback, AuthContext, Plugin, PluginInit};
use http::StatusCode;
use serde_json::json;
use sha1::{Digest, Sha1};

/// Default Have I Been Pwned Pwned Passwords range API base URL.
pub const DEFAULT_HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range";

/// Default timeout (in milliseconds) for HIBP range API requests.
pub const HIBP_TIMEOUT_MS: u64 = 10_000;

/// Maximum response body size (in bytes) accepted from the HIBP range API (2 MiB).
pub const HIBP_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

define_error_codes! {
    /// Error codes returned by the Have I Been Pwned plugin.
    pub struct HaveIBeenPwnedErrorCodes;
    /// Have I Been Pwned error codes.
    pub const HAVE_I_BEEN_PWNED_ERROR_CODES;
    {
        PASSWORD_COMPROMISED:
            "The password you entered has been compromised. Please choose a different password.",
    }
}

/// Options for the [`have_i_been_pwned`] plugin.
#[derive(Debug, Clone)]
pub struct HaveIBeenPwnedOptions {
    /// Custom error message returned when a compromised password is detected.
    pub custom_password_compromised_message: Option<String>,
    /// Endpoint paths where passwords are checked before hashing.
    pub paths: Option<Vec<String>>,
    /// Enables or disables password checks. Defaults to `true`.
    pub enabled: Option<bool>,
    /// Optional base URL override for the HIBP range API (e.g. for local mock testing).
    /// Defaults to [`DEFAULT_HIBP_RANGE_URL`].
    pub range_api_url: Option<String>,
    /// Optional request timeout in milliseconds. Defaults to [`HIBP_TIMEOUT_MS`] (`10_000`).
    pub timeout_ms: Option<u64>,
}

impl Default for HaveIBeenPwnedOptions {
    fn default() -> Self {
        Self {
            custom_password_compromised_message: None,
            paths: None,
            enabled: Some(true),
            range_api_url: None,
            timeout_ms: None,
        }
    }
}

/// Default endpoint paths checked by [`HaveIBeenPwnedPlugin`].
pub fn default_hibp_paths() -> Vec<String> {
    vec![
        "/sign-up/email".to_owned(),
        "/change-password".to_owned(),
        "/reset-password".to_owned(),
        "/set-password".to_owned(),
        "/email-otp/reset-password".to_owned(),
        "/phone-number/reset-password".to_owned(),
        "/admin/create-user".to_owned(),
        "/admin/set-user-password".to_owned(),
    ]
}

/// Strictly parses and validates an entire HIBP range response body.
///
/// Every non-empty line MUST conform to `<35-hex-chars>:<canonical-decimal-u64>`,
/// and at least one valid line must be present so unexpected 200 responses (e.g., HTML
/// error pages or truncated responses) fail closed instead of looking uncompromised.
fn get_password_compromise_count(
    response: &str,
    hash_suffix: &str,
) -> std::result::Result<u64, ()> {
    let mut matched_count: Option<u64> = None;
    let mut valid_line_count = 0usize;

    for raw_line in response.split('\n').map(|l| l.trim_end_matches('\r')) {
        if raw_line.is_empty() {
            continue;
        }
        let Some((suffix_part, count_part)) = raw_line.split_once(':') else {
            return Err(());
        };
        if suffix_part.len() != 35 || !suffix_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        if count_part.is_empty() || !count_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let count: u64 = count_part.parse().map_err(|_| ())?;
        if count.to_string() != count_part {
            return Err(());
        }
        valid_line_count += 1;
        if suffix_part.eq_ignore_ascii_case(hash_suffix) {
            matched_count = Some(count);
        }
    }

    if valid_line_count == 0 {
        return Err(());
    }
    Ok(matched_count.unwrap_or(0))
}

/// Checks whether a password appears in the Have I Been Pwned password corpus
/// using the default range API URL.
///
/// Only the first 5 hex characters of the SHA-1 hash are sent to the service.
pub async fn is_password_compromised(password: &str) -> Result<bool> {
    is_password_compromised_with_url(password, DEFAULT_HIBP_RANGE_URL).await
}

/// Checks whether a password appears in the Have I Been Pwned password corpus
/// against a configurable range API base URL (without trailing slash).
pub async fn is_password_compromised_with_url(password: &str, base_url: &str) -> Result<bool> {
    is_password_compromised_with_timeout(password, base_url, HIBP_TIMEOUT_MS).await
}

/// Checks whether a password appears in the Have I Been Pwned password corpus
/// against a configurable range API base URL and explicit timeout in milliseconds.
pub async fn is_password_compromised_with_timeout(
    password: &str,
    base_url: &str,
    timeout_ms: u64,
) -> Result<bool> {
    let result: Result<bool> = async {
        let mut hasher = Sha1::new();
        hasher.update(password.as_bytes());
        let sha1_hex = hex::encode_upper(hasher.finalize());
        let prefix = &sha1_hex[..5];
        let suffix = &sha1_hex[5..];

        let url = format!("{}/{}", base_url.trim_end_matches('/'), prefix);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(Error::other)?;
        let mut response = client
            .get(&url)
            .header("Add-Padding", "true")
            .header("User-Agent", "BetterAuth Password Checker")
            .send()
            .await
            .map_err(Error::other)?;

        if response.status().is_redirection() {
            return Err(Error::msg("HIBP range API redirect refused"));
        }
        if !response.status().is_success() {
            return Err(ApiError::with_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Failed to check password. Status: {}",
                    response.status().as_u16()
                ),
            )
            .into());
        }

        if let Some(len) = response.content_length()
            && len > HIBP_MAX_RESPONSE_BYTES as u64
        {
            return Err(Error::msg("HIBP range API response exceeded size limit"));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Error::other)? {
            if buf.len().saturating_add(chunk.len()) > HIBP_MAX_RESPONSE_BYTES {
                return Err(Error::msg("HIBP range API response exceeded size limit"));
            }
            buf.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(buf).map_err(Error::other)?;
        let count = get_password_compromise_count(&body, suffix)
            .map_err(|()| Error::msg("Invalid HIBP range response format"))?;
        Ok(count > 0)
    }
    .await;

    match result {
        Ok(compromised) => Ok(compromised),
        Err(err) if is_api_error(&err) => Err(err),
        Err(_) => Err(ApiError::with_message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to check password. Please try again later.",
        )
        .into()),
    }
}

async fn reject_compromised_password(
    password: &str,
    base_url: &str,
    timeout_ms: u64,
    custom_message: Option<&str>,
) -> Result<()> {
    if is_password_compromised_with_timeout(password, base_url, timeout_ms).await? {
        let message = custom_message
            .filter(|m| !m.is_empty())
            .unwrap_or(HAVE_I_BEEN_PWNED_ERROR_CODES.PASSWORD_COMPROMISED.message);
        let body = json!({
            "message": message,
            "code": HAVE_I_BEEN_PWNED_ERROR_CODES.PASSWORD_COMPROMISED.code,
        });
        return Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into());
    }
    Ok(())
}

/// Have I Been Pwned plugin checking passwords against the k-anonymity range API.
#[derive(Debug, Clone)]
pub struct HaveIBeenPwnedPlugin {
    options: Arc<HaveIBeenPwnedOptions>,
}

/// Creates a new [`HaveIBeenPwnedPlugin`].
pub fn have_i_been_pwned(options: HaveIBeenPwnedOptions) -> HaveIBeenPwnedPlugin {
    HaveIBeenPwnedPlugin {
        options: Arc::new(options),
    }
}

#[async_trait]
impl Plugin for HaveIBeenPwnedPlugin {
    fn id(&self) -> &str {
        "have-i-been-pwned"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, context: &AuthContext) -> Result<PluginInit> {
        let original_hash = context.password.hash.clone();
        let enabled = self.options.enabled.unwrap_or(true);
        let paths = Arc::new(
            self.options
                .paths
                .clone()
                .unwrap_or_else(default_hibp_paths),
        );
        let custom_message = self.options.custom_password_compromised_message.clone();
        let base_url = self
            .options
            .range_api_url
            .clone()
            .unwrap_or_else(|| DEFAULT_HIBP_RANGE_URL.to_owned());
        let timeout_ms = self.options.timeout_ms.unwrap_or(HIBP_TIMEOUT_MS);

        let wrapped = AsyncCallback::from_async(move |password: String| {
            let original_hash = original_hash.clone();
            let paths = paths.clone();
            let custom_message = custom_message.clone();
            let base_url = base_url.clone();
            Box::pin(async move {
                let hash_fn = original_hash
                    .ok_or_else(|| Error::msg("The auth context has no password hash function."))?;
                if !enabled {
                    return hash_fn(password).await;
                }
                let Some(ctx) = try_current_endpoint_context() else {
                    return hash_fn(password).await;
                };
                if ctx.path.is_empty() || !paths.iter().any(|p| p == &ctx.path) {
                    return hash_fn(password).await;
                }
                reject_compromised_password(
                    &password,
                    &base_url,
                    timeout_ms,
                    custom_message.as_deref(),
                )
                .await?;
                hash_fn(password).await
            })
        });

        Ok(PluginInit {
            context: Some(Box::new(move |ctx| {
                ctx.password.hash = Some(wrapped);
            })),
            options: None,
        })
    }

    fn error_codes(&self) -> &[RawError] {
        HaveIBeenPwnedErrorCodes::ALL
    }
}
