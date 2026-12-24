//! Stored tokens and callback paths.

use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthContext, SocialProvider};
use better_auth_crypto::{SecretConfig, SecretKey, symmetric_decrypt, symmetric_encrypt};

/// The secret, with the older versions that still decrypt data.
pub(super) fn secret_key(context: &AuthContext) -> SecretKey {
    match &context.secret_config {
        Some(config) => SecretKey::Rotated(SecretConfig {
            keys: config.keys.clone(),
            current_version: config.current_version,
            legacy_secret: config.legacy_secret.clone(),
        }),
        None => SecretKey::Single(context.secret.0.clone()),
    }
}

fn encrypts_tokens(context: &AuthContext) -> bool {
    context.options.account.encrypt_oauth_tokens == Some(true)
}

/// Whether text looks like the output of [`set_token_util`].
fn is_likely_encrypted(token: &str) -> bool {
    token.starts_with("$ba$")
        || (token.len().is_multiple_of(2) && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Decrypts a stored token.
///
/// Tokens stored before `encrypt_oauth_tokens` was enabled are returned as
/// they are.
///
/// # Errors
///
/// Fails when the token was encrypted with another secret.
pub fn decrypt_oauth_token(token: &str, context: &AuthContext) -> Result<String> {
    if token.is_empty() || !encrypts_tokens(context) || !is_likely_encrypted(token) {
        return Ok(token.to_owned());
    }
    symmetric_decrypt(&secret_key(context), token).map_err(Error::other)
}

/// Prepares a token for storage, encrypting it when `encrypt_oauth_tokens` is
/// enabled.
pub fn set_token_util(token: Option<&str>, context: &AuthContext) -> Result<Option<String>> {
    match token {
        Some(token) if encrypts_tokens(context) && !token.is_empty() => {
            let encrypted = symmetric_encrypt(&secret_key(context), token);
            encrypted.map(Some).map_err(Error::other)
        }
        token => Ok(token.map(str::to_owned)),
    }
}

/// The path of the callback below the base URL, starting with a slash.
pub fn get_oauth_callback_path(provider: &dyn SocialProvider) -> String {
    match provider.callback_path().filter(|path| !path.is_empty()) {
        Some(path) if path.starts_with('/') => path.to_owned(),
        Some(path) => format!("/{path}"),
        None => format!("/callback/{}", provider.id()),
    }
}
