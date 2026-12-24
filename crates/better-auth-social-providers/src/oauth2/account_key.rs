//! Which account a provider response is about.

use better_auth_core::error::{ApiError, BASE_ERROR_CODES, BetterAuthError, Result};
use better_auth_core::types::{AccountKey, OAuth2Tokens, OAuthAccountKeyContext, SocialProvider};
use http::StatusCode;
use serde_json::Value;

/// What `undefined`, `null`, and numbers that are not finite look like as
/// text, in JavaScript or Rust. Without this check all users of a provider
/// whose subject is missing would share one account.
const MISSING_SUBJECTS: &[&str] = &[
    "undefined",
    "null",
    "NaN",
    "Infinity",
    "-Infinity",
    "inf",
    "-inf",
];

/// The stable key of the account a provider response is about.
///
/// It is derived from the raw profile and the tokens only. The user returned
/// by `map_profile_to_user` is not passed on, so mapping a profile cannot
/// change whose account it is.
///
/// # Errors
///
/// Fails with `OAUTH_ACCOUNT_SUBJECT_INVALID` when the provider returns no
/// usable subject.
pub async fn resolve_oauth_account_key(
    provider: &dyn SocialProvider,
    tokens: &OAuth2Tokens,
    profile: &Value,
) -> Result<AccountKey> {
    let context = OAuthAccountKeyContext {
        tokens: tokens.clone(),
        profile: profile.clone(),
    };
    let account_id = provider.account_subject(&context).await?;
    if account_id.trim().is_empty() || MISSING_SUBJECTS.contains(&account_id.as_str()) {
        return Err(BetterAuthError::new("OAUTH_ACCOUNT_SUBJECT_INVALID").into());
    }
    Ok(AccountKey {
        provider_id: provider.id().to_owned(),
        account_id,
    })
}

/// Like [`resolve_oauth_account_key`], for endpoints that answer the client
/// directly.
///
/// # Errors
///
/// Every failure becomes the same `401` error, since the reason may expose
/// details of the application.
pub async fn resolve_oauth_account_key_for_api(
    provider: &dyn SocialProvider,
    tokens: &OAuth2Tokens,
    profile: &Value,
) -> Result<AccountKey> {
    let key = resolve_oauth_account_key(provider, tokens, profile).await;
    key.map_err(|_| {
        ApiError::from(
            StatusCode::UNAUTHORIZED,
            BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO,
        )
        .into()
    })
}
