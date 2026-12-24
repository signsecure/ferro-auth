//! Values a provider adds to its accounts.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{OAuth2Tokens, SocialProvider};
use better_auth_oauth2::OAuth2UserInfo;

use super::input::{InputAction, parse_input_data};
use crate::bridge::{ProviderBridge, tokens_to_oauth2};

/// The columns Better Auth owns. The `get_account_fields` hook can never write
/// them, so it cannot hand an account to another user or replace its tokens.
const RESERVED_ACCOUNT_FIELDS: &[&str] = &[
    "id",
    "userId",
    "providerId",
    "accountId",
    "accessToken",
    "refreshToken",
    "idToken",
    "accessTokenExpiresAt",
    "refreshTokenExpiresAt",
    "scope",
    "password",
    "createdAt",
    "updatedAt",
];

/// Runs the `get_account_fields` hook of the provider and returns the values
/// to store on the account, or `None` when there are none.
///
/// Only declared fields that accept input are kept, and their input validators
/// apply. The adapter runs input transforms when it writes the account.
///
/// # Errors
///
/// Fails when the hook does, and with a `400` error when a validator rejects a
/// value.
pub async fn resolve_oauth_account_fields(
    ctx: &AuthEndpointContext,
    provider: &dyn SocialProvider,
    tokens: &OAuth2Tokens,
    user_info: &OAuth2UserInfo,
) -> Result<Option<DbRecord>> {
    let get_account_fields = ProviderBridge::of(provider)
        .and_then(ProviderBridge::options)
        .and_then(|options| options.get_account_fields.as_ref());
    let Some(get_account_fields) = get_account_fields else {
        return Ok(None);
    };
    let values = get_account_fields(tokens_to_oauth2(tokens), user_info.clone())
        .await
        .map_err(Error::other)?;
    let (Some(values), Some(account)) = (values, ctx.context.tables.get("account")) else {
        return Ok(None);
    };
    let accepted: DbRecord = values
        .into_iter()
        .filter(|(key, _)| {
            !RESERVED_ACCOUNT_FIELDS.contains(&key.as_str())
                && account
                    .fields
                    .get(key)
                    .is_some_and(|field| field.input != Some(false))
        })
        .map(|(key, value)| (key, value.into()))
        .collect();
    if accepted.is_empty() {
        return Ok(None);
    }
    // The adapter would transform the values a second time.
    let mut fields = account.fields.clone();
    for field in fields.values_mut() {
        field.transform = None;
    }
    let parsed = parse_input_data(accepted, &fields, InputAction::Update).await?;
    Ok(Some(parsed).filter(|parsed| !parsed.is_empty()))
}
