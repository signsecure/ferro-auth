//! Checks and changes of credential passwords.

use better_auth_core::context::{AuthEndpointContext, run_with_transaction};
use better_auth_core::error::{BASE_ERROR_CODES, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{Account, AuthContext, PasswordVerification};
use futures::future::BoxFuture;

use crate::api::routes::builder::bad_request;

/// The length JavaScript reports, which the limits refer to.
fn length(password: &str) -> usize {
    password.encode_utf16().count()
}

/// # Errors
///
/// Fails with `PASSWORD_TOO_SHORT`.
pub fn assert_password_not_too_short(ctx: &AuthEndpointContext, password: &str) -> Result<()> {
    if length(password) < ctx.context.password.min_password_length {
        ctx.context.logger.warn("Password is too short", &[]);
        return Err(bad_request(BASE_ERROR_CODES.PASSWORD_TOO_SHORT));
    }
    Ok(())
}

/// # Errors
///
/// Fails with `PASSWORD_TOO_LONG`.
pub fn assert_password_not_too_long(ctx: &AuthEndpointContext, password: &str) -> Result<()> {
    if length(password) > ctx.context.password.max_password_length {
        ctx.context.logger.warn("Password is too long", &[]);
        return Err(bad_request(BASE_ERROR_CODES.PASSWORD_TOO_LONG));
    }
    Ok(())
}

/// Hashes a password with the function of the application, or the default one.
///
/// # Errors
///
/// Fails when that function does.
pub async fn hash_password(context: &AuthContext, password: &str) -> Result<String> {
    let hash = context.password.hash.as_ref();
    let hash = hash.ok_or_else(|| Error::msg("The auth context has no password hash function."))?;
    hash(password.to_owned()).await
}

/// Whether a password belongs to a hash.
///
/// # Errors
///
/// Fails when the verify function of the application does.
pub async fn verify_password(context: &AuthContext, hash: &str, password: &str) -> Result<bool> {
    let verify = context.password.verify.as_ref();
    let verify =
        verify.ok_or_else(|| Error::msg("The auth context has no password verify function."))?;
    verify(PasswordVerification {
        hash: hash.to_owned(),
        password: password.to_owned(),
    })
    .await
}

/// The hash stored with an account, unless it is empty.
pub(crate) fn hash_of(account: &Account) -> Option<&str> {
    account.password.as_deref().filter(|hash| !hash.is_empty())
}

/// Sets the password of a user after a reset. Revokes their sessions when
/// `revoke_sessions_on_password_reset` is on.
///
/// `consume_token` spends the token of the reset, and fails when it is no
/// longer valid. All of it happens in one transaction, so the token stays
/// usable when something fails. Sessions are revoked first, so that without
/// support for transactions a failure keeps the old password, rather than
/// leaving old sessions valid next to a new one.
///
/// # Errors
///
/// Fails when `consume_token` does, or when the database does.
pub async fn reset_credential_password(
    ctx: &AuthEndpointContext,
    user_id: &str,
    password_hash: &str,
    consume_token: impl Fn() -> BoxFuture<'static, Result<()>> + Send + Sync,
) -> Result<()> {
    let context = &ctx.context;
    let internal = context.require_internal_adapter()?;
    let consume_token = &consume_token;
    run_with_transaction(&context.adapter, || async move {
        consume_token().await?;
        let options = &context.options.email_and_password;
        if options.revoke_sessions_on_password_reset == Some(true) {
            internal.delete_user_sessions(user_id).await?;
        }
        if internal.find_credential_account(user_id).await?.is_some() {
            return internal.update_password(user_id, password_hash).await;
        }
        let account = record! {
            "userId" => user_id,
            "providerId" => "credential",
            "accountId" => user_id,
            "password" => password_hash,
        };
        internal.create_account(account).await.map(|_| ())
    })
    .await
}

/// Whether `password` is that of the user. A user without one has no valid
/// password.
///
/// # Errors
///
/// Fails when the password is too long, or when the database does.
pub async fn validate_password(
    ctx: &AuthEndpointContext,
    user_id: &str,
    password: &str,
) -> Result<bool> {
    assert_password_not_too_long(ctx, password)?;
    let internal = ctx.context.require_internal_adapter()?;
    let account = internal.find_credential_account(user_id).await?;
    match account.as_ref().and_then(hash_of) {
        Some(hash) => verify_password(&ctx.context, hash, password).await,
        None => Ok(false),
    }
}

/// Whether a user has to enter their password. With `allow_passwordless`, a
/// user without one does not.
///
/// # Errors
///
/// Fails when the database does.
pub async fn should_require_password(
    ctx: &AuthEndpointContext,
    user_id: &str,
    allow_passwordless: bool,
) -> Result<bool> {
    if !allow_passwordless {
        return Ok(true);
    }
    let internal = ctx.context.require_internal_adapter()?;
    let account = internal.find_credential_account(user_id).await?;
    Ok(account.as_ref().and_then(hash_of).is_some())
}
