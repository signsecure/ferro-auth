//! Resetting and verifying passwords.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{BASE_ERROR_CODES, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{EmailLink, EndpointDef, UserEvent};
use better_auth_core::utils::generate_id;
use chrono::{Duration, Utc};
use http::StatusCode;
use serde_json::{Value, json};
use url::Url;

use super::builder::{
    Ctx, Route, bad_request, body_str, fail_with, query_str, redirect, require_session,
};
use super::email_verification::encode_uri_component;
use super::session::sensitive_session_middleware;
use crate::api::middlewares::origin_check;
use crate::api::validation::{Input, Type, object, optional, required};
use crate::password::{
    assert_password_not_too_long, assert_password_not_too_short, hash_password,
    reset_credential_password, validate_password,
};

/// `POST /request-password-reset`
pub fn request_password_reset() -> EndpointDef {
    Route::post("/request-password-reset")
        .operation("requestPasswordReset")
        .describe("Send a password reset email to the user")
        .input(Input::new().body(object([
            required("email", Type::Email),
            optional("redirectTo", Type::String),
        ])))
        .with(origin_check(|ctx| {
            body_str(ctx, "redirectTo")
                .map(str::to_owned)
                .into_iter()
                .collect()
        }))
        .handle(|ctx| Box::pin(request_reset(ctx)))
}

async fn request_reset(ctx: Ctx) -> Result<Value> {
    let context = &ctx.context;
    let logger = &context.logger;
    let options = &context.options.email_and_password;
    let Some(send) = &options.send_reset_password else {
        logger.error(
            "Reset password isn't enabled.Please pass an emailAndPassword.sendResetPassword function in your auth config!",
            &[],
        );
        return Err(fail_with(
            StatusCode::BAD_REQUEST,
            "RESET_PASSWORD_DISABLED",
            "Reset password isn't enabled",
        ));
    };
    // The same for every address, so that it does not tell which have an
    // account.
    let body = json!({
        "status": true,
        "message": "If this email exists in our system, check your email for the reset link",
    });
    let adapter = context.require_internal_adapter()?;
    let email = body_str(&ctx, "email").unwrap_or_default();
    let token = generate_id(Some(24));
    let Some(found) = adapter.find_user_by_email(email, true).await? else {
        // Takes about as long as for a user.
        adapter
            .find_verification_value("dummy-verification-token")
            .await?;
        logger.warn("Reset Password: User not found", &[]);
        return Ok(body);
    };
    let expires_in = options.reset_password_token_expires_in;
    let expires_in = expires_in
        .filter(|&seconds| seconds != 0)
        .unwrap_or(60 * 60);
    let verification = record! {
        "value" => &found.user.id,
        "identifier" => format!("reset-password:{token}"),
        "expiresAt" => Utc::now() + Duration::seconds(expires_in),
    };
    if adapter
        .create_verification_value(verification)
        .await?
        .is_none()
    {
        logger.warn(
            "Reset Password: a verification hook vetoed the reset token",
            &[],
        );
        return Ok(body);
    }
    let callback_url = encode_uri_component(body_str(&ctx, "redirectTo").unwrap_or_default());
    let base_url = &context.base_url;
    let sent = send(EmailLink {
        user: found.user,
        url: format!("{base_url}/reset-password/{token}?callbackURL={callback_url}"),
        token,
        request: ctx.request.clone(),
    });
    context.run_in_background_or_await(sent).await;
    Ok(body)
}

/// Sends the browser to `callback_url`, or to the error page.
fn redirect_with(
    ctx: &AuthEndpointContext,
    callback_url: Option<&str>,
    (name, value): (&str, &str),
) -> Error {
    let base_url = &ctx.context.base_url;
    let url = match callback_url {
        Some(callback_url) => Url::parse(base_url).and_then(|base| base.join(callback_url)),
        None => Url::parse(&format!("{base_url}/error")),
    };
    let mut url = match url {
        Ok(url) => url,
        Err(error) => return Error::other(error),
    };
    let others: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != name)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut query = url.query_pairs_mut();
    query.clear().extend_pairs(others).append_pair(name, value);
    drop(query);
    redirect(ctx, url.as_str())
}

/// `GET /reset-password/:token`
pub fn request_password_reset_callback() -> EndpointDef {
    Route::get("/reset-password/:token")
        .operation("resetPasswordCallback")
        .describe("Redirects the user to the callback URL with the token")
        .input(Input::new().query(object([required("callbackURL", Type::String)])))
        .with(origin_check(|ctx| {
            query_str(ctx, "callbackURL")
                .map(str::to_owned)
                .into_iter()
                .collect()
        }))
        .handle(|ctx| async move {
            let token = ctx.params.get("token").filter(|token| !token.is_empty());
            let callback_url = query_str(&ctx, "callbackURL");
            let invalid = || redirect_with(&ctx, callback_url, ("error", "INVALID_TOKEN"));
            let (Some(token), Some(_)) = (token, callback_url) else {
                return Err::<Value, _>(invalid());
            };
            let adapter = ctx.context.require_internal_adapter()?;
            let identifier = format!("reset-password:{token}");
            let verification = adapter.find_verification_value(&identifier).await?;
            if verification.is_none_or(|verification| verification.expires_at < Utc::now()) {
                return Err(invalid());
            }
            Err(redirect_with(&ctx, callback_url, ("token", token)))
        })
}

/// `POST /reset-password`
pub fn reset_password() -> EndpointDef {
    Route::post("/reset-password")
        .operation("resetPassword")
        .describe("Reset the password for a user")
        .input(
            Input::new()
                .query(object([optional("token", Type::String)]))
                .body(object([
                    required("newPassword", Type::String),
                    optional("token", Type::String),
                ])),
        )
        .handle(|ctx| Box::pin(reset(ctx)))
}

async fn reset(ctx: Ctx) -> Result<Value> {
    let invalid_token = || bad_request(BASE_ERROR_CODES.INVALID_TOKEN);
    let token = body_str(&ctx, "token").or_else(|| query_str(&ctx, "token"));
    let token = token.ok_or_else(invalid_token)?;
    let new_password = ctx.body["newPassword"].as_str().unwrap_or_default();
    assert_password_not_too_short(&ctx, new_password)?;
    assert_password_not_too_long(&ctx, new_password)?;

    let context = &ctx.context;
    let adapter = context.require_internal_adapter()?;
    let identifier = format!("reset-password:{token}");
    // Looked up without spending it, so that the link still works when the
    // password is refused, also by a plugin that hooks into hashing.
    let verification = adapter.find_verification_value(&identifier).await?;
    let verification = verification
        .filter(|verification| verification.expires_at >= Utc::now())
        .ok_or_else(invalid_token)?;
    let user = adapter.find_user_by_id(&verification.value).await?;
    let user = user.ok_or_else(|| bad_request(BASE_ERROR_CODES.USER_NOT_FOUND))?;
    let hash = hash_password(context, new_password).await?;
    reset_credential_password(&ctx, &user.id, &hash, || {
        let adapter = adapter.clone();
        let identifier = identifier.clone();
        Box::pin(async move {
            // Of two requests with the same token, only one gets it.
            let consumed = adapter.consume_verification_value(&identifier).await?;
            consumed.map(|_| ()).ok_or_else(invalid_token)
        })
    })
    .await?;
    if let Some(on_password_reset) = &context.options.email_and_password.on_password_reset {
        let request = ctx.request.clone();
        on_password_reset(UserEvent { user, request }).await?;
    }
    Ok(json!({ "status": true }))
}

/// `POST /verify-password`
pub fn verify_password() -> EndpointDef {
    Route::post("/verify-password")
        .operation("verifyPassword")
        .describe("Verify the current user's password")
        .for_servers()
        .input(Input::new().body(object([required("password", Type::String)])))
        .with(sensitive_session_middleware())
        .handle(|ctx| async move {
            let session = require_session(&ctx)?;
            let password = ctx.body["password"].as_str().unwrap_or_default();
            if !validate_password(&ctx, &session.user.id, password).await? {
                return Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD));
            }
            Ok(json!({ "status": true }))
        })
}
