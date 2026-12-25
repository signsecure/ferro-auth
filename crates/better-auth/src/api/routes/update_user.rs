//! Changing and deleting the current user.

use better_auth_core::context::{AuthEndpointContext, run_with_transaction};
use better_auth_core::db::{DbRecord, from_record, to_record};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    ChangeEmailLink, CreateSessionOptions, EmailLink, EndpointDef, Session, SessionWithUser, User,
    UserEvent,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use chrono::{Duration, Utc};
use futures::future::BoxFuture;
use http::StatusCode;
use serde_json::{Value, json};

use super::builder::{
    Ctx, Route, bad_request, body_flag, body_str, fail, fail_with, query_str, redirect,
    require_session,
};
use super::email_verification::{
    change_link_for, encode_uri_component, link_for, simulate_change_link,
};
use super::session::{
    get_authoritative_session_from_ctx, is_fresh, is_stateful, sensitive_session_middleware,
    session_middleware,
};
use crate::api::middlewares::origin_check;
use crate::api::validation::{Input, Type, object, optional, required};
use crate::cookies::{delete_session_cookie, set_session_cookie};
use crate::db::{Action, body_record, parse_user_input, parse_user_output};
use crate::password::{
    assert_password_not_too_long, assert_password_not_too_short, hash_of, hash_password,
    verify_password,
};

const LOWERCASE_AND_DIGITS: &str = "0123456789abcdefghijklmnopqrstuvwxyz";

fn is_missing_user(error: &Error) -> bool {
    let code = error.as_api_error().and_then(ApiError::code);
    code == Some(BASE_ERROR_CODES.USER_NOT_FOUND.code)
}

/// `POST /update-user`
pub fn update_user() -> EndpointDef {
    Route::post("/update-user")
        .operation("updateUser")
        .describe("Update the current user")
        .input(Input::new().body(Type::Record))
        .with(session_middleware())
        .handle(|ctx| async move {
            let mut rest = body_record(&ctx.body)
                .ok_or_else(|| bad_request(BASE_ERROR_CODES.BODY_MUST_BE_AN_OBJECT))?;
            let is_empty = |value: &Value| {
                matches!(value, Value::Null | Value::Bool(false)) || value == "" || value == 0
            };
            if ctx.body.get("email").is_some_and(|email| !is_empty(email)) {
                return Err(bad_request(BASE_ERROR_CODES.EMAIL_CAN_NOT_BE_UPDATED));
            }
            let SessionWithUser { session, user } = require_session(&ctx)?;
            let known =
                ["name", "image"].map(|field| Some((field.to_owned(), rest.shift_remove(field)?)));
            let mut changes: DbRecord = known.into_iter().flatten().collect();
            changes.extend(parse_user_input(&ctx.context.options, &rest, Action::Update).await?);
            if changes.is_empty() {
                let status = StatusCode::BAD_REQUEST;
                return Err(ApiError::with_message(status, "No fields to update").into());
            }
            let adapter = ctx.context.require_internal_adapter()?;
            let user = match adapter.update_user(&user.id, changes.clone()).await {
                // Without a database, the user exists only in the session.
                Err(error) if is_missing_user(&error) && !is_stateful(&ctx) => {
                    let mut user = to_record(&user)?;
                    user.extend(changes);
                    from_record(user)?
                }
                updated => updated?,
            };
            set_session_cookie(&ctx, SessionWithUser { session, user }, None).await?;
            Ok(json!({ "status": true }))
        })
}

/// `POST /change-password`
pub fn change_password() -> EndpointDef {
    Route::post("/change-password")
        .operation("changePassword")
        .describe("Change the password of the user")
        .input(Input::new().body(object([
            required("newPassword", Type::String),
            required("currentPassword", Type::String),
            optional("revokeOtherSessions", Type::Boolean),
        ])))
        .with(sensitive_session_middleware())
        .handle(|ctx| Box::pin(replace_password(ctx)))
}

async fn replace_password(ctx: Ctx) -> Result<Value> {
    let context = &ctx.context;
    let user = require_session(&ctx)?.user;
    let new_password = ctx.body["newPassword"].as_str().unwrap_or_default();
    let current_password = ctx.body["currentPassword"].as_str().unwrap_or_default();
    assert_password_not_too_short(&ctx, new_password)?;
    assert_password_not_too_long(&ctx, new_password)?;
    assert_password_not_too_long(&ctx, current_password)?;

    let adapter = context.require_internal_adapter()?;
    let account = adapter.find_credential_account(&user.id).await?;
    let stored = account
        .as_ref()
        .and_then(|account| Some((account, hash_of(account)?)));
    let (account, current_hash) =
        stored.ok_or_else(|| bad_request(BASE_ERROR_CODES.CREDENTIAL_ACCOUNT_NOT_FOUND))?;
    let hash = &hash_password(context, new_password).await?;
    if !verify_password(context, current_hash, current_password).await? {
        return Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD));
    }

    let revokes_others = body_flag(&ctx, "revokeOtherSessions") == Some(true);
    let user_id = &user.id;
    // Sessions are revoked first, so that without support for transactions a
    // failure does not leave them valid next to the new password.
    let change = || -> BoxFuture<'_, Result<Option<Session>>> {
        Box::pin(async move {
            if revokes_others {
                adapter.delete_user_sessions(user_id).await?;
            }
            adapter
                .update_account(&account.id, record! { "password" => hash })
                .await?;
            if !revokes_others {
                return Ok(None);
            }
            let options = CreateSessionOptions {
                defer_secondary_storage_writes: true,
                ..Default::default()
            };
            adapter.create_session(user_id, options).await.map(Some)
        })
    };
    let session = run_with_transaction(&context.adapter, change).await?;
    let body = json!({
        "token": session.as_ref().map(|session| &session.token),
        "user": parse_user_output(&context.options, &user)?,
    });
    if let Some(session) = session {
        set_session_cookie(&ctx, SessionWithUser { session, user }, None).await?;
    }
    Ok(body)
}

/// Sets the password of a user that has none. Only callable by the server.
pub fn set_password() -> EndpointDef {
    Route::server_only()
        .input(Input::new().body(object([required("newPassword", Type::String)])))
        .with(sensitive_session_middleware())
        .handle(|ctx| async move {
            let context = &ctx.context;
            let user_id = require_session(&ctx)?.user.id;
            let new_password = ctx.body["newPassword"].as_str().unwrap_or_default();
            assert_password_not_too_short(&ctx, new_password)?;
            assert_password_not_too_long(&ctx, new_password)?;
            let adapter = context.require_internal_adapter()?;
            let account = adapter.find_credential_account(&user_id).await?;
            let hash = hash_password(context, new_password).await?;
            match account {
                None => {
                    let account = record! {
                        "userId" => &user_id,
                        "providerId" => "credential",
                        "accountId" => &user_id,
                        "password" => hash,
                    };
                    adapter.link_account(account).await?;
                }
                Some(account) if hash_of(&account).is_none() => {
                    let changes = record! { "password" => hash };
                    adapter.update_account(&account.id, changes).await?;
                }
                Some(_) => return Err(bad_request(BASE_ERROR_CODES.PASSWORD_ALREADY_SET)),
            }
            Ok(json!({ "status": true }))
        })
}

/// Deletes a user, and expires the cookies of their session.
async fn delete_current_user(ctx: &AuthEndpointContext, user: User) -> Result<()> {
    const FAILED: RawError = BASE_ERROR_CODES.FAILED_TO_DELETE_USER;
    let options = &ctx.context.options.user.delete_user;
    let event = UserEvent {
        user,
        request: ctx.request.clone(),
    };
    if let Some(before_delete) = &options.before_delete {
        before_delete(event.clone()).await?;
    }
    let adapter = ctx.context.require_internal_adapter()?;
    let id = &event.user.id;
    // This also deletes the accounts and stored sessions.
    let deleted = adapter.delete_user(id).await;
    // The adapter reports a delete that the database skipped without a status.
    deleted.map_err(|error| {
        if error.to_string() == FAILED.message {
            bad_request(FAILED)
        } else {
            error
        }
    })?;
    if adapter.find_user_by_id(id).await?.is_some() {
        return Err(bad_request(FAILED));
    }
    adapter.delete_user_sessions(id).await?;
    delete_session_cookie(ctx, false)?;
    match &options.after_delete {
        Some(after_delete) => after_delete(event).await,
        None => Ok(()),
    }
}

/// Deletes a user with a token from the email that confirms it.
async fn delete_with_token(ctx: &AuthEndpointContext, user: User, token: &str) -> Result<()> {
    let adapter = ctx.context.require_internal_adapter()?;
    // Spent before anything is deleted, so that of several requests with the
    // same token only one goes on. This also spends the token of someone else.
    let identifier = format!("delete-account-{token}");
    let verification = adapter.consume_verification_value(&identifier).await?;
    if verification.is_none_or(|verification| verification.value != user.id) {
        let error = BASE_ERROR_CODES.INVALID_TOKEN;
        return Err(fail(StatusCode::NOT_FOUND, error));
    }
    delete_current_user(ctx, user).await
}

fn is_deletion_enabled(ctx: &AuthEndpointContext) -> bool {
    let is_enabled = ctx.context.options.user.delete_user.enabled == Some(true);
    if !is_enabled {
        let message = "Delete user is disabled. Enable it in the options";
        ctx.context.logger.error(message, &[]);
    }
    is_enabled
}

fn deleted() -> Value {
    json!({ "success": true, "message": "User deleted" })
}

/// `POST /delete-user`
pub fn delete_user() -> EndpointDef {
    Route::post("/delete-user")
        .operation("deleteUser")
        .describe("Delete the user")
        .input(Input::new().body(object([
            optional("callbackURL", Type::String),
            optional("password", Type::String),
            optional("token", Type::String),
        ])))
        .with(sensitive_session_middleware())
        .handle(|ctx| Box::pin(delete(ctx)))
}

async fn delete(ctx: Ctx) -> Result<Value> {
    if !is_deletion_enabled(&ctx) {
        return Err(ApiError::from_status(StatusCode::NOT_FOUND, None).into());
    }
    let context = &ctx.context;
    let adapter = context.require_internal_adapter()?;
    let session = require_session(&ctx)?;
    let password = body_str(&ctx, "password");
    if let Some(password) = password {
        assert_password_not_too_long(&ctx, password)?;
        let account = adapter.find_credential_account(&session.user.id).await?;
        let hash = account.as_ref().and_then(hash_of);
        let hash =
            hash.ok_or_else(|| bad_request(BASE_ERROR_CODES.CREDENTIAL_ACCOUNT_NOT_FOUND))?;
        if !verify_password(context, hash, password).await? {
            return Err(bad_request(BASE_ERROR_CODES.INVALID_PASSWORD));
        }
    }
    if let Some(token) = body_str(&ctx, "token") {
        delete_with_token(&ctx, session.user, token).await?;
        return Ok(deleted());
    }

    let options = &context.options.user.delete_user;
    if let Some(send) = &options.send_delete_account_verification {
        let alphabet = Alphabet::Custom(LOWERCASE_AND_DIGITS.into());
        let token = generate_random_string(32, alphabet);
        let token = token.map_err(better_auth_core::error::Error::other)?;
        let expires_in = options
            .delete_token_expires_in
            .filter(|&seconds| seconds != 0);
        let expires_in = expires_in.unwrap_or(60 * 60 * 24);
        let verification = record! {
            "value" => &session.user.id,
            "identifier" => format!("delete-account-{token}"),
            "expiresAt" => Utc::now() + Duration::seconds(expires_in),
        };
        if adapter
            .create_verification_value(verification)
            .await?
            .is_none()
        {
            let error = BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION;
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, error));
        }
        let base_url = &context.base_url;
        let callback_url = encode_uri_component(body_str(&ctx, "callbackURL").unwrap_or("/"));
        let sent = send(EmailLink {
            user: session.user,
            url: format!(
                "{base_url}/delete-user/callback?token={token}&callbackURL={callback_url}"
            ),
            token,
            request: ctx.request.clone(),
        });
        context.run_in_background_or_await(sent).await;
        return Ok(json!({ "success": true, "message": "Verification email sent" }));
    }

    if password.is_none() && !is_fresh(&ctx, &session) {
        return Err(bad_request(BASE_ERROR_CODES.SESSION_EXPIRED));
    }
    delete_current_user(&ctx, session.user).await?;
    Ok(deleted())
}

/// `GET /delete-user/callback`
pub fn delete_user_callback() -> EndpointDef {
    Route::get("/delete-user/callback")
        .operation("deleteUserCallback")
        .describe("Callback to complete user deletion with verification token")
        .input(Input::new().query(object([
            required("token", Type::String),
            optional("callbackURL", Type::String),
        ])))
        .with(origin_check(|ctx| {
            query_str(ctx, "callbackURL")
                .map(str::to_owned)
                .into_iter()
                .collect()
        }))
        .handle(|ctx| async move {
            let not_found = StatusCode::NOT_FOUND;
            if !is_deletion_enabled(&ctx) {
                return Err(fail_with(not_found, "NOT_FOUND", "Not found"));
            }
            // A revoked session must not complete this, not even with a valid
            // token.
            let session = get_authoritative_session_from_ctx(&ctx).await;
            let error = BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO;
            let session = session.ok_or_else(|| fail(not_found, error))?;
            let token = query_str(&ctx, "token").unwrap_or_default();
            delete_with_token(&ctx, session.user, token).await?;
            match query_str(&ctx, "callbackURL") {
                Some(url) => Err(redirect(&ctx, url)),
                None => Ok(deleted()),
            }
        })
}

/// `POST /change-email`
pub fn change_email() -> EndpointDef {
    Route::post("/change-email")
        .operation("changeEmail")
        .input(Input::new().body(object([
            required("newEmail", Type::Email),
            optional("callbackURL", Type::String),
        ])))
        .with(sensitive_session_middleware())
        .handle(|ctx| Box::pin(change_address(ctx)))
}

async fn change_address(ctx: Ctx) -> Result<Value> {
    let context = &ctx.context;
    let logger = &context.logger;
    let options = &context.options.user.change_email;
    if options.enabled != Some(true) {
        logger.error("Change email is disabled.", &[]);
        return Err(bad_request(BASE_ERROR_CODES.CHANGE_EMAIL_DISABLED));
    }
    let SessionWithUser { session, mut user } = require_session(&ctx)?;
    let new_email = ctx.body["newEmail"]
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    let status = StatusCode::BAD_REQUEST;
    if new_email == user.email {
        logger.warn("Email is the same", &[]);
        return Err(ApiError::with_message(status, "Email is the same").into());
    }

    // Checked before looking for the new address, since a failure after it
    // would tell that the address is free.
    let updates_directly =
        !user.email_verified && options.update_email_without_verification == Some(true);
    let send_verification = context
        .options
        .email_verification
        .send_verification_email
        .as_ref();
    let not_enabled = || {
        logger.error("Verification email isn't enabled.", &[]);
        ApiError::with_message(status, "Verification email isn't enabled")
    };
    if !updates_directly && send_verification.is_none() {
        return Err(not_enabled().into());
    }

    let done = json!({ "status": true });
    let adapter = context.require_internal_adapter()?;
    if adapter
        .find_user_by_email(&new_email, false)
        .await?
        .is_some()
    {
        simulate_change_link(&ctx, &user, &new_email)?;
        logger.info("Change email attempt for existing email", &[]);
        return Ok(done);
    }

    if updates_directly {
        adapter
            .update_user(&user.id, record! { "email" => &new_email })
            .await?;
        user.email = new_email;
        let updated = SessionWithUser {
            session,
            user: user.clone(),
        };
        set_session_cookie(&ctx, updated, None).await?;
        if let Some(send) = send_verification {
            let sent = send(link_for(&ctx, user)?);
            context.run_in_background_or_await(sent).await;
        }
        return Ok(done);
    }
    let send_verification = send_verification.ok_or_else(not_enabled)?;
    let sent = match &options.send_change_email_confirmation {
        // The current address has to agree first.
        Some(send_confirmation) if user.email_verified => {
            let link = change_link_for(&ctx, &user, &new_email, "change-email-confirmation")?;
            send_confirmation(ChangeEmailLink { new_email, link })
        }
        _ => {
            let mut link = change_link_for(&ctx, &user, &new_email, "change-email-verification")?;
            link.user.email = new_email;
            send_verification(link)
        }
    };
    context.run_in_background_or_await(sent).await;
    Ok(done)
}
