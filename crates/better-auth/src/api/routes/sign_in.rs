//! `POST /sign-in/email` and `POST /sign-in/social`

use better_auth_core::error::{BASE_ERROR_CODES, Result};
use better_auth_core::types::{
    CreateSessionOptions, EndpointDef, ProviderInfo, SessionWithUser, UserProvisioningSource,
    ValidateUserInfoMethod,
};
use better_auth_social_providers::oauth2::{
    HandleOAuthUserInfo, OAuthAccountData, OAuthUserError, handle_oauth_user_info,
    resolve_oauth_account_fields, resolve_oauth_account_key_for_api,
};
use better_auth_utils::is_valid_email;
use http::StatusCode;
use http::header::{HeaderValue, LOCATION};
use serde_json::{Value, json};

use super::builder::{Ctx, Route, bad_request, body_flag, body_str, fail, fail_with};
use super::email_verification::link_for;
use super::sign_up::FORM_MEDIA_TYPES;
use super::social::{
    authorization_fields, requested_provider, start_authorization, user_from_id_token,
};
use crate::api::middlewares::form_csrf_middleware;
use crate::api::validation::{Input, Type, object, optional, required};
use crate::cookies::set_session_cookie;
use crate::db::parse_user_output;
use crate::password::{assert_password_not_too_long, hash_of, hash_password, verify_password};

/// Signs in with a provider, either on the page of the provider or with an ID
/// token the client already has.
pub fn sign_in_social() -> EndpointDef {
    let user = object([
        optional(
            "name",
            object([
                optional("firstName", Type::String),
                optional("lastName", Type::String),
            ]),
        ),
        optional("email", Type::String),
    ]);
    let id_token = object([
        required("token", Type::String),
        optional("nonce", Type::String),
        optional("accessToken", Type::String),
        optional("refreshToken", Type::String),
        optional("expiresAt", Type::Number),
        optional("user", user),
    ]);
    let mut fields = authorization_fields();
    fields.extend([
        optional("newUserCallbackURL", Type::String),
        required("provider", Type::String),
        optional("idToken", id_token),
    ]);
    Route::post("/sign-in/social")
        .operation("socialSignIn")
        .describe("Sign in with a social provider")
        .input(Input::new().body(object(fields)))
        .handle(|ctx| Box::pin(social(ctx)))
}

async fn social(ctx: Ctx) -> Result<Value> {
    let provider = requested_provider(&ctx)?;
    let provider = &*provider;
    let Some(id_token) = ctx.body.get("idToken") else {
        return start_authorization(&ctx, provider, None).await;
    };

    let (tokens, info) = user_from_id_token(&ctx, provider, id_token).await?;
    let key = resolve_oauth_account_key_for_api(provider, &tokens, &info.data).await?;
    let account_fields =
        resolve_oauth_account_fields(&ctx, provider, &tokens, &info.user.info).await?;
    let mut account = OAuthAccountData::new(key, &tokens);
    account.refresh_token = None;
    let requires_request =
        provider.disable_implicit_sign_up() && body_flag(&ctx, "requestSignUp") != Some(true);
    let options = HandleOAuthUserInfo {
        user_info: info.user,
        account,
        account_fields,
        callback_url: body_str(&ctx, "callbackURL").map(str::to_owned),
        disable_sign_up: requires_request || provider.disable_sign_up(),
        source: Some(UserProvisioningSource {
            method: ValidateUserInfoMethod::OAuth,
            oauth: Some(ProviderInfo {
                provider_id: provider.id().to_owned(),
                profile: Some(info.data.as_object().cloned().unwrap_or_default()),
            }),
            sso: None,
        }),
        ..Default::default()
    };
    let outcome = handle_oauth_user_info(&ctx, options).await?;
    match outcome.error() {
        Some(OAuthUserError::EmailNotVerified) => {
            let error = BASE_ERROR_CODES.EMAIL_NOT_VERIFIED;
            return Err(fail(StatusCode::FORBIDDEN, error));
        }
        Some(error) => {
            let status = StatusCode::UNAUTHORIZED;
            return Err(fail_with(status, "OAUTH_LINK_ERROR", error.as_str()));
        }
        None => {}
    }
    let Some(signed_in) = outcome.signed_in() else {
        unreachable!("an outcome without an error has a session");
    };
    let session = signed_in.session;
    let body = json!({
        "redirect": false,
        "token": session.session.token,
        "user": parse_user_output(&ctx.context.options, &session.user)?,
    });
    set_session_cookie(&ctx, session, None).await?;
    Ok(body)
}

/// Signs in with an email address and a password.
pub fn sign_in_email() -> EndpointDef {
    Route::post("/sign-in/email")
        .operation("signInEmail")
        .describe("Sign in with email and password")
        .media_types(FORM_MEDIA_TYPES)
        .input(Input::new().body(object([
            required("email", Type::String),
            required("password", Type::String),
            optional("callbackURL", Type::String),
            optional("rememberMe", Type::Boolean),
        ])))
        .with(form_csrf_middleware())
        .handle(|ctx| Box::pin(email(ctx)))
}

async fn email(ctx: Ctx) -> Result<Value> {
    let context = &ctx.context;
    let logger = &context.logger;
    let options = &context.options.email_and_password;
    if options.enabled != Some(true) {
        logger.error(
            "Email and password is not enabled. Make sure to enable it in the options on you `auth.ts` file. Check `https://better-auth.com/docs/authentication/email-password` for more!",
            &[],
        );
        return Err(fail_with(
            StatusCode::BAD_REQUEST,
            "EMAIL_PASSWORD_DISABLED",
            "Email and password is not enabled",
        ));
    }
    let email = body_str(&ctx, "email").unwrap_or_default();
    let password = ctx.body["password"].as_str().unwrap_or_default();
    if !is_valid_email(email) {
        return Err(bad_request(BASE_ERROR_CODES.INVALID_EMAIL));
    }
    assert_password_not_too_long(&ctx, password)?;

    // Every failure takes as long and looks the same, so that it does not
    // tell which addresses have an account.
    let refuse = |reason: &str| {
        logger.warn(reason, &[]);
        let error = BASE_ERROR_CODES.INVALID_EMAIL_OR_PASSWORD;
        Err(fail(StatusCode::UNAUTHORIZED, error))
    };
    let adapter = context.require_internal_adapter()?;
    let found = adapter
        .find_user_by_email(&email.to_lowercase(), true)
        .await?;
    let credentials = found.and_then(|found| {
        let user = found.user;
        let mut accounts = found.accounts.into_iter();
        let account = accounts
            .find(|account| account.provider_id == "credential" && account.account_id == user.id)?;
        Some((user, account))
    });
    let Some((user, account)) = credentials else {
        hash_password(context, password).await?;
        return refuse("User not found");
    };
    let Some(hash) = hash_of(&account) else {
        hash_password(context, password).await?;
        return refuse("Password not found");
    };
    if !verify_password(context, hash, password).await? {
        return refuse("Invalid password");
    }

    if options.require_email_verification == Some(true) && !user.email_verified {
        let verification = &context.options.email_verification;
        if let Some(send) = &verification.send_verification_email
            && verification.send_on_sign_in == Some(true)
        {
            let sent = send(link_for(&ctx, user)?);
            context.run_in_background_or_await(sent).await;
        }
        let error = BASE_ERROR_CODES.EMAIL_NOT_VERIFIED;
        return Err(fail(StatusCode::FORBIDDEN, error));
    }

    let dont_remember_me = body_flag(&ctx, "rememberMe") == Some(false);
    let options = CreateSessionOptions {
        dont_remember_me,
        ..Default::default()
    };
    let session = adapter.create_session(&user.id, options).await?;
    let mut body = json!({
        "redirect": false,
        "token": session.token,
        "user": parse_user_output(&context.options, &user)?,
    });
    let session = SessionWithUser { session, user };
    set_session_cookie(&ctx, session, Some(dont_remember_me)).await?;
    if let Some(url) = ctx.body["callbackURL"].as_str() {
        body["url"] = url.into();
        if !url.is_empty() {
            body["redirect"] = true.into();
            let location = HeaderValue::try_from(url);
            let location =
                location.map_err(|_| bad_request(BASE_ERROR_CODES.INVALID_CALLBACK_URL))?;
            ctx.set_header(LOCATION, location);
        }
    }
    Ok(body)
}
