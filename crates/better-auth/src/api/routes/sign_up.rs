//! `POST /sign-up/email`

use better_auth_adapters::field_validator;
use better_auth_core::context::{queue_after_transaction_hook_with_handler, run_with_transaction};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{BASE_ERROR_CODES, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    CreateSessionOptions, EndpointDef, SessionWithUser, SyntheticUserCoreFields,
    SyntheticUserParams, User, UserEvent, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_utils::is_valid_email;
use chrono::Utc;
use futures::future::BoxFuture;
use http::StatusCode;
use serde_json::{Value, json};

use super::builder::{Ctx, Route, bad_request, body_flag, body_str, fail, fail_with};
use super::email_verification::link_for;
use crate::api::middlewares::form_csrf_middleware;
use crate::api::validation::{Input, Type, Unknown, optional, required};
use crate::context::helpers::env_of;
use crate::cookies::set_session_cookie;
use crate::db::{
    Action, body_record, build_synthetic_user_output, parse_user_input, parse_user_output,
};
use crate::password::{assert_password_not_too_long, assert_password_not_too_short, hash_password};

/// The media types of endpoints that plain HTML forms can use.
pub(crate) const FORM_MEDIA_TYPES: &[&str] =
    &["application/x-www-form-urlencoded", "application/json"];

/// Creates a user with an email address and a password, and signs them in.
pub fn sign_up_email() -> EndpointDef {
    let body = Type::Object(
        vec![
            required("name", Type::String),
            required("email", Type::Email),
            required("password", Type::NonEmpty),
            optional("image", Type::String),
            optional("callbackURL", Type::String),
            optional("rememberMe", Type::Boolean),
        ],
        Unknown::Keep,
    );
    Route::post("/sign-up/email")
        .operation("signUpWithEmailAndPassword")
        .describe("Sign up a user using email and password")
        .media_types(FORM_MEDIA_TYPES)
        .input(Input::new().body(body))
        .with(form_csrf_middleware())
        .handle(|ctx| async move {
            run_with_transaction(&ctx.context.adapter, || -> BoxFuture<'_, Result<Value>> {
                Box::pin(sign_up(&ctx))
            })
            .await
        })
}

struct Request<'a> {
    ctx: &'a Ctx,
    name: &'a str,
    email: String,
    image: Option<&'a str>,
    additional: DbRecord,
}

impl Request<'_> {
    /// What a sign-up with a free address returns, for an address that is not
    /// free. The response then does not tell whether an account exists.
    fn synthetic_response(&self) -> Result<Value> {
        let context = &self.ctx.context;
        let options = &context.options;
        let id = context.generate_id("user", None);
        let id = id.unwrap_or_else(|| better_auth_core::utils::generate_id(None));
        let now = Utc::now();
        let user = match &options.email_and_password.custom_synthetic_user {
            Some(custom) => {
                let fields = options.user.model.additional_fields.keys();
                let additional = fields
                    .filter_map(|name| Some((name.clone(), self.additional.get(name)?.clone())));
                custom(SyntheticUserParams {
                    core_fields: SyntheticUserCoreFields {
                        name: self.name.to_owned(),
                        email: self.email.clone(),
                        email_verified: false,
                        image: self.image.map(str::to_owned),
                        created_at: now,
                        updated_at: now,
                    },
                    additional_fields: additional.collect(),
                    id,
                })
            }
            None => {
                let mut user = record! {
                    "name" => self.name,
                    "email" => &self.email,
                    "emailVerified" => false,
                    "image" => self.image,
                    "createdAt" => now,
                    "updatedAt" => now,
                };
                user.extend(self.additional.clone());
                user.insert("id".into(), id.into());
                user
            }
        };
        let user = build_synthetic_user_output(options, &user)?;
        let user = field_validator::parse_user_output(options, user)?;
        Ok(json!({ "token": null, "user": Value::from(DbValue::Object(user)) }))
    }

    async fn create_user(&self) -> Result<User> {
        let mut user = record! { "email" => &self.email, "name" => self.name };
        if let Some(image) = self.image {
            user.insert("image".into(), image.into());
        }
        user.extend(self.additional.clone());
        user.insert("emailVerified".into(), false.into());
        let source = UserProvisioningSource {
            method: ValidateUserInfoMethod::EmailPassword,
            oauth: None,
            sso: None,
        };
        let adapter = self.ctx.context.require_internal_adapter()?;
        adapter.create_user(user, source).await
    }

    /// Tells the application that someone signed up with an address in use.
    async fn report_existing_user(&self, user: User) -> Result<()> {
        let context = self.ctx.context.clone();
        let callback = context
            .options
            .email_and_password
            .on_existing_user_sign_up
            .clone();
        let Some(callback) = callback else {
            return Ok(());
        };
        let request = self.ctx.request.clone();
        let logger = context.logger.clone();
        queue_after_transaction_hook_with_handler(
            move || async move {
                let event = UserEvent { user, request };
                context.run_in_background_or_await(callback(event)).await;
                Ok(())
            },
            move |error| async move {
                let message = "Failed to run onExistingUserSignUp after sign-up";
                logger.error(message, &[error.into()]);
                Ok(())
            },
        )
        .await
    }

    /// Sends the link that verifies the address once the user is stored.
    async fn send_verification_email(&self, user: &User) -> Result<()> {
        let options = &self.ctx.context.options;
        let sends = options.email_verification.send_on_sign_up;
        let sends = sends.or(options.email_and_password.require_email_verification);
        let send = options.email_verification.send_verification_email.clone();
        let (Some(true), Some(send)) = (sends, send) else {
            return Ok(());
        };
        let ctx = self.ctx.clone();
        let logger = ctx.context.logger.clone();
        let user = user.clone();
        queue_after_transaction_hook_with_handler(
            move || async move {
                let link = link_for(&ctx, user)?;
                ctx.context.run_in_background_or_await(send(link)).await;
                Ok(())
            },
            move |error| async move {
                let message = "Failed to send the sign-up verification email";
                logger.error(message, &[error.into()]);
                Ok(())
            },
        )
        .await
    }
}

async fn sign_up(ctx: &Ctx) -> Result<Value> {
    let context = &ctx.context;
    let options = &context.options.email_and_password;
    if options.enabled != Some(true) || options.disable_sign_up == Some(true) {
        return Err(fail_with(
            StatusCode::BAD_REQUEST,
            "EMAIL_PASSWORD_SIGN_UP_DISABLED",
            "Email and password sign up is not enabled",
        ));
    }
    let email = body_str(ctx, "email").unwrap_or_default();
    if !is_valid_email(email) {
        return Err(bad_request(BASE_ERROR_CODES.INVALID_EMAIL));
    }
    let password =
        body_str(ctx, "password").ok_or_else(|| bad_request(BASE_ERROR_CODES.INVALID_PASSWORD))?;
    assert_password_not_too_short(ctx, password)?;
    assert_password_not_too_long(ctx, password)?;

    let mut rest = body_record(&ctx.body).unwrap_or_default();
    for known in [
        "name",
        "email",
        "password",
        "image",
        "callbackURL",
        "rememberMe",
    ] {
        rest.shift_remove(known);
    }
    let request = Request {
        ctx,
        name: ctx.body["name"].as_str().unwrap_or_default(),
        email: email.to_lowercase(),
        image: ctx.body["image"].as_str(),
        additional: parse_user_input(&context.options, &rest, Action::Create).await?,
    };
    // Without a session in the response, it can hide whether the address is in
    // use.
    let hides_existing_users =
        options.require_email_verification == Some(true) || options.auto_sign_in == Some(false);

    let adapter = context.require_internal_adapter()?;
    if let Some(existing) = adapter.find_user_by_email(&request.email, false).await? {
        let message = format!("Sign-up attempt for existing email: {email}");
        context.logger.info(&message, &[]);
        if !hides_existing_users {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                BASE_ERROR_CODES.USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL,
            ));
        }
        // Takes as long as for a new user.
        hash_password(context, password).await?;
        request.report_existing_user(existing.user).await?;
        return request.synthetic_response();
    }

    // Plugins that reject passwords do so in here, before the user exists.
    let hash = hash_password(context, password).await?;
    let user = match request.create_user().await {
        Ok(user) => user,
        Err(error) => match error.as_api_error() {
            Some(rejection)
                if rejection.status == StatusCode::FORBIDDEN && hides_existing_users =>
            {
                return request.synthetic_response();
            }
            Some(_) => return Err(error),
            None => return Err(failed_to_create(ctx, error)),
        },
    };
    let account = record! {
        "userId" => &user.id,
        "providerId" => "credential",
        "accountId" => &user.id,
        "password" => hash,
    };
    adapter.link_account(account).await?;
    request.send_verification_email(&user).await?;

    let output = parse_user_output(&context.options, &user)?;
    if hides_existing_users {
        return Ok(json!({ "token": null, "user": output }));
    }
    let dont_remember_me = body_flag(ctx, "rememberMe") == Some(false);
    let options = CreateSessionOptions {
        dont_remember_me,
        defer_secondary_storage_writes: true,
        ..Default::default()
    };
    let session = adapter.create_session(&user.id, options).await?;
    let token = session.token.clone();
    let session = SessionWithUser { session, user };
    set_session_cookie(ctx, session, Some(dont_remember_me)).await?;
    Ok(json!({ "token": token, "user": output }))
}

fn failed_to_create(ctx: &Ctx, error: Error) -> Error {
    let logger = &ctx.context.logger;
    if env_of(&ctx.context).is_development() {
        logger.error("Failed to create user", &[error.clone().into()]);
    }
    logger.error("Failed to create user", &[error.into()]);
    fail(
        StatusCode::UNPROCESSABLE_ENTITY,
        BASE_ERROR_CODES.FAILED_TO_CREATE_USER,
    )
}
