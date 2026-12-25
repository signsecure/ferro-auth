//! `GET|POST /callback/:id`

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{
    EndpointDef, HttpMethod, ProviderAuthUrlInput, ProviderInfo, SocialProvider,
    UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_social_providers::oauth2::{
    GenerateStateOptions, HandleOAuthUserInfo, LinkOAuthAccount, MissingEmailSource,
    OAuthAccountData, OAuthCallbackInput, exchange_oauth_callback, generate_id_token_nonce,
    generate_state, get_oauth_callback_path, handle_oauth_user_info, link_oauth_account,
    missing_email_log_message, oauth_callback_error_codes as codes, parse_state, redirect_on_error,
    resolve_oauth_account_fields,
};
use http::Method;
use serde_json::{Value, json};
use url::form_urlencoded;

use super::builder::{Ctx, Route, redirect};
use super::sign_up::FORM_MEDIA_TYPES;
use crate::api::validation::{Input, Type, object, optional};
use crate::context::helpers::find_provider;
use crate::cookies::set_session_cookie;

const PARAMETERS: [&str; 7] = [
    "code",
    "error",
    "device_id",
    "error_description",
    "state",
    "user",
    "iss",
];

/// Where a provider sends the user back to.
pub fn callback_oauth() -> EndpointDef {
    let parameters = || object(PARAMETERS.map(|name| optional(name, Type::String)));
    Route::new("/callback/:id", &[HttpMethod::Get, HttpMethod::Post])
        .operation("handleOAuthCallback")
        .hidden()
        .media_types(FORM_MEDIA_TYPES)
        .input(Input::new().optional_body(parameters()).query(parameters()))
        .handle(|ctx| Box::pin(handle(ctx)))
}

/// Sends the browser to the same page with `GET`. Cookies with `SameSite=Lax`
/// are not sent with a `POST` from another site.
fn retry_with_get(ctx: &AuthEndpointContext) -> Error {
    let mut query = form_urlencoded::Serializer::new(String::new());
    for name in PARAMETERS {
        let value = ctx.query.get(name).or_else(|| ctx.body.get(name));
        if let Some(value) = value.and_then(Value::as_str) {
            query.append_pair(name, value);
        }
    }
    let base_url = &ctx.context.base_url;
    let id = &ctx.params["id"];
    redirect(ctx, &format!("{base_url}/callback/{id}?{}", query.finish()))
}

/// Starts signing in for a user who came from the page of the provider,
/// without a state to verify.
async fn start_over(ctx: &AuthEndpointContext, provider: &dyn SocialProvider) -> Result<Error> {
    let id_token_nonce = generate_id_token_nonce(provider)?;
    let options = GenerateStateOptions {
        id_token_nonce: id_token_nonce.clone(),
        ..Default::default()
    };
    let generated = generate_state(ctx, options).await?;
    let path = get_oauth_callback_path(provider);
    let input = ProviderAuthUrlInput {
        state: generated.state,
        code_verifier: generated.code_verifier,
        redirect_uri: format!("{}{path}", ctx.context.base_url),
        id_token_nonce,
        ..Default::default()
    };
    let url = provider.create_authorization_url(input).await?;
    Ok(redirect(ctx, url.as_str()))
}

/// Turns a rejection with a code, for example one of the application, into a
/// redirect.
fn forward(error_url: &str, error: &Error) -> Option<Error> {
    let error = error.as_api_error()?;
    let message = Some(error.message());
    Some(redirect_on_error(error_url, error.code()?, message))
}

/// Every outcome is a redirect, and as such an error.
async fn handle(ctx: Ctx) -> Result<Value> {
    if ctx.method == Some(Method::POST) {
        return Err(retry_with_get(&ctx));
    }
    let context = &ctx.context;
    let logger = &context.logger;
    let parameter = |name: &str| ctx.query.get(name).and_then(Value::as_str);
    let non_empty = |name: &str| parameter(name).filter(|value| !value.is_empty());
    let provider = find_provider(context, &ctx.params["id"]);

    if parameter("state").is_none()
        && non_empty("code").is_some()
        && let Some(provider) = &provider
        && provider.allow_idp_initiated()
    {
        return Err(start_over(&ctx, &**provider).await?);
    }
    if non_empty("state").is_none() {
        let error = parameter("error").unwrap_or("undefined");
        logger.error("State not found", &[error.into()]);
        let error_url = context.options.on_api_error.error_url.clone();
        let error_url = error_url.filter(|url| !url.is_empty());
        let error_url = error_url.unwrap_or_else(|| format!("{}/error", context.base_url));
        return Err(redirect_on_error(&error_url, "state_not_found", None));
    }

    let state = parse_state(&ctx).await?;
    let error_url = match &state.error_url {
        Some(url) => url.clone(),
        None => match context.options.on_api_error.error_url.as_deref() {
            Some(url) if !url.is_empty() => url.to_owned(),
            _ => format!("{}/error", context.base_url),
        },
    };
    let fail = |code: &str| redirect_on_error(&error_url, code, None);
    if let Some(error) = non_empty("error") {
        let description = parameter("error_description");
        return Err(redirect_on_error(&error_url, error, description));
    }
    let Some(code) = non_empty("code") else {
        logger.warn("Code not found", &[]);
        return Err(fail(codes::NO_CODE));
    };
    let Some(provider) = provider else {
        let details = json!({ "providerId": ctx.params["id"] });
        logger.warn("OAuth provider not found", &[details.into()]);
        return Err(fail(codes::PROVIDER_NOT_FOUND));
    };
    let provider = &*provider;

    let owned = |name: &str| parameter(name).map(str::to_owned);
    let input = OAuthCallbackInput {
        code: code.to_owned(),
        code_verifier: state.code_verifier.clone(),
        iss: owned("iss"),
        device_id: owned("device_id"),
        user: owned("user"),
        id_token_nonce: state.id_token_nonce.clone(),
    };
    let identity = exchange_oauth_callback(&ctx, provider, input).await?;
    let identity = identity.map_err(&fail)?;
    if state.callback_url.is_empty() {
        logger.error("No callback URL found", &[]);
        return Err(fail(codes::NO_CALLBACK_URL));
    }
    let user_info = identity.user_info;
    let account = OAuthAccountData::new(identity.account_key, &identity.tokens);
    let fields = resolve_oauth_account_fields(&ctx, provider, &identity.tokens, &user_info.info);
    let account_fields = fields.await.map_err(|error| {
        forward(&error_url, &error).unwrap_or_else(|| {
            logger.error("getAccountFields failed", &[error.into()]);
            fail(codes::UNABLE_TO_GET_USER_INFO)
        })
    })?;

    if let Some(link) = state.link {
        let options = LinkOAuthAccount {
            link,
            user_info,
            account,
            profile: identity.provider_profile,
            scopes: identity.tokens.scopes,
            account_fields,
        };
        return Err(match link_oauth_account(&ctx, options).await? {
            Ok(()) => redirect(&ctx, &state.callback_url),
            Err(failure) => {
                redirect_on_error(&error_url, &failure.code, failure.message.as_deref())
            }
        });
    }

    if user_info.info.email.as_deref().is_none_or(str::is_empty) {
        let message = missing_email_log_message(provider.id(), MissingEmailSource::Profile);
        logger.error(&message, &[]);
        return Err(fail(codes::EMAIL_NOT_FOUND));
    }
    let requires_request =
        provider.disable_implicit_sign_up() && state.request_sign_up != Some(true);
    let options = HandleOAuthUserInfo {
        user_info,
        account,
        account_fields,
        callback_url: Some(state.callback_url.clone()),
        disable_sign_up: requires_request || provider.disable_sign_up(),
        override_user_info: provider.override_user_info_on_sign_in(),
        source: Some(UserProvisioningSource {
            method: ValidateUserInfoMethod::OAuth,
            oauth: Some(ProviderInfo {
                provider_id: provider.id().to_owned(),
                profile: Some(identity.provider_profile),
            }),
            sso: None,
        }),
        ..Default::default()
    };
    let outcome = handle_oauth_user_info(&ctx, options).await;
    let outcome = outcome.map_err(|error| forward(&error_url, &error).unwrap_or(error))?;
    if let Some(error) = outcome.error() {
        logger.error(&error.code(), &[]);
        return Err(fail(&error.code()));
    }
    let Some(signed_in) = outcome.signed_in() else {
        unreachable!("an outcome without an error has a session");
    };
    set_session_cookie(&ctx, signed_in.session, None).await?;
    let target = match state.new_user_url {
        Some(url) if signed_in.is_register && !url.is_empty() => url,
        _ => state.callback_url,
    };
    Err(redirect(&ctx, &target))
}
