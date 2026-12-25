//! What signing in with a provider and linking one have in common.

use std::collections::HashMap;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{BASE_ERROR_CODES, Result};
use better_auth_core::types::{
    GetUserInfoInput, OAuth2Tokens, ProviderAuthUrlInput, ProviderUserName, ProviderUserPayload,
    SocialProvider,
};
use better_auth_social_providers::oauth2::{
    GenerateStateOptions, MissingEmailSource, StateLink, generate_id_token_nonce, generate_state,
    get_oauth_callback_path, missing_email_log_message,
};
use better_auth_social_providers::{
    ProviderBridge, SocialUserInfo, get_social_user_info, get_social_user_info_from_id_token,
};
use http::header::LOCATION;
use http::{HeaderValue, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

use super::builder::{body_flag, body_str, fail};
use crate::api::validation::{Field, Type, optional};
use crate::context::helpers::find_provider;

/// The fields of the body that both endpoints take.
pub(super) fn authorization_fields() -> Vec<Field> {
    vec![
        optional("callbackURL", Type::String),
        optional("errorCallbackURL", Type::String),
        optional("disableRedirect", Type::Boolean),
        optional("scopes", Type::Array(Box::new(Type::String))),
        optional("requestSignUp", Type::Boolean),
        optional("loginHint", Type::String),
        optional("additionalParams", Type::AuthorizationParams),
        optional("additionalData", Type::Record),
    ]
}

/// The provider the body asks for.
pub(super) fn requested_provider(ctx: &AuthEndpointContext) -> Result<Arc<dyn SocialProvider>> {
    let id = ctx.body["provider"].as_str().unwrap_or_default();
    find_provider(&ctx.context, id).ok_or_else(|| {
        let message = "Provider not found. Make sure to add the provider in your auth config";
        log_provider(ctx, message);
        fail(StatusCode::NOT_FOUND, BASE_ERROR_CODES.PROVIDER_NOT_FOUND)
    })
}

fn log_provider(ctx: &AuthEndpointContext, message: &str) {
    let provider = json!({ "provider": ctx.body["provider"] });
    ctx.context.logger.error(message, &[provider.into()]);
}

fn text(value: &Value, name: &str) -> Option<String> {
    value.get(name)?.as_str().map(str::to_owned)
}

/// The user object some providers hand to the client, but do not include in
/// the token.
fn user_payload(id_token: &Value) -> Option<ProviderUserPayload> {
    let user = id_token.get("user")?;
    let name = user.get("name").map(|name| ProviderUserName {
        first_name: text(name, "firstName"),
        last_name: text(name, "lastName"),
    });
    let email = text(user, "email");
    Some(ProviderUserPayload { name, email })
}

/// Loads the user of a verified ID token.
///
/// A provider that reads the user from the token itself gets nothing else.
/// Others get all the body has, such as the name that Apple sends next to the
/// token. Kakao is the only built-in provider of the first kind. For providers
/// that are not built in there is no telling, so the token goes first.
async fn load_user(
    provider: &dyn SocialProvider,
    token: &str,
    input: &GetUserInfoInput,
) -> Result<Option<SocialUserInfo>> {
    let bridge = ProviderBridge::of(provider);
    let is_built_in = bridge.is_some_and(|bridge| bridge.built_in_provider().is_some());
    if is_built_in && provider.id() != "kakao" {
        return get_social_user_info(provider, input).await;
    }
    match get_social_user_info_from_id_token(provider, token).await? {
        None if !is_built_in => get_social_user_info(provider, input).await,
        info => Ok(info),
    }
}

/// Verifies the ID token of the body, and loads the user it was issued to.
pub(super) async fn user_from_id_token(
    ctx: &AuthEndpointContext,
    provider: &dyn SocialProvider,
    id_token: &Value,
) -> Result<(OAuth2Tokens, SocialUserInfo)> {
    if !provider.supports_id_token_sign_in() {
        log_provider(ctx, "Provider does not support id token verification");
        let error = BASE_ERROR_CODES.ID_TOKEN_NOT_SUPPORTED;
        return Err(fail(StatusCode::NOT_FOUND, error));
    }
    let token = text(id_token, "token").unwrap_or_default();
    let nonce = text(id_token, "nonce");
    let verified = provider.verify_id_token(&token, nonce.as_deref(), Some(ctx));
    if !verified.await? {
        let provider = json!({ "provider": ctx.body["provider"] });
        ctx.context
            .logger
            .warn("Invalid id token", &[provider.into()]);
        let error = BASE_ERROR_CODES.INVALID_TOKEN;
        return Err(fail(StatusCode::UNAUTHORIZED, error));
    }

    let tokens = OAuth2Tokens {
        id_token: Some(token.clone()),
        access_token: text(id_token, "accessToken"),
        refresh_token: text(id_token, "refreshToken"),
        ..Default::default()
    };
    let input = GetUserInfoInput {
        tokens: tokens.clone(),
        user: user_payload(id_token),
        ..Default::default()
    };
    let Some(info) = load_user(provider, &token, &input).await? else {
        log_provider(ctx, "Failed to get user info");
        let error = BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO;
        return Err(fail(StatusCode::UNAUTHORIZED, error));
    };
    if info.user.info.email.as_deref().is_none_or(str::is_empty) {
        let message = missing_email_log_message(provider.id(), MissingEmailSource::IdToken);
        log_provider(ctx, &message);
        let error = BASE_ERROR_CODES.USER_EMAIL_NOT_FOUND;
        return Err(fail(StatusCode::UNAUTHORIZED, error));
    }
    Ok((tokens, info))
}

/// Answers with the page of the provider where the user signs in.
pub(super) async fn start_authorization(
    ctx: &AuthEndpointContext,
    provider: &dyn SocialProvider,
    link: Option<StateLink>,
) -> Result<Value> {
    let id_token_nonce = generate_id_token_nonce(provider)?;
    let options = GenerateStateOptions {
        link,
        additional_data: ctx.body["additionalData"].as_object().cloned(),
        id_token_nonce: id_token_nonce.clone(),
        ..Default::default()
    };
    let generated = generate_state(ctx, options).await?;
    let scopes = ctx.body["scopes"].as_array().map(|scopes| {
        let scopes = scopes.iter().filter_map(Value::as_str);
        scopes.map(str::to_owned).collect()
    });
    let params = ctx.body["additionalParams"].as_object().map(|params| {
        let params = params.iter();
        params
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
            .collect::<HashMap<_, _>>()
    });
    let path = get_oauth_callback_path(provider);
    let input = ProviderAuthUrlInput {
        state: generated.state,
        code_verifier: generated.code_verifier,
        redirect_uri: format!("{}{path}", ctx.context.base_url),
        scopes,
        login_hint: body_str(ctx, "loginHint").map(str::to_owned),
        id_token_nonce,
        additional_params: params,
        ..Default::default()
    };
    let url = provider.create_authorization_url(input).await?;
    let redirects = body_flag(ctx, "disableRedirect") != Some(true);
    if redirects && let Ok(location) = HeaderValue::try_from(url.as_str()) {
        ctx.set_header(LOCATION, location);
    }
    Ok(json!({ "url": url.as_str(), "redirect": redirects }))
}
