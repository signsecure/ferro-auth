//! The parts of the endpoints `/sign-in/social`, `/link-social`, and
//! `/callback/:id` that upstream's tests go through. The endpoints belong to
//! another crate; they consist of calls to this one.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    GetUserInfoInput, OAuth2Tokens, ProviderAuthUrlInput, ProviderInfo, SessionWithUser,
    SocialProvider, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::cookies::{get_signed_cookie, sign_cookie_value};
use better_auth_social_providers::oauth2::{
    GenerateStateOptions, HandleOAuthUserInfo, LinkOAuthAccount, MissingEmailSource,
    OAuthAccountData, OAuthCallbackInput, OAuthUserError, StateLink,
    apply_update_user_info_on_link, encrypt_link_session_token, exchange_oauth_callback,
    generate_id_token_nonce, generate_state, get_oauth_callback_path, handle_oauth_user_info,
    link_oauth_account, missing_email_log_message, oauth_callback_error_codes as codes,
    parse_state, redirect_on_error, resolve_oauth_account_fields,
    resolve_oauth_account_key_for_api, set_token_util,
};
use better_auth_social_providers::{
    SocialUserInfo, get_social_user_info, get_social_user_info_from_id_token,
};
use http::StatusCode;
use serde_json::{Map, Value, json};

use super::app::SESSION_COOKIE;

type Ctx = Arc<AuthEndpointContext>;

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

fn api_error(status: StatusCode, error: RawError) -> Error {
    ApiError::from(status, error).into()
}

fn unauthorized(code: &str, message: &str) -> Error {
    let body = json!({ "code": code, "message": message });
    ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body)).into()
}

fn redirect(url: &str) -> Error {
    let headers = [(http::header::LOCATION, url.parse().unwrap())];
    ApiError::from_status(StatusCode::FOUND, None)
        .with_headers(headers.into_iter().collect())
        .into()
}

fn find_provider(ctx: &Ctx, id: &str) -> Option<Arc<dyn SocialProvider>> {
    let mut providers = ctx.context.social_providers.iter();
    providers.find(|provider| provider.id() == id).cloned()
}

fn requested_provider(ctx: &Ctx) -> Result<Arc<dyn SocialProvider>> {
    let id = text(&ctx.body, "provider").unwrap();
    let not_found = || api_error(StatusCode::NOT_FOUND, BASE_ERROR_CODES.PROVIDER_NOT_FOUND);
    find_provider(ctx, &id).ok_or_else(not_found)
}

fn set_session(ctx: &Ctx, session: SessionWithUser) {
    let secret = ctx.context.secret.0.as_str().into();
    let value = sign_cookie_value(&session.session.token, &secret).unwrap();
    let cookie = format!("{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax");
    ctx.append_header(http::header::SET_COOKIE, cookie.parse().unwrap());
    ctx.set_new_session(Some(session));
}

async fn current_session(ctx: &Ctx) -> Result<SessionWithUser> {
    let secret = ctx.context.secret.0.as_str().into();
    let unauthorized = || Error::from(ApiError::from_status(StatusCode::UNAUTHORIZED, None));
    let token =
        get_signed_cookie(&ctx.headers, SESSION_COOKIE, &secret).ok_or_else(unauthorized)?;
    let adapter = ctx.context.require_internal_adapter()?;
    adapter.find_session(&token).await?.ok_or_else(unauthorized)
}

fn profile_of(data: &Value) -> Map<String, Value> {
    data.as_object().cloned().unwrap_or_default()
}

fn oauth_source(
    provider: &dyn SocialProvider,
    profile: Map<String, Value>,
) -> UserProvisioningSource {
    UserProvisioningSource {
        method: ValidateUserInfoMethod::OAuth,
        oauth: Some(ProviderInfo {
            provider_id: provider.id().into(),
            profile: Some(profile),
        }),
        sso: None,
    }
}

/// Verifies the ID token of the request body and loads its user.
async fn id_token_user(
    ctx: &Ctx,
    provider: &dyn SocialProvider,
    id_token: &Value,
) -> Result<(OAuth2Tokens, SocialUserInfo)> {
    if !provider.supports_id_token_sign_in() {
        let error = BASE_ERROR_CODES.ID_TOKEN_NOT_SUPPORTED;
        return Err(api_error(StatusCode::NOT_FOUND, error));
    }
    let token = text(id_token, "token").unwrap();
    let nonce = text(id_token, "nonce");
    let is_valid = provider.verify_id_token(&token, nonce.as_deref(), Some(ctx));
    if !is_valid.await? {
        let error = BASE_ERROR_CODES.INVALID_TOKEN;
        return Err(api_error(StatusCode::UNAUTHORIZED, error));
    }
    let tokens = OAuth2Tokens {
        id_token: Some(token.clone()),
        access_token: text(id_token, "accessToken"),
        refresh_token: text(id_token, "refreshToken"),
        ..Default::default()
    };
    let mut info = get_social_user_info_from_id_token(provider, &token).await?;
    if info.is_none() {
        let input = GetUserInfoInput {
            tokens: tokens.clone(),
            ..Default::default()
        };
        info = get_social_user_info(provider, &input).await?;
    }
    let info = info.ok_or_else(|| {
        let error = BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO;
        api_error(StatusCode::UNAUTHORIZED, error)
    })?;
    if info
        .user
        .info
        .email
        .as_deref()
        .unwrap_or_default()
        .is_empty()
    {
        let message = missing_email_log_message(provider.id(), MissingEmailSource::IdToken);
        ctx.context.logger.error(&message, &[]);
        let error = BASE_ERROR_CODES.USER_EMAIL_NOT_FOUND;
        return Err(api_error(StatusCode::UNAUTHORIZED, error));
    }
    Ok((tokens, info))
}

async fn authorization_url(
    ctx: &Ctx,
    provider: &dyn SocialProvider,
    link: Option<StateLink>,
) -> Result<Value> {
    let id_token_nonce = generate_id_token_nonce(provider)?;
    let options = GenerateStateOptions {
        link,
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
    Ok(json!({ "url": url, "redirect": true }))
}

pub async fn sign_in_social(ctx: Ctx) -> Result<Value> {
    let provider = requested_provider(&ctx)?;
    let provider = &*provider;
    let id_token = ctx.body["idToken"].clone();
    if id_token.is_null() {
        return authorization_url(&ctx, provider, None).await;
    }
    let (tokens, info) = id_token_user(&ctx, provider, &id_token).await?;
    let key = resolve_oauth_account_key_for_api(provider, &tokens, &info.data).await?;
    let fields = resolve_oauth_account_fields(&ctx, provider, &tokens, &info.user.info).await?;
    let mut account = OAuthAccountData::new(key, &tokens);
    account.refresh_token = None;
    let options = HandleOAuthUserInfo {
        user_info: info.user,
        account,
        account_fields: fields,
        callback_url: text(&ctx.body, "callbackURL"),
        disable_sign_up: (provider.disable_implicit_sign_up() && ctx.body["requestSignUp"] != true)
            || provider.disable_sign_up(),
        source: Some(oauth_source(provider, profile_of(&info.data))),
        ..Default::default()
    };
    let outcome = handle_oauth_user_info(&ctx, options).await?;
    match outcome.error() {
        Some(OAuthUserError::EmailNotVerified) => {
            let error = BASE_ERROR_CODES.EMAIL_NOT_VERIFIED;
            return Err(api_error(StatusCode::FORBIDDEN, error));
        }
        Some(error) => return Err(unauthorized("OAUTH_LINK_ERROR", error.as_str())),
        None => {}
    }
    let session = outcome.signed_in().unwrap().session;
    let token = session.session.token.clone();
    set_session(&ctx, session);
    Ok(json!({ "redirect": false, "token": token }))
}

pub async fn link_social(ctx: Ctx) -> Result<Value> {
    let session = current_session(&ctx).await?;
    let user = &session.user;
    let provider = requested_provider(&ctx)?;
    let provider = &*provider;
    let id_token = ctx.body["idToken"].clone();
    if id_token.is_null() {
        let token = encrypt_link_session_token(&ctx, &session.session.token)?;
        let link = StateLink {
            email: user.email.clone(),
            user_id: user.id.clone(),
            encrypted_session_token: Some(token),
        };
        return authorization_url(&ctx, provider, Some(link)).await;
    }

    let linked = json!({ "url": "", "status": true, "redirect": false });
    let (tokens, info) = id_token_user(&ctx, provider, &id_token).await?;
    let key = resolve_oauth_account_key_for_api(provider, &tokens, &info.data).await?;
    let adapter = ctx.context.require_internal_adapter()?;
    let existing = adapter.find_account_by_key(&key).await?;
    if let Some(existing) = &existing
        && existing.user_id != user.id
    {
        let error = BASE_ERROR_CODES.SOCIAL_ACCOUNT_ALREADY_LINKED;
        return Err(api_error(StatusCode::CONFLICT, error));
    }
    let options = &ctx.context.options.account.account_linking;
    if existing.is_none() {
        let is_trusted = ctx.context.trusted_providers.contains(&key.provider_id);
        if (!is_trusted && !info.user.info.email_verified) || options.enabled == Some(false) {
            let message = "Account not linked - linking not allowed";
            return Err(unauthorized("LINKING_NOT_ALLOWED", message));
        }
        let email = info.user.info.email.as_ref().unwrap().to_lowercase();
        if email != user.email.to_lowercase() && options.allow_different_emails != Some(true) {
            let message = "Account not linked - different emails not allowed";
            return Err(unauthorized(
                "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED",
                message,
            ));
        }
    }
    let fields = resolve_oauth_account_fields(&ctx, provider, &tokens, &info.user.info).await?;
    let mut columns = fields.unwrap_or_default();
    columns.extend(record! {
        "providerId" => key.provider_id,
        "accountId" => key.account_id,
        "userId" => user.id.clone(),
        "idToken" => tokens.id_token,
        "accessToken" => set_token_util(tokens.access_token.as_deref(), &ctx.context)?,
        "refreshToken" => set_token_util(tokens.refresh_token.as_deref(), &ctx.context)?,
    });
    match existing {
        Some(existing) => adapter.update_account(&existing.id, columns).await?,
        None => adapter.create_account(columns).await?,
    };
    apply_update_user_info_on_link(&ctx, &user.id, &info.user).await;
    Ok(linked)
}

/// The path every `GET` callback takes. It always ends in a redirect.
pub async fn callback(ctx: Ctx) -> Result<Value> {
    let logger = &ctx.context.logger;
    let state = parse_state(&ctx).await?;
    let error_url = state.error_url.clone().unwrap();
    let fail = |code: &str| redirect_on_error(&error_url, code, None);
    let parameter = |key: &str| {
        ctx.query
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if let Some(error) = parameter("error") {
        let description = parameter("error_description");
        return Err(redirect_on_error(
            &error_url,
            &error,
            description.as_deref(),
        ));
    }
    let code = parameter("code").ok_or_else(|| fail(codes::NO_CODE))?;
    let provider = find_provider(&ctx, &ctx.params["id"]);
    let provider = provider.ok_or_else(|| fail(codes::PROVIDER_NOT_FOUND))?;
    let provider = &*provider;

    let input = OAuthCallbackInput {
        code,
        code_verifier: state.code_verifier.clone(),
        iss: parameter("iss"),
        device_id: parameter("device_id"),
        user: parameter("user"),
        id_token_nonce: state.id_token_nonce.clone(),
    };
    let identity = exchange_oauth_callback(&ctx, provider, input).await?;
    let identity = identity.map_err(&fail)?;
    let user_info = identity.user_info;
    let account = OAuthAccountData::new(identity.account_key, &identity.tokens);
    let fields = resolve_oauth_account_fields(&ctx, provider, &identity.tokens, &user_info.info);
    let account_fields = match fields.await {
        Ok(fields) => fields,
        Err(error) => {
            let rejection = error.as_api_error().and_then(|error| {
                let message = Some(error.message());
                Some(redirect_on_error(&error_url, error.code()?, message))
            });
            return Err(rejection.unwrap_or_else(|| fail(codes::UNABLE_TO_GET_USER_INFO)));
        }
    };

    if let Some(link) = state.link {
        let options = LinkOAuthAccount {
            link,
            user_info,
            account,
            profile: identity.provider_profile,
            scopes: identity.tokens.scopes,
            account_fields,
        };
        let linked = link_oauth_account(&ctx, options).await?;
        linked.map_err(|failure| {
            redirect_on_error(&error_url, &failure.code, failure.message.as_deref())
        })?;
        return Err(redirect(&state.callback_url));
    }

    if user_info
        .info
        .email
        .as_deref()
        .unwrap_or_default()
        .is_empty()
    {
        let message = missing_email_log_message(provider.id(), MissingEmailSource::Profile);
        logger.error(&message, &[]);
        return Err(fail(codes::EMAIL_NOT_FOUND));
    }
    let options = HandleOAuthUserInfo {
        user_info,
        account,
        account_fields,
        callback_url: Some(state.callback_url.clone()),
        disable_sign_up: (provider.disable_implicit_sign_up()
            && state.request_sign_up != Some(true))
            || provider.disable_sign_up(),
        override_user_info: provider.override_user_info_on_sign_in(),
        source: Some(oauth_source(provider, identity.provider_profile)),
        ..Default::default()
    };
    let outcome = handle_oauth_user_info(&ctx, options).await;
    let outcome = outcome.map_err(|error| {
        let rejection = error.as_api_error().and_then(|error| {
            let message = Some(error.message());
            Some(redirect_on_error(&error_url, error.code()?, message))
        });
        rejection.unwrap_or(error)
    })?;
    if let Some(error) = outcome.error() {
        logger.error(&error.code(), &[]);
        return Err(fail(&error.code()));
    }
    let sign_in = outcome.signed_in().unwrap();
    set_session(&ctx, sign_in.session);
    let target = match state.new_user_url {
        Some(url) if sign_in.is_register && !url.is_empty() => url,
        _ => state.callback_url,
    };
    Err(redirect(&target))
}
