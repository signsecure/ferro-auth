//! The accounts of the current user with providers, and their tokens.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::{DbRecord, DbValue, from_record, to_record};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    Account, EndpointDef, GetUserInfoInput, OAuth2Tokens, OAuthRefreshContext, SocialProvider,
};
use better_auth_social_providers::get_social_user_info;
use better_auth_social_providers::oauth2::{
    StateLink, apply_update_user_info_on_link, decrypt_oauth_token, encrypt_link_session_token,
    resolve_oauth_account_fields, resolve_oauth_account_key_for_api, set_token_util,
};
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use serde_json::{Map, Value, json};
use std::sync::Arc;

use super::builder::{Ctx, Route, bad_request, fail, fail_with, require_session, unauthorized};
use super::session::{
    fresh_session_middleware, get_authoritative_session_from_ctx, sensitive_session_middleware,
    session_middleware,
};
use super::social::{
    authorization_fields, requested_provider, start_authorization, user_from_id_token,
};
use crate::api::call_state::is_from_client;
use crate::api::validation::{Input, Type, Unknown, object, optional, required};
use crate::context::helpers::find_provider;
use crate::context::store_capabilities::should_bind_account_cookie_to_session_user;
use crate::cookies::{get_account_cookie, set_account_cookie};
use crate::db::parse_account_output;

/// How long before it expires an access token is refreshed.
const REFRESH_MARGIN: Duration = Duration::seconds(5);

fn parse_scopes(scope: Option<&str>) -> Vec<&str> {
    let scopes = scope.unwrap_or_default().split(',').map(str::trim);
    scopes.filter(|scope| !scope.is_empty()).collect()
}

/// `GET /list-accounts`
pub fn list_user_accounts() -> EndpointDef {
    Route::get("/list-accounts")
        .operation("listUserAccounts")
        .describe("List all accounts linked to the user")
        .with(session_middleware())
        .handle(|ctx| async move {
            let user_id = require_session(&ctx)?.user.id;
            let adapter = ctx.context.require_internal_adapter()?;
            let accounts = adapter.find_accounts(&user_id).await?;
            let accounts = accounts.iter().map(|account| {
                let mut output = parse_account_output(&ctx.context.options, account)?;
                if let Some(output) = output.as_object_mut() {
                    output.remove("scope");
                    let scopes = parse_scopes(account.scope.as_deref());
                    output.insert("scopes".into(), json!(scopes));
                }
                Ok(output)
            });
            accounts.collect::<Result<Vec<Value>>>().map(Value::Array)
        })
}

/// `POST /link-social`
pub fn link_social_account() -> EndpointDef {
    let id_token = object([
        required("token", Type::String),
        optional("nonce", Type::String),
        optional("accessToken", Type::String),
        optional("refreshToken", Type::String),
    ]);
    let mut fields = authorization_fields();
    fields.extend([
        required("provider", Type::String),
        optional("idToken", id_token),
    ]);
    Route::post("/link-social")
        .operation("linkSocialAccount")
        .describe("Link a social account to the user")
        .input(Input::new().body(object(fields)).headers())
        .with(sensitive_session_middleware())
        .handle(|ctx| Box::pin(link_social(ctx)))
}

async fn link_social(ctx: Ctx) -> Result<Value> {
    let current = require_session(&ctx)?;
    let user = &current.user;
    let provider = requested_provider(&ctx)?;
    let provider = &*provider;
    let Some(id_token) = ctx.body.get("idToken") else {
        let token = encrypt_link_session_token(&ctx, &current.session.token)?;
        let link = StateLink {
            email: user.email.clone(),
            user_id: user.id.clone(),
            encrypted_session_token: Some(token),
        };
        return start_authorization(&ctx, provider, Some(link)).await;
    };

    let (tokens, info) = user_from_id_token(&ctx, provider, id_token).await?;
    let key = resolve_oauth_account_key_for_api(provider, &tokens, &info.data).await?;
    let adapter = ctx.context.require_internal_adapter()?;
    let linked = adapter.find_account_by_key(&key).await?;
    if linked
        .as_ref()
        .is_some_and(|linked| linked.user_id != user.id)
    {
        let error = BASE_ERROR_CODES.SOCIAL_ACCOUNT_ALREADY_LINKED;
        return Err(fail(StatusCode::CONFLICT, error));
    }
    let provider_user = &info.user.info;
    if linked.is_none() {
        let options = &ctx.context.options.account.account_linking;
        let is_trusted = ctx
            .context
            .trusted_providers
            .iter()
            .any(|id| id == provider.id());
        if (!is_trusted && !provider_user.email_verified) || options.enabled == Some(false) {
            return Err(fail_with(
                StatusCode::UNAUTHORIZED,
                "LINKING_NOT_ALLOWED",
                "Account not linked - linking not allowed",
            ));
        }
        let email = provider_user.email.as_deref().unwrap_or_default();
        if email.to_lowercase() != user.email.to_lowercase()
            && options.allow_different_emails != Some(true)
        {
            return Err(fail_with(
                StatusCode::UNAUTHORIZED,
                "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED",
                "Account not linked - different emails not allowed",
            ));
        }
    }

    let fields = resolve_oauth_account_fields(&ctx, provider, &tokens, provider_user).await?;
    let mut columns = fields.unwrap_or_default();
    columns.insert("providerId".into(), provider.id().into());
    let stored_tokens = [
        ("idToken", tokens.id_token.clone()),
        (
            "accessToken",
            set_token_util(tokens.access_token.as_deref(), &ctx.context)?,
        ),
        (
            "refreshToken",
            set_token_util(tokens.refresh_token.as_deref(), &ctx.context)?,
        ),
    ];
    // Tokens the client did not send stay as they are.
    let stored_tokens = stored_tokens.into_iter();
    columns.extend(stored_tokens.filter_map(|(name, token)| Some((name.into(), token?.into()))));
    match linked {
        Some(linked) => {
            adapter.update_account(&linked.id, columns).await?;
        }
        None => {
            columns.extend(record! {
                "userId" => &user.id,
                "providerId" => key.provider_id,
                "accountId" => key.account_id,
            });
            adapter.create_account(columns).await.map_err(|_| {
                fail_with(
                    StatusCode::EXPECTATION_FAILED,
                    "LINKING_FAILED",
                    "Account not linked - unable to create account",
                )
            })?;
        }
    }
    apply_update_user_info_on_link(&ctx, &user.id, &info.user).await;
    Ok(json!({ "url": "", "status": true, "redirect": false }))
}

/// `POST /unlink-account`
pub fn unlink_account() -> EndpointDef {
    Route::post("/unlink-account")
        .operation("unlinkAccount")
        .describe("Unlink an account")
        .input(Input::new().body(object([required("accountId", Type::String)])))
        .with(fresh_session_middleware())
        .handle(|ctx| async move {
            let user_id = require_session(&ctx)?.user.id;
            let adapter = ctx.context.require_internal_adapter()?;
            let accounts = adapter.find_accounts(&user_id).await?;
            let options = &ctx.context.options.account.account_linking;
            if accounts.len() == 1 && options.allow_unlinking_all != Some(true) {
                return Err(bad_request(BASE_ERROR_CODES.FAILED_TO_UNLINK_LAST_ACCOUNT));
            }
            let mut accounts = accounts.iter();
            let account = accounts.find(|account| ctx.body["accountId"] == account.id.as_str());
            let account = account.ok_or_else(|| bad_request(BASE_ERROR_CODES.ACCOUNT_NOT_FOUND))?;
            adapter.delete_account(&account.id).await?;
            Ok(json!({ "status": true }))
        })
}

/// Which account a call is about.
fn selection() -> Type {
    let user_id = || optional("userId", Type::String);
    Type::Union(vec![
        Type::Object(
            vec![required("accountId", Type::String), user_id()],
            Unknown::Reject,
        ),
        Type::Object(
            vec![required("useAccountCookie", Type::True), user_id()],
            Unknown::Reject,
        ),
    ])
}

/// An account, and where it was found.
struct Selected {
    account: Account,
    is_from_cookie: bool,
}

/// The user a call is about. This is the user of the session. Only the server
/// itself can name another one, by calling without a request or headers.
async fn selected_user(ctx: &AuthEndpointContext, user_id: Option<&str>) -> Result<String> {
    // These endpoints return tokens of providers, so a revoked session must
    // not pass because it is still cached.
    if let Some(session) = get_authoritative_session_from_ctx(ctx).await {
        return Ok(session.user.id);
    }
    if is_from_client(ctx) {
        return Err(unauthorized());
    }
    let user_id = user_id.filter(|id| !id.is_empty());
    user_id.map(str::to_owned).ok_or_else(|| {
        fail_with(
            StatusCode::BAD_REQUEST,
            "USER_ID_OR_SESSION_REQUIRED",
            "Either userId or session is required",
        )
    })
}

/// The account a call names, either by its id or as the one in the signed
/// cookie.
async fn selected_account(
    ctx: &AuthEndpointContext,
    account_id: Option<&str>,
    user_id: &str,
) -> Result<Selected> {
    let options = &ctx.context.options;
    let account = match account_id {
        Some(id) => {
            let adapter = ctx.context.require_internal_adapter()?;
            let accounts = adapter.find_accounts(user_id).await?;
            accounts.into_iter().find(|account| account.id == id)
        }
        None if options.account.store_account_cookie == Some(true) => get_account_cookie(ctx)
            .filter(|account| {
                account.user_id == user_id || !should_bind_account_cookie_to_session_user(options)
            }),
        None => None,
    };
    Ok(Selected {
        account: account.ok_or_else(|| bad_request(BASE_ERROR_CODES.ACCOUNT_NOT_FOUND))?,
        is_from_cookie: account_id.is_none(),
    })
}

fn supported_provider(
    ctx: &AuthEndpointContext,
    account: &Account,
) -> Result<Arc<dyn SocialProvider>> {
    let id = &account.provider_id;
    find_provider(&ctx.context, id).ok_or_else(|| {
        let message = format!("Provider {id} is not supported.");
        fail_with(StatusCode::BAD_REQUEST, "PROVIDER_NOT_SUPPORTED", &message)
    })
}

fn failed(code: &str, message: &str, cause: Error) -> Error {
    let body = json!({ "message": message, "code": code });
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(body))
        .with_cause(cause.into_shared())
        .into()
}

fn non_empty(text: Option<&String>) -> Option<&String> {
    text.filter(|text| !text.is_empty())
}

/// Gets new tokens from the provider, and stores them.
async fn refresh(
    ctx: &AuthEndpointContext,
    provider: &dyn SocialProvider,
    selected: &Selected,
    refresh_token: &str,
    updates_cookie: bool,
) -> Result<(OAuth2Tokens, Option<Account>)> {
    let context = &ctx.context;
    let account = &selected.account;
    let refresh_context = OAuthRefreshContext {
        headers: Some(ctx.headers.clone()),
        request: ctx.request.clone(),
    };
    let tokens = provider
        .refresh_access_token(refresh_token, Some(&refresh_context))
        .await?;

    // The scope stays, since the response may only list part of it.
    let mut changes = DbRecord::new();
    let mut set = |name: &str, value: Option<DbValue>| {
        if let Some(value) = value {
            changes.insert(name.to_owned(), value);
        }
    };
    let access_token = set_token_util(tokens.access_token.as_deref(), context)?;
    set("accessToken", access_token.map(Into::into));
    let new_refresh_token = non_empty(tokens.refresh_token.as_ref());
    let new_refresh_token = match new_refresh_token {
        Some(token) => set_token_util(Some(token), context)?,
        None => account.refresh_token.clone(),
    };
    set("refreshToken", new_refresh_token.map(Into::into));
    set(
        "accessTokenExpiresAt",
        tokens.access_token_expires_at.map(Into::into),
    );
    let expires_at = tokens
        .refresh_token_expires_at
        .or(account.refresh_token_expires_at);
    set("refreshTokenExpiresAt", expires_at.map(Into::into));
    let id_token = non_empty(tokens.id_token.as_ref()).or(account.id_token.as_ref());
    set("idToken", id_token.map(Into::into));

    let adapter = context.require_internal_adapter()?;
    let is_stored = if selected.is_from_cookie {
        // The cookie can outlive the row, as without a database.
        let stored = adapter.find_accounts(&account.user_id).await?;
        !account.id.is_empty() && stored.iter().any(|stored| stored.id == account.id)
    } else {
        true
    };
    let updated = if is_stored {
        Some(adapter.update_account(&account.id, changes.clone()).await?)
    } else {
        None
    };
    if updates_cookie && context.options.account.store_account_cookie == Some(true) {
        let account = match &updated {
            Some(updated) => updated.clone(),
            None => {
                let mut account = to_record(account)?;
                account.extend(changes);
                from_record(account)?
            }
        };
        set_account_cookie(ctx, &account)?;
    }
    Ok((tokens, updated))
}

/// Tokens that are valid now.
struct ValidTokens {
    access_token: String,
    expires_at: Option<DateTime<Utc>>,
    id_token: Option<String>,
}

/// The tokens of an account. They are refreshed when they are about to expire.
async fn valid_tokens(ctx: &AuthEndpointContext, selected: &Selected) -> Result<ValidTokens> {
    let provider = supported_provider(ctx, &selected.account)?;
    let load = async {
        let account = &selected.account;
        let expires_at = account.access_token_expires_at;
        let is_expired = expires_at.is_some_and(|at| at - Utc::now() < REFRESH_MARGIN);
        let refresh_token = non_empty(account.refresh_token.as_ref());
        let mut tokens = OAuth2Tokens::default();
        if let Some(refresh_token) = refresh_token
            && is_expired
            && provider.supports_token_refresh()
        {
            let refresh_token = decrypt_oauth_token(refresh_token, &ctx.context)?;
            (tokens, _) = refresh(ctx, &*provider, selected, &refresh_token, true).await?;
        }
        Ok(ValidTokens {
            access_token: match tokens.access_token {
                Some(token) => token,
                None => {
                    let token = account.access_token.as_deref().unwrap_or_default();
                    decrypt_oauth_token(token, &ctx.context)?
                }
            },
            expires_at: tokens.access_token_expires_at.or(expires_at),
            id_token: tokens.id_token.or_else(|| account.id_token.clone()),
        })
    };
    load.await.map_err(|error| {
        let message = "Failed to get a valid access token";
        failed("FAILED_TO_GET_ACCESS_TOKEN", message, error)
    })
}

/// An object without the entries that are absent.
fn present<const N: usize>(entries: [(&str, Option<Value>); N]) -> Map<String, Value> {
    let entries = entries.into_iter();
    entries
        .filter_map(|(name, value)| Some((name.to_owned(), value?)))
        .collect()
}

fn date(date: DateTime<Utc>) -> Value {
    DbValue::Date(date).into()
}

fn requested<'a>(input: &'a Value, name: &str) -> Option<&'a str> {
    input.get(name)?.as_str()
}

/// `POST /get-access-token`
pub fn get_access_token() -> EndpointDef {
    Route::post("/get-access-token")
        .operation("getAccessToken")
        .describe("Get a valid access token, doing a refresh if needed")
        .input(Input::new().body(selection()))
        .handle(|ctx| async move {
            let user_id = selected_user(&ctx, requested(&ctx.body, "userId")).await?;
            let account_id = requested(&ctx.body, "accountId");
            let selected = selected_account(&ctx, account_id, &user_id).await?;
            let tokens = valid_tokens(&ctx, &selected).await?;
            Ok(Value::Object(present([
                ("accessToken", Some(tokens.access_token.into())),
                ("accessTokenExpiresAt", tokens.expires_at.map(date)),
                (
                    "scopes",
                    Some(json!(parse_scopes(selected.account.scope.as_deref()))),
                ),
                ("idToken", tokens.id_token.map(Into::into)),
            ])))
        })
}

/// `POST /refresh-token`
pub fn refresh_token() -> EndpointDef {
    Route::post("/refresh-token")
        .operation("refreshToken")
        .describe("Refresh the access token using a refresh token")
        .input(Input::new().body(selection()))
        .handle(|ctx| Box::pin(refresh_tokens(ctx)))
}

async fn refresh_tokens(ctx: Ctx) -> Result<Value> {
    let user_id = selected_user(&ctx, requested(&ctx.body, "userId")).await?;
    let account_id = requested(&ctx.body, "accountId");
    let selected = selected_account(&ctx, account_id, &user_id).await?;
    let account = &selected.account;
    let provider = supported_provider(&ctx, account)?;
    let status = StatusCode::BAD_REQUEST;
    if !provider.supports_token_refresh() {
        let id = &account.provider_id;
        let message = format!("Provider {id} does not support token refreshing.");
        return Err(fail_with(status, "TOKEN_REFRESH_NOT_SUPPORTED", &message));
    }
    let Some(token) = non_empty(account.refresh_token.as_ref()) else {
        return Err(fail_with(
            status,
            "REFRESH_TOKEN_NOT_FOUND",
            "Refresh token not found",
        ));
    };
    let load = async {
        let refresh_token = decrypt_oauth_token(token, &ctx.context)?;
        let updates_cookie = selected.is_from_cookie;
        let (tokens, updated) =
            refresh(&ctx, &*provider, &selected, &refresh_token, updates_cookie).await?;
        let scope = updated.and_then(|updated| updated.scope);
        let scope = scope.or_else(|| account.scope.clone());
        let id_token = non_empty(tokens.id_token.as_ref()).or(account.id_token.as_ref());
        // Providers that keep the refresh token leave it out or empty.
        let new_refresh_token = non_empty(tokens.refresh_token.as_ref()).cloned();
        let refresh_token_expires_at = tokens
            .refresh_token_expires_at
            .or(account.refresh_token_expires_at);
        Ok(Value::Object(present([
            ("accessToken", tokens.access_token.clone().map(Into::into)),
            (
                "refreshToken",
                Some(new_refresh_token.unwrap_or(refresh_token).into()),
            ),
            (
                "accessTokenExpiresAt",
                tokens.access_token_expires_at.map(date),
            ),
            // Null as stored, unlike what the provider left out.
            (
                "refreshTokenExpiresAt",
                Some(refresh_token_expires_at.map_or(Value::Null, date)),
            ),
            ("scope", Some(scope.into())),
            ("idToken", Some(id_token.cloned().into())),
            ("providerId", Some(account.provider_id.as_str().into())),
            ("accountId", Some(account.id.as_str().into())),
        ])))
    };
    load.await.map_err(|error| {
        let message = "Failed to refresh access token";
        failed("FAILED_TO_REFRESH_ACCESS_TOKEN", message, error)
    })
}

/// `GET /account-info`
pub fn account_info() -> EndpointDef {
    Route::get("/account-info")
        .operation("accountInfo")
        .describe("Get the account info provided by the provider")
        .input(Input::new().query(selection()))
        .handle(|ctx| Box::pin(provider_account_info(ctx)))
}

async fn provider_account_info(ctx: Ctx) -> Result<Value> {
    let requested = |name: &str| ctx.query.get(name).and_then(Value::as_str);
    let user_id = selected_user(&ctx, requested("userId")).await?;
    let selected = selected_account(&ctx, requested("accountId"), &user_id).await?;
    let account = &selected.account;
    let status = StatusCode::BAD_REQUEST;
    let provider = find_provider(&ctx.context, &account.provider_id).ok_or_else(|| {
        fail_with(
            status,
            "PROVIDER_NOT_CONFIGURED",
            "Account is not associated with a configured social provider.",
        )
    })?;
    let tokens = valid_tokens(&ctx, &selected).await?;
    if tokens.access_token.is_empty() {
        let message = "Access token not found";
        return Err(fail_with(status, "ACCESS_TOKEN_NOT_FOUND", message));
    }
    let scopes = parse_scopes(account.scope.as_deref()).into_iter();
    let input = GetUserInfoInput {
        tokens: OAuth2Tokens {
            access_token: Some(tokens.access_token),
            access_token_expires_at: tokens.expires_at,
            scopes: Some(scopes.map(str::to_owned).collect()),
            id_token: tokens.id_token,
            ..Default::default()
        },
        ..Default::default()
    };
    let info = get_social_user_info(&*provider, &input).await?;
    let info = info.ok_or_else(|| {
        let error = BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO;
        fail(StatusCode::UNAUTHORIZED, error)
    })?;
    let mut user = info.user.additional;
    if let Value::Object(fields) = serde_json::to_value(&info.user.info)? {
        user.extend(fields);
    }
    Ok(json!({
        "user": user,
        "data": info.data,
        "account": {
            "id": account.id,
            "providerId": account.provider_id,
            "accountId": account.account_id,
        },
    }))
}
