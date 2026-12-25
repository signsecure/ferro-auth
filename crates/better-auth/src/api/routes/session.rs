//! Reading and revoking sessions.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointDef, HookEndpointContext, HttpMethod, InternalAdapter,
    MiddlewareOutcome, SessionWithUser,
};
use chrono::{Duration, Utc};
use futures::future::try_join_all;
use http::header::{CACHE_CONTROL, PRAGMA, SET_COOKIE};
use http::{Method, StatusCode};
use serde_json::{Value, json};

use super::builder::{Route, body_str, fail, fail_with, require_session, unauthorized};
use crate::api::call_state::is_from_client;
use crate::api::dispatch::copy_context;
use crate::api::router::IGNORES_BODY;
use crate::api::state::get_should_skip_session_refresh;
use crate::api::validation::{Input, Type, object, required};
use crate::context::store_capabilities::has_server_session_store;
use crate::cookies::{
    cache_version, clean_session_chunks, decode_cookie_cache, delete_session_cookie, expire_cookie,
    get_session_data_cookie, get_signed_cookie, refresh_session_token, set_cookie_cache,
    set_session_cookie,
};
use crate::db::{parse_session_output, parse_user_output};

/// How to look up the session of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GetSessionOptions {
    /// Reads the session from the store, although it is cached in a cookie.
    pub disable_cookie_cache: bool,
    /// Does not extend the session.
    pub disable_refresh: bool,
}

/// Whether a value converts to true the way JavaScript converts it.
fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

impl GetSessionOptions {
    fn from_query(ctx: &AuthEndpointContext) -> Self {
        let is_set = |name| ctx.query.get(name).is_some_and(is_truthy);
        Self {
            disable_cookie_cache: is_set("disableCookieCache"),
            disable_refresh: is_set("disableRefresh"),
        }
    }
}

struct Found {
    session: SessionWithUser,
    needs_refresh: Option<bool>,
}

impl Found {
    fn new(session: SessionWithUser) -> Self {
        Self {
            session,
            needs_refresh: None,
        }
    }

    fn to_json(&self, ctx: &AuthEndpointContext) -> Result<Value> {
        let options = &ctx.context.options;
        let mut body = json!({
            "session": parse_session_output(options, &self.session.session)?,
            "user": parse_user_output(options, &self.session.user)?,
        });
        if let Some(needs_refresh) = self.needs_refresh {
            body["needsRefresh"] = needs_refresh.into();
        }
        Ok(body)
    }

    /// The session without fields that are not returned.
    fn into_visible(self, ctx: &AuthEndpointContext) -> Result<SessionWithUser> {
        let mut body = self.to_json(ctx)?;
        let visible = serde_json::from_value(body["session"].take())
            .and_then(|session| Ok((session, serde_json::from_value(body["user"].take())?)));
        // Fails only if the application hides a field that every session has.
        Ok(match visible {
            Ok((session, user)) => SessionWithUser { session, user },
            Err(_) => self.session,
        })
    }
}

/// Expires a cookie cache that is no longer valid, with all of its chunks. Left
/// behind, they would mix with those of the next one.
fn expire_cookie_cache(ctx: &AuthEndpointContext) -> Result<()> {
    // In this order, since `expire_cookie` drops what the response already does
    // to the cookie and its chunks.
    expire_cookie(ctx, &ctx.context.auth_cookies.session_data)?;
    clean_session_chunks(ctx)
}

/// Reads the session from the cookie cache. Returns `None` when it has to be
/// read from the store.
async fn from_cookie_cache(ctx: &AuthEndpointContext, token: &str) -> Result<Option<Found>> {
    let cookies = &ctx.context.auth_cookies;
    let Some(cookie) = get_session_data_cookie(ctx) else {
        return Ok(None);
    };
    let Some(cache) = decode_cookie_cache(ctx, &cookie).await? else {
        expire_cookie_cache(ctx)?;
        return Ok(None);
    };
    let cached = SessionWithUser {
        session: cache.payload.session,
        user: cache.payload.user,
    };
    let now = Utc::now().timestamp_millis();
    let version = cache.payload.version.filter(|version| !version.is_empty());
    let is_valid = cached.session.token == token
        && version.as_deref().unwrap_or("1") == cache_version(ctx, &cached).await?
        && cache.expires_at >= now
        && cached.session.expires_at.timestamp_millis() >= now;
    if !is_valid {
        expire_cookie_cache(ctx)?;
        return Ok(None);
    }
    if let Some(update_age) = ctx.context.session_config.cookie_refresh_update_age
        && cache.expires_at - now < update_age * 1000
        && !get_should_skip_session_refresh().await?
    {
        set_cookie_cache(ctx, &cached, false).await?;
        let dont_remember_me = get_signed_cookie(ctx, &cookies.dont_remember_token.name).is_some();
        refresh_session_token(ctx, token, dont_remember_me)?;
    }
    ctx.set_session(Some(cached.clone()));
    Ok(Some(Found::new(cached)))
}

/// Looks up the session of a call, and extends it when it is due.
async fn load_session(
    ctx: &AuthEndpointContext,
    options: GetSessionOptions,
) -> Result<Option<Found>> {
    let context = &ctx.context;
    let cookies = &context.auth_cookies;
    let session_options = &context.options.session;
    let has_cache = session_options.cookie_cache.enabled == Some(true);
    let defers_refresh = session_options.defer_session_refresh == Some(true);
    let is_post = ctx.method == Some(Method::POST);

    let token = get_signed_cookie(ctx, &cookies.session_token.name);
    let token = token.filter(|token| !token.is_empty());
    if token.is_none() && has_cache {
        return Ok(None);
    }
    if !has_cache && get_session_data_cookie(ctx).is_some() {
        clean_session_chunks(ctx)?;
    }
    let Some(token) = token else {
        return Ok(None);
    };
    // This request is the one that extends the session, and `GET /get-session`
    // has just cached what it has to extend.
    let is_deferred_refresh = is_post && defers_refresh && is_stateful(ctx);
    if has_cache
        && !options.disable_cookie_cache
        && !is_deferred_refresh
        && let Some(found) = from_cookie_cache(ctx, &token).await?
    {
        return Ok(Some(found));
    }

    let adapter = context.require_internal_adapter()?;
    let stored = adapter.find_session(&token).await?;
    let stored = match stored {
        Some(stored) if stored.session.expires_at >= Utc::now() => stored,
        expired => {
            delete_session_cookie(ctx, false)?;
            if let Some(expired) = expired
                && (!defers_refresh || is_post)
            {
                adapter.delete_session(&expired.session.token).await?;
            }
            return Ok(None);
        }
    };
    ctx.set_session(Some(stored.clone()));
    let dont_remember_me = get_signed_cookie(ctx, &cookies.dont_remember_token.name).is_some();
    if dont_remember_me || options.disable_refresh {
        return Ok(Some(Found::new(stored)));
    }

    let config = &context.session_config;
    // The session is extended once `update_age` has passed since the last time.
    let due_at = stored.session.expires_at.timestamp_millis() - config.expires_in * 1000
        + config.update_age * 1000;
    let needs_refresh = due_at <= Utc::now().timestamp_millis()
        && session_options.disable_session_refresh != Some(true)
        && !get_should_skip_session_refresh().await?;

    if defers_refresh && !is_post {
        set_cookie_cache(ctx, &stored, false).await?;
        return Ok(Some(Found {
            session: stored,
            needs_refresh: Some(needs_refresh),
        }));
    }
    if !needs_refresh {
        set_cookie_cache(ctx, &stored, false).await?;
        return Ok(Some(Found::new(stored)));
    }
    let now = Utc::now();
    let changes = record! {
        "expiresAt" => now + Duration::seconds(config.expires_in),
        "updatedAt" => now,
    };
    let Some(session) = adapter
        .update_session(&stored.session.token, changes)
        .await?
    else {
        // Revoked in the meantime.
        delete_session_cookie(ctx, false)?;
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            BASE_ERROR_CODES.FAILED_TO_GET_SESSION,
        ));
    };
    let updated = SessionWithUser {
        session,
        user: stored.user,
    };
    set_session_cookie(ctx, updated.clone(), Some(false)).await?;
    Ok(Some(Found::new(updated)))
}

/// The lookup behind `/get-session`.
async fn get_session_of(
    ctx: &AuthEndpointContext,
    options: GetSessionOptions,
) -> Result<Option<Found>> {
    ctx.set_session(None);
    let defers_refresh = ctx.context.options.session.defer_session_refresh == Some(true);
    if ctx.method == Some(Method::POST) && !defers_refresh {
        return Err(fail(
            StatusCode::METHOD_NOT_ALLOWED,
            BASE_ERROR_CODES.METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED,
        ));
    }
    Box::pin(load_session(ctx, options)).await.map_err(|error| {
        ctx.set_session(None);
        if error.as_api_error().is_some() {
            return error;
        }
        let logger = &ctx.context.logger;
        logger.error("INTERNAL_SERVER_ERROR", &[error.clone().into()]);
        ApiError::from(
            StatusCode::INTERNAL_SERVER_ERROR,
            BASE_ERROR_CODES.FAILED_TO_GET_SESSION,
        )
        .with_cause(error.into_shared())
        .into()
    })
}

/// `GET|POST /get-session`
pub fn get_session() -> EndpointDef {
    Route::new("/get-session", &[HttpMethod::Get, HttpMethod::Post])
        .operation("getSession")
        .describe("Get the current session")
        .media_types(&[IGNORES_BODY])
        .input(Input::new().headers())
        .handle(|ctx| async move {
            for (name, value) in crate::api::NO_STORE_HEADERS {
                ctx.set_header(name, value);
            }
            let options = GetSessionOptions::from_query(&ctx);
            match get_session_of(&ctx, options).await? {
                Some(found) => found.to_json(&ctx),
                None => Ok(Value::Null),
            }
        })
}

/// Whether sessions are kept on the server, and not only in signed cookies.
///
/// Sensitive operations then must not trust the cookie cache, since a cached
/// session may be revoked.
pub fn is_stateful(ctx: &AuthEndpointContext) -> bool {
    has_server_session_store(&ctx.context.options)
}

/// The session of a call. It is looked up once and extended when it is due.
/// Returns `None` when there is none, or when the lookup fails.
///
/// With [`disable_cookie_cache`](GetSessionOptions::disable_cookie_cache) it is
/// always looked up again, since the earlier lookup may have used the cache.
pub async fn get_session_from_ctx(
    ctx: &AuthEndpointContext,
    options: GetSessionOptions,
) -> Option<SessionWithUser> {
    if !options.disable_cookie_cache
        && let Some(session) = ctx.session()
    {
        return Some(session);
    }
    let mut lookup = copy_context(ctx);
    lookup.method = Some(Method::GET);
    let requested = GetSessionOptions::from_query(ctx);
    // The client can only ask for a stricter check than the caller does.
    let options = GetSessionOptions {
        disable_cookie_cache: options.disable_cookie_cache || requested.disable_cookie_cache,
        disable_refresh: options.disable_refresh || requested.disable_refresh,
    };
    let Ok(found) = get_session_of(&lookup, options).await else {
        ctx.set_session(None);
        return None;
    };
    let headers = lookup.response_headers();
    for name in headers.keys() {
        // These concern the response of `/get-session` itself.
        if *name == CACHE_CONTROL || *name == PRAGMA {
            continue;
        }
        for (index, value) in headers.get_all(name).iter().enumerate() {
            if index == 0 && *name != SET_COOKIE {
                ctx.set_header(name.clone(), value.clone());
            } else {
                ctx.append_header(name.clone(), value.clone());
            }
        }
    }
    if let Some(session) = lookup.new_session() {
        ctx.set_new_session(Some(session));
    }
    let session = found.and_then(|found| found.into_visible(ctx).ok());
    ctx.set_session(session.clone());
    session
}

/// The session from the source that can authorize sensitive operations: the
/// store if there is one, and else the signed cookie.
pub async fn get_authoritative_session_from_ctx(
    ctx: &AuthEndpointContext,
) -> Option<SessionWithUser> {
    let options = GetSessionOptions {
        disable_cookie_cache: is_stateful(ctx),
        ..Default::default()
    };
    get_session_from_ctx(ctx, options).await
}

fn middleware<F, Fut>(check: F) -> AuthMiddleware
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let check = check(ctx.endpoint);
        async move {
            check.await?;
            Ok(MiddlewareOutcome::Continue)
        }
    })
}

/// Requires a session.
pub fn session_middleware() -> AuthMiddleware {
    middleware(|ctx| async move {
        let session = get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
        session.map(|_| ()).ok_or_else(unauthorized)
    })
}

/// Requires a session that was not revoked, for sensitive operations.
pub fn sensitive_session_middleware() -> AuthMiddleware {
    middleware(|ctx| async move {
        let session = get_authoritative_session_from_ctx(&ctx).await;
        session.map(|_| ()).ok_or_else(unauthorized)
    })
}

/// Requires a session from clients, but not from server code that passes
/// neither headers nor a request.
pub fn request_only_session_middleware() -> AuthMiddleware {
    middleware(|ctx| async move {
        let session = get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
        if session.is_none() && is_from_client(&ctx) {
            return Err(unauthorized());
        }
        Ok(())
    })
}

/// Requires a session that was not revoked and that was created within the last
/// [`fresh_age`](better_auth_core::types::SessionConfig::fresh_age) seconds.
/// Zero accepts any age.
pub fn fresh_session_middleware() -> AuthMiddleware {
    middleware(|ctx| async move {
        let session = get_authoritative_session_from_ctx(&ctx)
            .await
            .ok_or_else(unauthorized)?;
        if !is_fresh(&ctx, &session) {
            return Err(fail(
                StatusCode::FORBIDDEN,
                BASE_ERROR_CODES.SESSION_NOT_FRESH,
            ));
        }
        Ok(())
    })
}

/// Whether the session is recent enough for sensitive operations.
pub(crate) fn is_fresh(ctx: &AuthEndpointContext, session: &SessionWithUser) -> bool {
    let fresh_age = ctx.context.session_config.fresh_age;
    fresh_age == 0 || Utc::now() - session.session.created_at < Duration::seconds(fresh_age)
}

/// `GET /list-sessions`
pub fn list_sessions() -> EndpointDef {
    Route::get("/list-sessions")
        .operation("listUserSessions")
        .describe("List all active sessions for the user")
        .input(Input::new().headers())
        .with(fresh_session_middleware())
        .handle(|ctx| async move {
            // The list contains session tokens.
            for (name, value) in crate::api::NO_STORE_HEADERS {
                ctx.set_header(name, value);
            }
            let current = require_session(&ctx)?;
            let list = async {
                let adapter = ctx.context.require_internal_adapter()?;
                let sessions = adapter.list_sessions(&current.user.id, true).await?;
                let now = Utc::now();
                let active = sessions.iter().filter(|session| session.expires_at > now);
                active
                    .map(|session| parse_session_output(&ctx.context.options, session))
                    .collect::<Result<Vec<Value>>>()
            };
            list.await.map(Value::Array).map_err(|error| {
                ctx.context.logger.error(&error.to_string(), &[]);
                ApiError::from_status(StatusCode::INTERNAL_SERVER_ERROR, None).into()
            })
        })
}

fn failed_to_revoke(ctx: &AuthEndpointContext, error: Error) -> Error {
    ctx.context.logger.error("Error", &[error.into()]);
    fail_with(
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL_SERVER_ERROR",
        "Internal Server Error",
    )
}

/// Which sessions still exist. A hook can veto a deletion, which then does not
/// fail.
async fn find_remaining(
    adapter: &dyn InternalAdapter,
    tokens: &[String],
) -> Result<Vec<SessionWithUser>> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    adapter.find_sessions(tokens, true).await
}

/// `POST /revoke-session`
pub fn revoke_session() -> EndpointDef {
    Route::post("/revoke-session")
        .describe("Revoke a single session")
        .input(
            Input::new()
                .body(object([required("token", Type::String)]))
                .headers(),
        )
        .with(sensitive_session_middleware())
        .handle(|ctx| async move {
            let current = require_session(&ctx)?;
            let token = body_str(&ctx, "token").unwrap_or_default();
            let adapter = ctx.context.require_internal_adapter()?;
            let session = adapter.find_session(token).await?;
            if session.is_some_and(|found| found.session.user_id == current.user.id) {
                let deleted = adapter.delete_session(token).await;
                deleted.map_err(|error| failed_to_revoke(&ctx, error))?;
                if adapter.find_session(token).await?.is_some() {
                    return Ok(json!({ "status": false }));
                }
            }
            if token == current.session.token {
                delete_session_cookie(&ctx, false)?;
            }
            Ok(json!({ "status": true }))
        })
}

/// `POST /revoke-sessions`
pub fn revoke_sessions() -> EndpointDef {
    Route::post("/revoke-sessions")
        .describe("Revoke all sessions for the user")
        .input(Input::new().headers())
        .with(sensitive_session_middleware())
        .handle(|ctx| async move {
            let current = require_session(&ctx)?;
            let adapter = ctx.context.require_internal_adapter()?;
            // Those that exist now, and not one that the user signs in with in
            // the meantime.
            let sessions = adapter.list_sessions(&current.user.id, true).await?;
            let tokens: Vec<_> = sessions.into_iter().map(|session| session.token).collect();
            let deleted = adapter.delete_user_sessions(&current.user.id).await;
            deleted.map_err(|error| failed_to_revoke(&ctx, error))?;
            let remaining = find_remaining(&**adapter, &tokens).await?;
            let is_current = |found: &SessionWithUser| found.session.token == current.session.token;
            if !remaining.iter().any(is_current) {
                delete_session_cookie(&ctx, false)?;
            }
            Ok(json!({ "status": remaining.is_empty() }))
        })
}

/// `POST /revoke-other-sessions`
pub fn revoke_other_sessions() -> EndpointDef {
    Route::post("/revoke-other-sessions")
        .describe("Revoke all other sessions for the user except the current one")
        .input(Input::new().headers())
        .with(sensitive_session_middleware())
        .handle(|ctx| async move {
            let current = require_session(&ctx)?;
            let adapter = ctx.context.require_internal_adapter()?;
            let sessions = adapter.list_sessions(&current.user.id, false).await?;
            let now = Utc::now();
            let others = sessions.into_iter().filter(|session| {
                session.expires_at > now && session.token != current.session.token
            });
            let tokens: Vec<_> = others.map(|session| session.token).collect();
            try_join_all(tokens.iter().map(|token| adapter.delete_session(token))).await?;
            let remaining = find_remaining(&**adapter, &tokens).await?;
            Ok(json!({ "status": remaining.is_empty() }))
        })
}
