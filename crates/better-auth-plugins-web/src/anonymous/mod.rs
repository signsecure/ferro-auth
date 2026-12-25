//! Anonymous sign-in plugin.
//!
//! Ported from `packages/better-auth/src/plugins/anonymous/`.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::middlewares::origin_check::form_csrf_middleware;
use better_auth::api::routes::session::{
    get_authoritative_session_from_ctx, sensitive_session_middleware,
};
use better_auth::cookies::{
    delete_session_cookie, expire_cookie, get_signed_cookie, parse_set_cookie_header,
    set_session_cookie, set_signed_cookie,
};
use better_auth::db::parse_user_output;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::{AuthEndpointContext, current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{Where, WhereArgs};
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, PluginTableSchema};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::define_error_codes;
use better_auth_core::error::{RawError, Result};
use better_auth_core::types::{
    AsyncCallback, Callback, CookieOptions, CreateSessionOptions, EndpointDef, EndpointMetadata,
    EndpointResponse, HookEndpointContext, HttpMethod, MiddlewareOutcome, Plugin, PluginHook,
    PluginHooks, SessionWithUser, User, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::sign_hmac_base64url_nopad;
use better_auth_social_providers::oauth2::{add_oauth_server_context, get_oauth_state};
use better_auth_utils::email::{PlaceholderEmailOptions, create_placeholder_email, is_valid_email};
use better_auth_utils::id::generate_id;
use chrono::Utc;
use http::header::SET_COOKIE;
use http::{HeaderMap, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::common::{
    PluginSchemaOverrides, bad_request, fail, merge_plugin_schema, require_session,
};

const ANONYMOUS_PENDING_LINK_COOKIE: &str = "anonymous_pending_link";
const TWO_FACTOR_DECISION_HEADER: &str = "better_auth.two_factor.decision";

define_error_codes! {
    /// Error codes returned by the anonymous plugin.
    pub struct AnonymousErrorCodes;
    /// Anonymous error codes.
    pub const ANONYMOUS_ERROR_CODES;
    {
        INVALID_EMAIL_FORMAT: "Email was not generated in a valid format",
        FAILED_TO_CREATE_USER: "Failed to create user",
        COULD_NOT_CREATE_SESSION: "Could not create session",
        ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY:
            "Anonymous users cannot sign in again anonymously",
        FAILED_TO_DELETE_ANONYMOUS_USER: "Failed to delete anonymous user",
        FAILED_TO_DELETE_ANONYMOUS_USER_SESSIONS:
            "Failed to delete anonymous user sessions",
        USER_IS_NOT_ANONYMOUS: "User is not anonymous",
        DELETE_ANONYMOUS_USER_DISABLED: "Deleting anonymous users is disabled",
    }
}

/// Data passed to [`AnonymousOptions::on_link_account`].
#[derive(Debug, Clone)]
pub struct LinkAccountData {
    /// The previous anonymous user and session.
    pub anonymous_user: SessionWithUser,
    /// The newly signed-in user and session.
    pub new_user: SessionWithUser,
    /// The endpoint context of the sign-in/sign-up call.
    pub ctx: Arc<AuthEndpointContext>,
}

/// Options for the [`anonymous`] plugin.
#[derive(Clone, Default)]
pub struct AnonymousOptions {
    /// Custom domain for generated temporary emails.
    /// Defaults to RFC 6761 placeholder `anonymous.placeholder.invalid`.
    pub email_domain_name: Option<String>,
    /// Hook invoked when an anonymous user links to a real account.
    pub on_link_account: Option<AsyncCallback<LinkAccountData>>,
    /// Prevents deleting the previous anonymous user after linking or via `/delete-anonymous-user`.
    pub disable_delete_anonymous_user: bool,
    /// Custom generator for anonymous user display names.
    pub generate_name: Option<AsyncCallback<Arc<AuthEndpointContext>, String>>,
    /// Custom generator for anonymous user email addresses.
    pub generate_random_email: Option<AsyncCallback<(), String>>,
    /// Custom table/column name overrides.
    pub schema: Option<PluginSchemaOverrides>,
}

impl std::fmt::Debug for AnonymousOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnonymousOptions")
            .field("email_domain_name", &self.email_domain_name)
            .field(
                "disable_delete_anonymous_user",
                &self.disable_delete_anonymous_user,
            )
            .field("has_on_link_account", &self.on_link_account.is_some())
            .field("has_generate_name", &self.generate_name.is_some())
            .field(
                "has_generate_random_email",
                &self.generate_random_email.is_some(),
            )
            .field("schema", &self.schema)
            .finish()
    }
}

/// Returns whether a user has `isAnonymous == true`.
pub fn is_user_anonymous(user: &User) -> bool {
    match user.additional_fields.get("isAnonymous") {
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => false,
    }
}

/// Default database schema for the anonymous plugin.
pub fn anonymous_schema() -> BetterAuthPluginDBSchema {
    IndexMap::from([(
        "user".to_owned(),
        PluginTableSchema::new([(
            "isAnonymous",
            DBFieldAttribute::boolean()
                .required(false)
                .input(false)
                .default_value(false),
        )]),
    )])
}

async fn get_anon_user_email(options: &AnonymousOptions) -> Result<String> {
    if let Some(generator) = &options.generate_random_email {
        let custom_email = generator(()).await?;
        if !custom_email.is_empty() {
            if !is_valid_email(&custom_email) {
                return Err(bad_request(ANONYMOUS_ERROR_CODES.INVALID_EMAIL_FORMAT));
            }
            return Ok(custom_email);
        }
    }

    let id = generate_id(None);
    if let Some(domain) = &options.email_domain_name
        && !domain.is_empty()
    {
        return Ok(format!("temp-{id}@{domain}"));
    }

    create_placeholder_email(&PlaceholderEmailOptions {
        identifier: &id,
        namespace: "anonymous",
    })
    .map_err(|_| bad_request(ANONYMOUS_ERROR_CODES.INVALID_EMAIL_FORMAT))
}

/// Checks whether the final `Set-Cookie` header for `cookie_name` sets a non-empty,
/// non-expired cookie (ignoring `Max-Age=0`, empty values, and epoch `Expires`).
fn has_active_set_cookie(headers: Option<&HeaderMap>, cookie_name: &str) -> bool {
    let Some(headers) = headers else {
        return false;
    };
    let mut last_state: Option<bool> = None;
    for raw in headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        let parsed = parse_set_cookie_header(raw);
        if let Some(cookie) = parsed.get(cookie_name) {
            let cleared_by_value = cookie.value.is_empty();
            let cleared_by_max_age = cookie.max_age.is_some_and(|ma| ma <= 0);
            let cleared_by_expires = cookie.expires.is_some_and(|exp| exp <= Utc::now());
            last_state = Some(!cleared_by_value && !cleared_by_max_age && !cleared_by_expires);
        }
    }
    last_state.unwrap_or(false)
}

#[derive(Debug, Clone)]
struct ResolvedAnonymousSession {
    session: SessionWithUser,
    /// True when resolved from the pending 2FA cookie so we clear it on completion.
    from_pending_2fa_cookie: bool,
}

/// Resolves the anonymous user session authoritatively from the database (never trusting
/// a cookie-cached session alone).
async fn resolve_anonymous_session(
    ctx: &AuthEndpointContext,
) -> Result<Option<ResolvedAnonymousSession>> {
    // 1. Authoritative lookup from the incoming session cookie (bypasses cookie cache).
    if let Some(session) = get_authoritative_session_from_ctx(ctx).await
        && is_user_anonymous(&session.user)
    {
        return Ok(Some(ResolvedAnonymousSession {
            session,
            from_pending_2fa_cookie: false,
        }));
    }

    let adapter = ctx.context.require_internal_adapter()?;

    // 2. Signed pending-2FA anonymous link cookie (preserved across 2FA challenge -> verify-*).
    if let Some(create) = ctx.context.create_auth_cookie.as_ref() {
        let pending_cookie = create(ANONYMOUS_PENDING_LINK_COOKIE, None);
        if let Some(anon_session_token) = get_signed_cookie(ctx, &pending_cookie.name)
            && !anon_session_token.is_empty()
            && let Some(found) = adapter.find_session(&anon_session_token).await?
            && found.session.expires_at > Utc::now()
            && is_user_anonymous(&found.user)
        {
            return Ok(Some(ResolvedAnonymousSession {
                session: found,
                from_pending_2fa_cookie: true,
            }));
        }
    }

    // 3. Server-side OAuth state context (cookie-less Expo / mobile callbacks).
    let oauth_state = get_oauth_state().await?;
    let anonymous_user_id = oauth_state
        .as_ref()
        .and_then(|s| s.server_context.as_ref())
        .and_then(|sc| sc.get("anonymousUserId"))
        .and_then(Value::as_str);
    let Some(anonymous_user_id) = anonymous_user_id else {
        return Ok(None);
    };

    let Some(user) = adapter.find_user_by_id(anonymous_user_id).await? else {
        return Ok(None);
    };
    if !is_user_anonymous(&user) {
        return Ok(None);
    }
    let sessions = adapter.list_sessions(&user.id, true).await?;
    let Some(session) = sessions.into_iter().find(|s| s.expires_at > Utc::now()) else {
        return Ok(None);
    };
    Ok(Some(ResolvedAnonymousSession {
        session: SessionWithUser { session, user },
        from_pending_2fa_cookie: false,
    }))
}

fn auth_cookie_name(ctx: &AuthEndpointContext, key: &str, default_name: &str) -> String {
    ctx.context
        .create_auth_cookie
        .as_ref()
        .map(|create| create(key, None).name)
        .unwrap_or_else(|| default_name.to_owned())
}

fn is_two_factor_redirect_response(ctx: &HookEndpointContext) -> bool {
    if let Some(Ok(EndpointResponse::Json(body))) = &ctx.returned
        && body.get("twoFactorRedirect").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let tf_cookie = auth_cookie_name(ctx, "two_factor", "better-auth.two_factor");
    if has_active_set_cookie(ctx.response_headers.as_ref(), &tf_cookie) {
        return true;
    }
    if let Some(decision) = ctx
        .response_headers
        .as_ref()
        .and_then(|h| h.get(TWO_FACTOR_DECISION_HEADER))
        .and_then(|v| v.to_str().ok())
    {
        return decision == "pending";
    }
    false
}

/// Coordinates with `two-factor` safely regardless of plugin registration order.
///
/// - When `two-factor` runs FIRST:
///   - If 2FA is required, `two-factor` already set `twoFactorRedirect: true`, cleared the session
///     cookie, set the `two_factor` cookie, and cleared `ctx.new_session()`.
///   - If the device was trusted, `two-factor` already consumed/rotated the `trust_device` record
///     and set a fresh `Set-Cookie: <prefix>.trust_device=...` header while keeping the active
///     session. We recognize that rotated `trust_device` response cookie directly without touching
///     the already-consumed DB record!
/// - When `anonymous` runs FIRST:
///   - `two-factor` has not run yet, so we perform a read-only check of the incoming `trust_device`
///     cookie/record (never consuming it) to determine whether `two-factor` will intercept this
///     sign-in.
async fn should_defer_for_two_factor(ctx: &HookEndpointContext) -> Result<bool> {
    if !ctx.context.has_plugin("two-factor") {
        return Ok(false);
    }
    if let Some(decision) = ctx
        .response_headers
        .as_ref()
        .and_then(|h| h.get(TWO_FACTOR_DECISION_HEADER))
        .and_then(|v| v.to_str().ok())
    {
        return Ok(decision == "pending");
    }
    if is_two_factor_redirect_response(ctx) {
        return Ok(true);
    }
    if !matches!(
        ctx.path.as_str(),
        "/sign-in/email" | "/sign-in/username" | "/sign-in/phone-number"
    ) {
        return Ok(false);
    }
    let Some(data) = ctx.new_session() else {
        return Ok(false);
    };
    let two_factor_enabled = match data.user.additional_fields.get("twoFactorEnabled") {
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => false,
    };
    if !two_factor_enabled {
        return Ok(false);
    }

    let trust_cookie_name = auth_cookie_name(ctx, "trust_device", "better-auth.trust_device");

    // If `two-factor` already ran before us and approved a trusted device, it rotated
    // `trust_device` in `Set-Cookie` and left the session active.
    if has_active_set_cookie(ctx.response_headers.as_ref(), &trust_cookie_name) {
        return Ok(false);
    }

    // Otherwise `anonymous` is running before `two-factor`: read-only check (never consume!).
    let Some(trust_cookie) = get_signed_cookie(ctx, &trust_cookie_name) else {
        return Ok(true);
    };
    let Some((token, trust_identifier)) = trust_cookie.split_once('!') else {
        return Ok(true);
    };
    if token.is_empty() || trust_identifier.is_empty() {
        return Ok(true);
    }
    let expected = sign_hmac_base64url_nopad(
        &format!("{}!{trust_identifier}", data.user.id),
        ctx.context.secret.0.as_bytes(),
    );
    if token != expected {
        return Ok(true);
    }
    let adapter = ctx.context.require_internal_adapter()?;
    let record = adapter.find_verification_value(trust_identifier).await?;
    let is_valid_trust =
        record.is_some_and(|rec| rec.value == data.user.id && rec.expires_at > Utc::now());
    Ok(!is_valid_trust)
}

fn set_pending_anonymous_link_cookie(ctx: &AuthEndpointContext, anon_session_token: &str) {
    if let Some(create) = ctx.context.create_auth_cookie.as_ref() {
        let cookie = create(
            ANONYMOUS_PENDING_LINK_COOKIE,
            Some(&CookieOptions {
                max_age: Some(10 * 60),
                http_only: Some(true),
                ..Default::default()
            }),
        );
        let _ = set_signed_cookie(ctx, &cookie, anon_session_token);
    }
}

fn clear_pending_anonymous_link_cookie(ctx: &AuthEndpointContext) {
    if let Some(create) = ctx.context.create_auth_cookie.as_ref() {
        let cookie = create(ANONYMOUS_PENDING_LINK_COOKIE, None);
        let _ = expire_cookie(ctx, &cookie);
    }
}

/// Atomically and conditionally deletes an anonymous user inside a transaction ONLY IF:
/// 1. The authorizing anonymous session still exists and is unexpired in the database, AND
/// 2. The persisted user record still has `isAnonymous == true` (checked after `onLinkAccount`
///    and enforced as a conditional `WHERE id = ? AND isAnonymous = true` delete).
///
/// Returns `Ok(true)` if deleted, `Ok(false)` if deletion was safely aborted because the
/// user was promoted or the session was revoked.
async fn conditionally_delete_anonymous_user(
    ctx: &AuthEndpointContext,
    anon_user_id: &str,
    anon_session_token: &str,
) -> Result<bool> {
    let adapter = ctx.context.adapter.clone();
    let ctx_clone = ctx.context.clone();
    let uid = anon_user_id.to_owned();
    let sess_tok = anon_session_token.to_owned();

    run_with_transaction(&adapter, move || {
        let ctx_inner = ctx_clone.clone();
        let uid = uid.clone();
        let sess_tok = sess_tok.clone();
        async move {
            let internal = ctx_inner.require_internal_adapter()?;
            // 1. Verify the anonymous session has not been revoked in the DB.
            let live_session = internal.find_session(&sess_tok).await?;
            let Some(live_session) = live_session.filter(|s| {
                s.user.id == uid && s.session.expires_at > Utc::now() && is_user_anonymous(&s.user)
            }) else {
                return Ok(false);
            };

            // 2. Re-fetch the user inside the transaction and confirm `isAnonymous == true`.
            let Some(fresh_user) = internal.find_user_by_id(&live_session.user.id).await? else {
                return Ok(false);
            };
            if !is_user_anonymous(&fresh_user) {
                return Ok(false);
            }

            // 3. Conditional atomic delete requiring `id == uid AND isAnonymous == true`.
            let tx_adapter = current_adapter(&ctx_inner.adapter);
            let consumed = tx_adapter
                .consume_one(WhereArgs::new(
                    "user",
                    vec![
                        Where::eq("id", uid.clone()),
                        Where::eq("isAnonymous", DbValue::Bool(true)),
                    ],
                ))
                .await?;
            if consumed.is_none() {
                return Ok(false);
            }

            // Clean up any remaining sessions belonging to the deleted anonymous user.
            let _ = internal.delete_user_sessions(&uid).await;
            Ok(true)
        }
    })
    .await
}

fn is_link_after_path(path: &str) -> bool {
    path.starts_with("/sign-in")
        || path.starts_with("/sign-up")
        || path.starts_with("/callback")
        || path.starts_with("/oauth2/callback")
        || path.starts_with("/magic-link/verify")
        || path.starts_with("/email-otp/verify-email")
        || path.starts_with("/one-tap/callback")
        || path.starts_with("/passkey/verify-authentication")
        || path.starts_with("/phone-number/verify")
        || path.starts_with("/siwe/verify")
        || path.starts_with("/verify-email")
        || path.starts_with("/two-factor/verify-totp")
        || path.starts_with("/two-factor/verify-otp")
        || path.starts_with("/two-factor/verify-backup-code")
}

/// The anonymous authentication plugin.
#[derive(Debug, Clone)]
pub struct AnonymousPlugin {
    options: Arc<AnonymousOptions>,
}

/// Creates a new [`AnonymousPlugin`].
pub fn anonymous(options: AnonymousOptions) -> AnonymousPlugin {
    AnonymousPlugin {
        options: Arc::new(options),
    }
}

#[async_trait]
impl Plugin for AnonymousPlugin {
    fn id(&self) -> &str {
        "anonymous"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();

        let opts = self.options.clone();
        let sign_in_anonymous = create_auth_endpoint(
            "/sign-in/anonymous",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("signInAnonymous".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Sign in anonymously",
                        "responses": {
                            "200": {
                                "description": "Sign in anonymously",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "token": { "type": "string" },
                                                "user": { "$ref": "#/components/schemas/User" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: vec![form_csrf_middleware()],
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    let existing_session = get_authoritative_session_from_ctx(&ctx).await;
                    if existing_session
                        .as_ref()
                        .is_some_and(|s| is_user_anonymous(&s.user))
                    {
                        return Err(bad_request(
                            ANONYMOUS_ERROR_CODES.ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY,
                        ));
                    }

                    let email = get_anon_user_email(&opts).await?;
                    let name = match &opts.generate_name {
                        Some(gen_name) => {
                            let generated = gen_name(ctx.clone()).await?;
                            if generated.is_empty() {
                                "Anonymous".to_owned()
                            } else {
                                generated
                            }
                        }
                        None => "Anonymous".to_owned(),
                    };

                    let now = Utc::now();
                    let mut user_data = DbRecord::new();
                    user_data.insert("email".to_owned(), DbValue::String(email));
                    user_data.insert("emailVerified".to_owned(), DbValue::Bool(false));
                    user_data.insert("isAnonymous".to_owned(), DbValue::Bool(true));
                    user_data.insert("name".to_owned(), DbValue::String(name));
                    user_data.insert("createdAt".to_owned(), DbValue::Date(now));
                    user_data.insert("updatedAt".to_owned(), DbValue::Date(now));

                    let adapter = ctx.context.require_internal_adapter()?;
                    let new_user = adapter
                        .create_user(
                            user_data,
                            UserProvisioningSource {
                                method: ValidateUserInfoMethod::Anonymous,
                                oauth: None,
                                sso: None,
                            },
                        )
                        .await?;

                    let session = adapter
                        .create_session(&new_user.id, CreateSessionOptions::default())
                        .await?;

                    let token = session.token.clone();
                    let user_json = parse_user_output(&ctx.context.options, &new_user)?;
                    set_session_cookie(
                        &ctx,
                        SessionWithUser {
                            session,
                            user: new_user,
                        },
                        None,
                    )
                    .await?;

                    Ok(json!({
                        "token": token,
                        "user": user_json,
                    }))
                })
            },
        );
        endpoints.insert("signInAnonymous".to_owned(), sign_in_anonymous);

        let opts = self.options.clone();
        let delete_anonymous_user = create_auth_endpoint(
            "/delete-anonymous-user",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("deleteAnonymousUser".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Delete an anonymous user",
                        "responses": {
                            "200": {
                                "description": "Anonymous user deleted",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "success": { "type": "boolean" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: vec![sensitive_session_middleware()],
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    let session = require_session(&ctx)?;
                    if opts.disable_delete_anonymous_user {
                        return Err(bad_request(
                            ANONYMOUS_ERROR_CODES.DELETE_ANONYMOUS_USER_DISABLED,
                        ));
                    }
                    // Authoritatively re-verify session and `isAnonymous` inside a transaction.
                    let auth_session =
                        get_authoritative_session_from_ctx(&ctx)
                            .await
                            .ok_or_else(|| {
                                fail(
                                    StatusCode::UNAUTHORIZED,
                                    better_auth_core::error::BASE_ERROR_CODES.SESSION_EXPIRED,
                                )
                            })?;
                    if auth_session.user.id != session.user.id
                        || !is_user_anonymous(&auth_session.user)
                    {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            ANONYMOUS_ERROR_CODES.USER_IS_NOT_ANONYMOUS,
                        ));
                    }

                    let deleted = conditionally_delete_anonymous_user(
                        &ctx,
                        &auth_session.user.id,
                        &auth_session.session.token,
                    )
                    .await
                    .map_err(|err| {
                        ctx.context
                            .logger
                            .error("Failed to delete anonymous user", &[err.into()]);
                        fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            ANONYMOUS_ERROR_CODES.FAILED_TO_DELETE_ANONYMOUS_USER,
                        )
                    })?;
                    if !deleted {
                        return Err(fail(
                            StatusCode::FORBIDDEN,
                            ANONYMOUS_ERROR_CODES.USER_IS_NOT_ANONYMOUS,
                        ));
                    }
                    delete_session_cookie(&ctx, false)?;
                    Ok(json!({ "success": true }))
                })
            },
        );
        endpoints.insert("deleteAnonymousUser".to_owned(), delete_anonymous_user);

        endpoints
    }

    fn hooks(&self) -> PluginHooks {
        let before_social = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/sign-in/social" || ctx.path == "/sign-in/oauth2"
            })),
            handler: AsyncCallback::from_async(|ctx: HookEndpointContext| {
                Box::pin(async move {
                    let session = get_authoritative_session_from_ctx(&ctx).await;
                    if let Some(session) = session
                        && is_user_anonymous(&session.user)
                    {
                        let mut server_ctx = serde_json::Map::new();
                        server_ctx
                            .insert("anonymousUserId".to_owned(), Value::String(session.user.id));
                        add_oauth_server_context(server_ctx).await?;
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        let opts = self.options.clone();
        let after_link = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                is_link_after_path(&ctx.path)
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts.clone();
                Box::pin(async move {
                    let session_token_name = &ctx.context.auth_cookies.session_token.name;
                    let has_active_session_cookie =
                        has_active_set_cookie(ctx.response_headers.as_ref(), session_token_name);

                    // If `two-factor` ran first and intercepted with a 2FA redirect, remember the
                    // authoritative anonymous session via a signed cookie so completion after
                    // `/two-factor/verify-*` can still link & clean up safely.
                    if is_two_factor_redirect_response(&ctx) {
                        if let Some(anon) = resolve_anonymous_session(&ctx).await? {
                            set_pending_anonymous_link_cookie(&ctx, &anon.session.session.token);
                        }
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    if !has_active_session_cookie {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let Some(resolved_anon) = resolve_anonymous_session(&ctx).await? else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let anon_session = resolved_anon.session;

                    if ctx.path == "/sign-in/anonymous" && ctx.new_session().is_none() {
                        return Err(bad_request(
                            ANONYMOUS_ERROR_CODES.ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY,
                        ));
                    }

                    let Some(new_session) = ctx.new_session() else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    if should_defer_for_two_factor(&ctx).await? {
                        set_pending_anonymous_link_cookie(&ctx, &anon_session.session.token);
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    if resolved_anon.from_pending_2fa_cookie {
                        clear_pending_anonymous_link_cookie(&ctx);
                    }

                    if let Some(on_link) = &opts.on_link_account {
                        on_link(LinkAccountData {
                            anonymous_user: anon_session.clone(),
                            new_user: new_session.clone(),
                            ctx: ctx.endpoint.clone(),
                        })
                        .await?;
                    }

                    let is_same_user = new_session.user.id == anon_session.user.id;
                    let new_is_anonymous = is_user_anonymous(&new_session.user);
                    if opts.disable_delete_anonymous_user || is_same_user || new_is_anonymous {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    if let Err(err) = conditionally_delete_anonymous_user(
                        &ctx,
                        &anon_session.user.id,
                        &anon_session.session.token,
                    )
                    .await
                    {
                        ctx.context.logger.error(
                            "Failed to clean up anonymous user during post-link cleanup",
                            &[json!({
                                "anonymousUserId": anon_session.user.id,
                                "error": err.to_string(),
                            })
                            .into()],
                        );
                    }

                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: vec![before_social],
            after: vec![after_link],
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(merge_plugin_schema(
            anonymous_schema(),
            self.options.schema.as_ref(),
        ))
    }

    fn error_codes(&self) -> &[RawError] {
        AnonymousErrorCodes::ALL
    }
}
