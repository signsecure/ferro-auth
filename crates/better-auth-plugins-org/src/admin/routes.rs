//! The endpoints of the admin plugin.

use std::sync::Arc;

use better_auth::api::routes::session::get_authoritative_session_from_ctx;
use better_auth::cookies::{
    delete_session_cookie, expire_cookie, get_signed_cookie, set_session_cookie, set_signed_cookie,
};
use better_auth::db::{parse_session_output, parse_user_output};
use better_auth::password::{
    assert_password_not_too_long, assert_password_not_too_short, hash_password,
};
use better_auth_access::statements;
use better_auth_core::context::{AuthEndpointContext, run_with_transaction};
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{Operator, Where};
use better_auth_core::error::{BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AuthMiddleware, BetterAuthCookie, CreateSessionOptions, EndpointDef, ListUsersQuery,
    SessionWithUser, User, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_utils::is_valid_email;
use chrono::Utc;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::{ADMIN_ERROR_CODES, AdminOptions, has_permission, role_of};
use crate::route::{
    Ctx, Route, bad_request, body_str, fail, fail_status, fail_with, forbidden, from_json,
    in_seconds, internal, is_from_client, middleware, now, permissions_in, query_number,
    query_operator, query_sort, query_str, require_session, required_str, session_field,
    unauthorized,
};
use crate::validation::{Input, Type, WHERE_OPERATORS, object, optional, required};

const BAN_FIELDS: [&str; 3] = ["banned", "banReason", "banExpires"];

/// Every endpoint by its name in the server API.
pub(super) fn all(options: &Arc<AdminOptions>) -> IndexMap<String, EndpointDef> {
    let routes = [
        ("setRole", set_role(options)),
        ("getUser", get_user(options)),
        ("createUser", create_user(options)),
        ("adminUpdateUser", admin_update_user(options)),
        ("listUsers", list_users(options)),
        ("listUserSessions", list_user_sessions(options)),
        ("unbanUser", unban_user(options)),
        ("banUser", ban_user(options)),
        ("impersonateUser", impersonate_user(options)),
        ("stopImpersonating", stop_impersonating()),
        ("revokeUserSession", revoke_user_session(options)),
        ("revokeUserSessions", revoke_user_sessions(options)),
        ("removeUser", remove_user(options)),
        ("setUserPassword", set_user_password(options)),
        ("userHasPermission", user_has_permission(options)),
    ];
    let routes = routes.map(|(name, route)| (name.to_owned(), route));
    IndexMap::from(routes)
}

/// Requires a session that was not revoked.
fn admin_middleware() -> AuthMiddleware {
    middleware(|ctx| async move {
        let session = get_authoritative_session_from_ctx(&ctx).await;
        let session = session.ok_or_else(|| fail_status(StatusCode::UNAUTHORIZED))?;
        ctx.set_session(Some(session));
        Ok(())
    })
}

fn is_allowed(
    options: &AdminOptions,
    session: &SessionWithUser,
    resource: &str,
    action: &str,
) -> bool {
    let permissions = statements! { resource => [action] };
    has_permission(
        options,
        &session.user.id,
        role_of(&session.user),
        &permissions,
    )
}

/// The session of an admin who may do something, or this error.
fn authorize(
    options: &AdminOptions,
    ctx: &AuthEndpointContext,
    (resource, action): (&str, &str),
    error: RawError,
) -> Result<SessionWithUser> {
    let session = require_session(ctx)?;
    if is_allowed(options, &session, resource, action) {
        Ok(session)
    } else {
        Err(forbidden(error))
    }
}

fn user_not_found() -> Error {
    fail(StatusCode::NOT_FOUND, BASE_ERROR_CODES.USER_NOT_FOUND)
}

async fn require_user(ctx: &AuthEndpointContext, id: &str) -> Result<User> {
    let user = internal(ctx)?.find_user_by_id(id).await?;
    user.ok_or_else(user_not_found)
}

/// Checks the roles a user would get, and joins them the way they are stored.
fn parse_roles(options: &AdminOptions, roles: &Value) -> Result<String> {
    let roles = match roles {
        Value::Array(roles) => roles.as_slice(),
        role => std::slice::from_ref(role),
    };
    let mut names = Vec::with_capacity(roles.len());
    for role in roles {
        let name = role
            .as_str()
            .ok_or_else(|| bad_request(ADMIN_ERROR_CODES.INVALID_ROLE_TYPE))?;
        if let Some(known) = &options.roles
            && !known.contains_key(name)
        {
            let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE;
            return Err(bad_request(error));
        }
        names.push(name);
    }
    Ok(names.join(","))
}

fn user_id_body() -> Input {
    Input::new().body(object([required("userId", Type::Text)]))
}

fn user_json(ctx: &AuthEndpointContext, user: &User) -> Result<Value> {
    parse_user_output(&ctx.context.options, user)
}

fn admin_session_cookie(ctx: &AuthEndpointContext) -> Result<BetterAuthCookie> {
    let create = ctx.context.create_auth_cookie.as_ref();
    let create = create.ok_or_else(|| Error::msg("The auth context cannot create cookies."))?;
    Ok(create("admin_session", None))
}

fn set_role(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/set-role")
        .operation("setUserRole")
        .describe("Set the role of a user")
        .input(
            Input::new()
                .body(object([
                    required("userId", Type::Text),
                    required("role", Type::roles()),
                ]))
                .headers(),
        )
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE;
                authorize(&options, &ctx, ("user", "set-role"), error)?;
                let role = parse_roles(&options, &ctx.body["role"])?;
                let id = required_str(&ctx, "userId");
                require_user(&ctx, id).await?;
                let user = internal(&ctx)?
                    .update_user(id, record! { "role" => role })
                    .await?;
                Ok(json!({ "user": user_json(&ctx, &user)? }))
            }
        })
}

fn get_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::get("/admin/get-user")
        .operation("getUser")
        .describe("Get an existing user")
        .input(Input::new().query(object([required("id", Type::String)])))
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_GET_USER;
                authorize(&options, &ctx, ("user", "get"), error)?;
                let id = query_str(&ctx, "id").unwrap_or_default();
                let user = require_user(&ctx, id).await?;
                user_json(&ctx, &user)
            }
        })
}

fn create_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/create-user")
        .operation("createUser")
        .describe("Create a new user")
        .input(Input::new().body(object([
            required("email", Type::String),
            optional("password", Type::String),
            required("name", Type::String),
            optional("role", Type::roles()),
            optional("data", Type::record(Type::Any)),
        ])))
        .handle(move |ctx| {
            let options = options.clone();
            async move { create_user_as_admin(&options, ctx).await }
        })
}

async fn create_user_as_admin(options: &AdminOptions, ctx: Ctx) -> Result<Value> {
    let session = get_authoritative_session_from_ctx(&ctx).await;
    if session.is_none() && is_from_client(&ctx).await {
        return Err(fail_status(StatusCode::UNAUTHORIZED));
    }
    // Server code may do anything.
    let require = |action: &str, error: RawError| match &session {
        Some(session) if !is_allowed(options, session, "user", action) => Err(forbidden(error)),
        _ => Ok(()),
    };
    require(
        "create",
        ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS,
    )?;

    // A role among the data needs the same permission as the `role` field.
    let mut data = from_json(ctx.body.get("data").cloned().unwrap_or_default());
    // `admin_user_ids` relies on ids, so nobody may choose the one of a new user.
    if data.contains_key("id") {
        return Err(bad_request(ADMIN_ERROR_CODES.USER_ID_CANNOT_BE_UPDATED));
    }
    let data_role = data.shift_remove("role").map(Value::from);
    let role = match ctx.body.get("role").cloned().or(data_role) {
        Some(role) => {
            require(
                "set-role",
                ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE,
            )?;
            parse_roles(options, &role)?
        }
        None => options
            .default_role
            .clone()
            .unwrap_or_else(|| "user".into()),
    };
    if BAN_FIELDS.iter().any(|field| data.contains_key(*field)) {
        require("ban", ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_BAN_USERS)?;
    }

    let email = required_str(&ctx, "email").to_lowercase();
    if !is_valid_email(&email) {
        return Err(bad_request(BASE_ERROR_CODES.INVALID_EMAIL));
    }
    let password = body_str(&ctx, "password");
    if let Some(password) = password {
        assert_password_not_too_long(&ctx, password)?;
    }
    let existing = internal(&ctx)?.find_user_by_email(&email, false).await?;
    if existing.is_some() {
        let error = ADMIN_ERROR_CODES.USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL;
        return Err(bad_request(error));
    }
    // Hashing comes first, so that no user is left behind when it fails.
    let password = match password {
        Some(password) => Some(hash_password(&ctx.context, password).await?),
        None => None,
    };
    data.insert("email".into(), email.into());
    data.insert("name".into(), required_str(&ctx, "name").into());
    data.insert("role".into(), role.into());

    let user = run_with_transaction(&ctx.context.adapter, || {
        let (ctx, data, password) = (ctx.clone(), data.clone(), password.clone());
        async move {
            let adapter = internal(&ctx)?;
            let source = UserProvisioningSource {
                method: ValidateUserInfoMethod::Admin,
                oauth: None,
                sso: None,
            };
            let user = adapter.create_user(data, source).await?;
            if let Some(password) = password {
                let account = record! {
                    "providerId" => "credential",
                    "accountId" => user.id.as_str(),
                    "password" => password,
                    "userId" => user.id.as_str(),
                };
                adapter.link_account(account).await?;
            }
            Ok(user)
        }
    })
    .await?;
    Ok(json!({ "user": user_json(&ctx, &user)? }))
}

fn admin_update_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/update-user")
        .operation("adminUpdateUser")
        .describe("Update a user's details")
        .input(Input::new().body(object([
            required("userId", Type::Text),
            required("data", Type::record(Type::Any)),
        ])))
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move { update_user_as_admin(&options, ctx).await }
        })
}

async fn update_user_as_admin(options: &AdminOptions, ctx: Ctx) -> Result<Value> {
    let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS;
    let session = authorize(options, &ctx, ("user", "update"), error)?;
    let id = required_str(&ctx, "userId");
    let mut data = match &ctx.body["data"] {
        Value::Object(data) => data.clone(),
        _ => Map::new(),
    };
    if data.is_empty() {
        return Err(bad_request(ADMIN_ERROR_CODES.NO_DATA_TO_UPDATE));
    }
    // Passwords belong to the credential account, where they are hashed.
    if data.contains_key("password") {
        let error = ADMIN_ERROR_CODES.PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER;
        return Err(bad_request(error));
    }
    // The id is the primary key, and `admin_user_ids` relies on it.
    if data.contains_key("id") {
        return Err(bad_request(ADMIN_ERROR_CODES.USER_ID_CANNOT_BE_UPDATED));
    }
    let has_any = |data: &Map<String, Value>, fields: &[&str]| {
        fields.iter().any(|field| data.contains_key(*field))
    };

    if let Some(role) = data.get("role") {
        let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE;
        authorize(options, &ctx, ("user", "set-role"), error)?;
        let role = parse_roles(options, role)?;
        data.insert("role".into(), role.into());
    }

    let is_banned = data.get("banned") == Some(&json!(true));
    if has_any(&data, &BAN_FIELDS) {
        let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_BAN_USERS;
        authorize(options, &ctx, ("user", "ban"), error)?;
        if is_banned && id == session.user.id {
            return Err(bad_request(ADMIN_ERROR_CODES.YOU_CANNOT_BAN_YOURSELF));
        }
    }

    if has_any(&data, &["email", "emailVerified"]) {
        let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL;
        authorize(options, &ctx, ("user", "set-email"), error)?;
        if let Some(email) = data.get("email") {
            let email = email.as_str().unwrap_or_default().to_lowercase();
            if !is_valid_email(&email) {
                return Err(bad_request(BASE_ERROR_CODES.INVALID_EMAIL));
            }
            let existing = internal(&ctx)?.find_user_by_email(&email, false).await?;
            if existing.is_some_and(|existing| existing.user.id != id) {
                let error = ADMIN_ERROR_CODES.USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL;
                return Err(bad_request(error));
            }
            data.insert("email".into(), email.into());
        }
    }

    // Users can sign in with their phone number.
    if has_any(&data, &["phoneNumber", "phoneNumberVerified"]) {
        let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER;
        authorize(options, &ctx, ("user", "set-phone"), error)?;
    }

    require_user(&ctx, id).await?;
    let adapter = internal(&ctx)?;
    let user = adapter
        .update_user(id, from_json(Value::Object(data)))
        .await?;
    if is_banned {
        adapter.delete_user_sessions(id).await?;
    }
    user_json(&ctx, &user)
}

fn list_users(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::get("/admin/list-users")
        .operation("listUsers")
        .describe("List users")
        .with(admin_middleware())
        .input(Input::new().query(object([
            optional("searchValue", Type::String),
            optional("searchField", Type::Enum(&["email", "name"])),
            optional(
                "searchOperator",
                Type::Enum(&["contains", "starts_with", "ends_with"]),
            ),
            optional("limit", Type::number_like()),
            optional("offset", Type::number_like()),
            optional("sortBy", Type::String),
            optional("sortDirection", Type::Enum(&["asc", "desc"])),
            optional("filterField", Type::String),
            optional("filterValue", Type::filter_value()),
            optional("filterOperator", Type::Enum(WHERE_OPERATORS)),
        ])))
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_LIST_USERS;
                authorize(&options, &ctx, ("user", "list"), error)?;
                // For example, the client may ask for a field that does not exist.
                let found = find_users(&ctx).await;
                Ok(found.unwrap_or_else(|_| json!({ "users": [], "total": 0 })))
            }
        })
}

async fn find_users(ctx: &Ctx) -> Result<Value> {
    let mut where_clause = Vec::new();
    if let Some(value) = query_str(ctx, "searchValue") {
        let field = query_str(ctx, "searchField").unwrap_or("email");
        let operator = query_operator(ctx, "searchOperator", Operator::Contains)?;
        where_clause.push(Where::new(field, operator, value));
    }
    if let Some(value) = ctx.query.get("filterValue") {
        let field = query_str(ctx, "filterField").unwrap_or("email");
        let operator = query_operator(ctx, "filterOperator", Operator::Eq)?;
        where_clause.push(Where::new(field, operator, DbValue::from(value.clone())));
    }
    let query = ListUsersQuery {
        limit: query_number(ctx, "limit"),
        offset: query_number(ctx, "offset"),
        sort_by: query_sort(ctx),
        where_clause: where_clause.clone(),
    };
    let (limit, offset) = (query.limit, query.offset);
    let adapter = internal(ctx)?;
    let users = adapter.list_users(query).await?;
    let total = adapter.count_total_users(where_clause).await?;
    let users: Result<Vec<_>> = users.iter().map(|user| user_json(ctx, user)).collect();
    let mut found = json!({ "users": users?, "total": total });
    if let Some(limit) = limit {
        found["limit"] = limit.into();
    }
    if let Some(offset) = offset {
        found["offset"] = offset.into();
    }
    Ok(found)
}

fn list_user_sessions(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/list-user-sessions")
        .operation("adminListUserSessions")
        .describe("List user sessions")
        .with(admin_middleware())
        .input(user_id_body())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS;
                authorize(&options, &ctx, ("session", "list"), error)?;
                let id = required_str(&ctx, "userId");
                let sessions = internal(&ctx)?.list_sessions(id, false).await?;
                let sessions = sessions
                    .iter()
                    .map(|session| parse_session_output(&ctx.context.options, session));
                let sessions: Vec<_> = sessions.collect::<Result<_>>()?;
                Ok(json!({ "sessions": sessions }))
            }
        })
}

fn unban_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/unban-user")
        .operation("unbanUser")
        .describe("Unban a user")
        .input(user_id_body())
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_BAN_USERS;
                authorize(&options, &ctx, ("user", "ban"), error)?;
                let id = required_str(&ctx, "userId");
                require_user(&ctx, id).await?;
                let changes = record! {
                    "banned" => false,
                    "banExpires" => DbValue::Null,
                    "banReason" => DbValue::Null,
                    "updatedAt" => now(),
                };
                let user = internal(&ctx)?.update_user(id, changes).await?;
                Ok(json!({ "user": user_json(&ctx, &user)? }))
            }
        })
}

fn ban_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/ban-user")
        .operation("banUser")
        .describe("Ban a user")
        .input(Input::new().body(object([
            required("userId", Type::Text),
            optional("banReason", Type::String),
            optional("banExpiresIn", Type::Number),
        ])))
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_BAN_USERS;
                let session = authorize(&options, &ctx, ("user", "ban"), error)?;
                let id = required_str(&ctx, "userId");
                require_user(&ctx, id).await?;
                if id == session.user.id {
                    return Err(bad_request(ADMIN_ERROR_CODES.YOU_CANNOT_BAN_YOURSELF));
                }
                let default_reason = options.default_ban_reason.as_deref();
                let default_reason = default_reason.filter(|reason| !reason.is_empty());
                let reason = body_str(&ctx, "banReason").or(default_reason);
                let duration = ctx.body.get("banExpiresIn").and_then(Value::as_f64);
                let duration = duration.map(|seconds| seconds as i64);
                let duration = duration
                    .filter(|seconds| *seconds != 0)
                    .or(options.default_ban_expires_in)
                    .filter(|seconds| *seconds != 0);
                let changes = record! {
                    "banned" => true,
                    "banReason" => reason.unwrap_or("No reason"),
                    // Null replaces the end of an earlier temporary ban.
                    "banExpires" => duration.map(in_seconds),
                    "updatedAt" => now(),
                };
                let adapter = internal(&ctx)?;
                let user = adapter.update_user(id, changes).await?;
                adapter.delete_user_sessions(id).await?;
                Ok(json!({ "user": user_json(&ctx, &user)? }))
            }
        })
}

fn impersonate_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/impersonate-user")
        .operation("impersonateUser")
        .describe("Impersonate a user")
        .input(user_id_body())
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move { impersonate(&options, ctx).await }
        })
}

async fn impersonate(options: &AdminOptions, ctx: Ctx) -> Result<Value> {
    let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS;
    let current = authorize(options, &ctx, ("user", "impersonate"), error)?;
    let target = require_user(&ctx, required_str(&ctx, "userId")).await?;
    let mut roles = role_of(&target)
        .unwrap_or_else(|| options.default_role())
        .split(',');
    let is_admin =
        roles.any(|role| options.is_admin_role(role)) || options.is_admin_user_id(&target.id);
    if is_admin && !options.allow_impersonating_admins {
        let error = ADMIN_ERROR_CODES.YOU_CANNOT_IMPERSONATE_ADMINS;
        authorize(options, &ctx, ("user", "impersonate-admins"), error)?;
    }

    let duration = options.impersonation_session_duration;
    let duration = duration.filter(|seconds| *seconds != 0).unwrap_or(60 * 60);
    let session = CreateSessionOptions {
        dont_remember_me: true,
        overrides: Some(record! {
            "impersonatedBy" => current.user.id.as_str(),
            "expiresAt" => in_seconds(duration),
        }),
        override_all: true,
        ..Default::default()
    };
    let session = internal(&ctx)?.create_session(&target.id, session).await?;

    // Keeps the session of the admin, to return to it later.
    delete_session_cookie(&ctx, false)?;
    let cookies = &ctx.context.auth_cookies;
    let dont_remember = get_signed_cookie(&ctx, &cookies.dont_remember_token.name);
    let admin_cookie = BetterAuthCookie {
        name: admin_session_cookie(&ctx)?.name,
        attributes: cookies.session_token.attributes.clone(),
    };
    let saved = format!(
        "{}:{}",
        current.session.token,
        dont_remember.unwrap_or_default()
    );
    set_signed_cookie(&ctx, &admin_cookie, &saved)?;
    let session_json = parse_session_output(&ctx.context.options, &session)?;
    let user_json = user_json(&ctx, &target)?;
    let signed_in = SessionWithUser {
        session,
        user: target,
    };
    set_session_cookie(&ctx, signed_in, Some(true)).await?;
    Ok(json!({ "session": session_json, "user": user_json }))
}

fn stop_impersonating() -> EndpointDef {
    Route::post("/admin/stop-impersonating")
        .input(Input::new().headers())
        .handle(|ctx| async move {
            let failed = |message| fail_with(StatusCode::INTERNAL_SERVER_ERROR, message);
            // A cached session may be revoked, and must not bring back the admin.
            let session = get_authoritative_session_from_ctx(&ctx).await;
            let session = session.ok_or_else(|| fail_status(StatusCode::UNAUTHORIZED))?;
            let Some(admin_id) = session_field(&session.session, "impersonatedBy") else {
                let message = "You are not impersonating anyone";
                return Err(fail_with(StatusCode::BAD_REQUEST, message));
            };
            let adapter = internal(&ctx)?;
            let admin = adapter.find_user_by_id(admin_id).await?;
            let admin = admin.ok_or_else(|| failed("Failed to find user"))?;
            let no_session = || failed("Failed to find admin session");
            let cookie = admin_session_cookie(&ctx)?;
            let saved = get_signed_cookie(&ctx, &cookie.name).filter(|saved| !saved.is_empty());
            let saved = saved.ok_or_else(no_session)?;
            let mut parts = saved.split(':');
            let token = parts.next().unwrap_or_default();
            let dont_remember = parts.next().is_some_and(|value| !value.is_empty());
            let restored = adapter.find_session(token).await?;
            let restored = restored
                .filter(|found| found.session.user_id == admin.id)
                .ok_or_else(no_session)?;
            if restored.session.expires_at < Utc::now() {
                adapter.delete_session(token).await?;
                return Err(no_session());
            }
            adapter.delete_session(&session.session.token).await?;
            let options = &ctx.context.options;
            let result = json!({
                "session": parse_session_output(options, &restored.session)?,
                "user": parse_user_output(options, &restored.user)?,
            });
            set_session_cookie(&ctx, restored, Some(dont_remember)).await?;
            expire_cookie(&ctx, &cookie)?;
            Ok(result)
        })
}

fn revoke_user_session(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/revoke-user-session")
        .operation("revokeUserSession")
        .describe("Revoke a user session")
        .input(Input::new().body(object([required("sessionToken", Type::String)])))
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS;
                authorize(&options, &ctx, ("session", "revoke"), error)?;
                let token = required_str(&ctx, "sessionToken");
                let adapter = internal(&ctx)?;
                adapter.delete_session(token).await?;
                let remaining = adapter.find_session(token).await?;
                Ok(json!({ "success": remaining.is_none() }))
            }
        })
}

fn revoke_user_sessions(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/revoke-user-sessions")
        .operation("revokeUserSessions")
        .describe("Revoke all user sessions")
        .input(user_id_body())
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS;
                authorize(&options, &ctx, ("session", "revoke"), error)?;
                let id = required_str(&ctx, "userId");
                internal(&ctx)?.delete_user_sessions(id).await?;
                Ok(json!({ "success": true }))
            }
        })
}

fn remove_user(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/remove-user")
        .operation("removeUser")
        .describe("Delete a user and all their sessions and accounts. Cannot be undone.")
        .input(user_id_body())
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS;
                let session = authorize(&options, &ctx, ("user", "delete"), error)?;
                let id = required_str(&ctx, "userId");
                if id == session.user.id {
                    return Err(bad_request(ADMIN_ERROR_CODES.YOU_CANNOT_REMOVE_YOURSELF));
                }
                require_user(&ctx, id).await?;
                let adapter = internal(&ctx)?;
                adapter.delete_user(id).await?;
                // A hook may have kept the user.
                if adapter.find_user_by_id(id).await?.is_some() {
                    return Err(bad_request(BASE_ERROR_CODES.FAILED_TO_DELETE_USER));
                }
                adapter.delete_user_sessions(id).await?;
                Ok(json!({ "success": true }))
            }
        })
}

fn set_user_password(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    Route::post("/admin/set-user-password")
        .operation("setUserPassword")
        .describe("Set a user's password")
        .input(Input::new().body(object([
            required(
                "newPassword",
                Type::NonEmpty(Some("newPassword cannot be empty")),
            ),
            required("userId", Type::NonEmptyText("userId cannot be empty")),
        ])))
        .with(admin_middleware())
        .handle(move |ctx| {
            let options = options.clone();
            async move {
                let error = ADMIN_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD;
                authorize(&options, &ctx, ("user", "set-password"), error)?;
                let password = required_str(&ctx, "newPassword");
                let id = required_str(&ctx, "userId");
                assert_password_not_too_short(&ctx, password)?;
                assert_password_not_too_long(&ctx, password)?;
                let user = require_user(&ctx, id).await?;
                let password = hash_password(&ctx.context, password).await?;
                let adapter = internal(&ctx)?;
                if adapter.find_credential_account(id).await?.is_some() {
                    adapter.update_password(id, &password).await?;
                } else {
                    let account = record! {
                        "userId" => id,
                        "providerId" => "credential",
                        "accountId" => user.id,
                        "password" => password,
                    };
                    adapter.create_account(account).await?;
                }
                Ok(json!({ "status": true }))
            }
        })
}

fn user_has_permission(options: &Arc<AdminOptions>) -> EndpointDef {
    let options = options.clone();
    let permissions = |name| object([required(name, Type::permissions())]);
    Route::post("/admin/has-permission")
        .describe("Check if the user has permission")
        .input(Input::new().body(Type::All(vec![
            object([
                optional("userId", Type::Text),
                optional("role", Type::String),
            ]),
            Type::OneOf(vec![permissions("permission"), permissions("permissions")]),
        ])))
        .handle(move |ctx| {
            let options = options.clone();
            async move { check_permission(&options, ctx).await }
        })
}

async fn check_permission(options: &AdminOptions, ctx: Ctx) -> Result<Value> {
    let rejected = |message| fail_with(StatusCode::BAD_REQUEST, message);
    let permissions = permissions_in(&ctx)?
        .ok_or_else(|| rejected("invalid permission check. no permission(s) were passed."))?;
    let session = get_authoritative_session_from_ctx(&ctx).await;
    if session.is_none() && is_from_client(&ctx).await {
        return Err(unauthorized());
    }
    let id = body_str(&ctx, "userId");
    let role = body_str(&ctx, "role");
    let is_allowed = match (session, role, id) {
        (Some(session), ..) => {
            let user = &session.user;
            has_permission(options, &user.id, role_of(user), &permissions)
        }
        (None, Some(role), id) => {
            has_permission(options, id.unwrap_or_default(), Some(role), &permissions)
        }
        (None, None, Some(id)) => {
            let user = internal(&ctx)?.find_user_by_id(id).await?;
            let user = user.ok_or_else(|| rejected("user not found"))?;
            has_permission(options, &user.id, role_of(&user), &permissions)
        }
        (None, None, None) => return Err(rejected("user id or role is required")),
    };
    Ok(json!({ "error": null, "success": is_allowed }))
}
