//! RP-initiated logout and back-channel logout.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use better_auth::cookies::{
    delete_session_cookie, get_signed_cookie, set_cookie, set_signed_cookie,
};
use better_auth_core::context::{AuthEndpointContext, current_adapter};
use better_auth_core::db::adapter::{FindOneArgs, Operator, UpdateArgs, Where};
use better_auth_core::db::schema::Session;
use better_auth_core::db::{DbRecord, DbValue, from_record};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{AuthResponse, BetterAuthCookie, EndpointResponse, SameSite};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_oauth2::{JwtVerifyOptions, decode_jwt_payload, verify_jws_with_jwk};
use better_auth_plugins_auth::jwt::SigningOverrides;
use better_auth_utils::fetch_metadata::{is_browser_fetch_request, sec_fetch_mode};
use better_auth_utils::redirect_uri::INSECURE_REDIRECT_URI_MESSAGE;
use bytes::Bytes;
use chrono::Utc;
use futures::future::{join, join_all};
use http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, PRAGMA, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::authorize::{get_accepted_issuers, handle_redirect};
use crate::error::oauth_error;
use crate::fetch::{HttpFetch, check_public_url};
use crate::types::{
    Claims, Client, ClientMetadataResourceFetch, FetchFailure, Provider, ResourceFetchRequest,
    SharedContext,
};
use crate::utils::jwks::{get_jwt_plugin, get_token_issuer, verify_own_jwt};
use crate::utils::{
    body_fields, decrypt_stored_client_secret, find_all, get_auth_endpoint_url, get_client, header,
    is_redirect_uri_transport_allowed, now_seconds, resolve_subject_identifier,
};

const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const LOGOUT_TOKEN_TYP: &str = "logout+jwt";
const LOGOUT_TOKEN_LIFETIME_SECONDS: i64 = 120;
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIRMATION_TTL_SECONDS: i64 = 5 * 60;
const CONFIRMATION_COOKIE_SUFFIX: &str = ".oauth_logout_confirmation";
const NOT_REGISTERED: &str = "The requested post-logout redirect was not registered.";

const PAGE_POLICY: &str =
    "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
/// Has no `form-action`, which would also block the redirect to the client.
const CONFIRMATION_PAGE_POLICY: &str =
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// A client to tell about the end of a session.
struct LogoutTarget {
    client: Client,
    subject: String,
}

/// What the end of a session changes. It has to be read before the session is
/// deleted, since that also deletes the references to it.
pub(crate) struct BackchannelLogoutPlan {
    access_token_ids: Vec<DbValue>,
    refresh_token_ids: Vec<DbValue>,
    session_id: String,
    targets: Vec<LogoutTarget>,
}

fn is_revoked(token: &DbRecord) -> bool {
    !matches!(token.get("revoked"), None | Some(DbValue::Null))
}

fn has_offline_access(token: &DbRecord) -> bool {
    let scopes = token.get("scopes").cloned().map(Value::from);
    scopes
        .as_ref()
        .and_then(Value::as_array)
        .is_some_and(|scopes| scopes.iter().any(|scope| scope == "offline_access"))
}

fn ids<'a>(tokens: impl Iterator<Item = &'a DbRecord>) -> Vec<DbValue> {
    tokens
        .filter_map(|token| token.get("id").cloned())
        .collect()
}

/// Finds the tokens and clients of a session. Never fails the logout: a
/// failure is logged and there is no plan.
pub(crate) async fn prepare_backchannel_logout_plan(
    ctx: &AuthEndpointContext,
    provider: &Provider,
    session_id: &str,
    user_id: &str,
) -> Option<BackchannelLogoutPlan> {
    if user_id.is_empty() {
        return None;
    }
    match plan_backchannel_logout(ctx, provider, session_id, user_id).await {
        Ok(plan) => plan,
        Err(error) => {
            ctx.context
                .logger
                .error("back-channel logout planning failed", &[error.into()]);
            None
        }
    }
}

async fn plan_backchannel_logout(
    ctx: &AuthEndpointContext,
    provider: &Provider,
    session_id: &str,
    user_id: &str,
) -> Result<Option<BackchannelLogoutPlan>> {
    let adapter = current_adapter(&ctx.context.adapter);
    let of_session = |model: &str| {
        let filter = [Where::eq("sessionId", session_id)];
        adapter.find_many(find_all(model, filter))
    };
    let (access_tokens, refresh_tokens) = join(
        of_session("oauthAccessToken"),
        of_session("oauthRefreshToken"),
    )
    .await;
    let (access_tokens, refresh_tokens) = (access_tokens?, refresh_tokens?);
    let client_ids: BTreeSet<&str> = access_tokens
        .iter()
        .chain(&refresh_tokens)
        .filter_map(|token| token.get("clientId")?.as_str())
        .collect();
    if client_ids.is_empty() {
        return Ok(None);
    }
    let client_ids: Vec<DbValue> = client_ids.into_iter().map(DbValue::from).collect();
    let filter = [Where::new(
        "clientId",
        Operator::In,
        DbValue::Array(client_ids),
    )];
    let clients = adapter.find_many(find_all("oauthClient", filter)).await?;
    let mut targets = Vec::new();
    for client in clients {
        let client: Client = from_record(client)?;
        let has_uri = client
            .backchannel_logout_uri
            .as_ref()
            .is_some_and(|uri| !uri.is_empty());
        if provider.disable_jwt_plugin || !has_uri || client.is_disabled() {
            continue;
        }
        match resolve_subject_identifier(user_id, &client, provider) {
            Ok(subject) => targets.push(LogoutTarget { client, subject }),
            Err(error) => ctx.context.logger.warn(
                &format!(
                    "back-channel logout: unable to resolve subject for client {}",
                    client.client_id
                ),
                &[error.into()],
            ),
        }
    }
    Ok(Some(BackchannelLogoutPlan {
        access_token_ids: ids(access_tokens.iter().filter(|token| !is_revoked(token))),
        refresh_token_ids: ids(refresh_tokens
            .iter()
            .filter(|token| !is_revoked(token) && !has_offline_access(token))),
        session_id: session_id.to_owned(),
        targets,
    }))
}

/// Revokes the tokens of an ended session and tells its clients.
pub(crate) async fn apply_backchannel_logout_plan(
    ctx: &SharedContext,
    provider: &Provider,
    plan: BackchannelLogoutPlan,
) -> Result<()> {
    let adapter = current_adapter(&ctx.context.adapter);
    let revoked_at = Utc::now();
    let revoke = async |model: &str, ids: &[DbValue]| -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let filter = [Where::new("id", Operator::In, DbValue::Array(ids.to_vec()))];
        adapter
            .update_many(UpdateArgs::new(
                model,
                filter,
                record! { "revoked" => revoked_at },
            ))
            .await?;
        Ok(())
    };
    let (access, refresh) = join(
        revoke("oauthAccessToken", &plan.access_token_ids),
        revoke("oauthRefreshToken", &plan.refresh_token_ids),
    )
    .await;
    for error in [access.err(), refresh.err()].into_iter().flatten() {
        ctx.context.logger.error(
            "back-channel logout: token revocation update failed",
            &[error.into()],
        );
    }
    if !plan.targets.is_empty() {
        deliver_logout_tokens(ctx, provider, &plan).await?;
    }
    Ok(())
}

/// Checks the address again, since a stored one may never have been checked.
fn get_delivery_url(uri: Option<&str>, allows_loopback: bool) -> Result<Url> {
    let url = Url::parse(uri.unwrap_or_default()).map_err(Error::other)?;
    check_public_url(&url, allows_loopback).map_err(Error::msg)?;
    if url.fragment().is_some() {
        return Err(Error::msg("the URL must not contain a fragment"));
    }
    Ok(url)
}

async fn deliver_logout_tokens(
    ctx: &SharedContext,
    provider: &Provider,
    plan: &BackchannelLogoutPlan,
) -> Result<()> {
    let plugin = get_jwt_plugin(&ctx.context)?;
    let issuer = get_token_issuer(&ctx.context, provider)?;
    let iat = now_seconds();
    // Resolved once, so that parallel deliveries do not each create a key.
    let signing_key_id = match plugin.sign {
        Some(_) => None,
        None => {
            let key = plugin
                .resolve_signing_key(ctx, &SigningOverrides::default())
                .await?;
            key.get("id").and_then(DbValue::as_str).map(str::to_owned)
        }
    };
    let sender: Arc<dyn ClientMetadataResourceFetch> = match &provider.fetch {
        Some(fetch) => fetch.clone(),
        None => Arc::new(HttpFetch::new()),
    };
    let deliver = async |target: &LogoutTarget| -> Result<u16> {
        let url = get_delivery_url(
            target.client.backchannel_logout_uri.as_deref(),
            sender.allows_insecure_loopback(),
        )?;
        let jti = generate_random_string(32, Alphabet::Alphanumeric).map_err(Error::other)?;
        let payload = json!({
            "iss": issuer,
            "aud": target.client.client_id,
            "sub": target.subject,
            "sid": plan.session_id,
            "iat": iat,
            "exp": iat + LOGOUT_TOKEN_LIFETIME_SECONDS,
            "jti": jti,
            "events": { LOGOUT_EVENT: {} },
        });
        let overrides = SigningOverrides {
            signing_key_id: signing_key_id.clone(),
            typ: Some(LOGOUT_TOKEN_TYP.into()),
            ..SigningOverrides::default()
        };
        let token = plugin.sign_jwt(ctx, payload, overrides).await?;
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let request = ResourceFetchRequest {
            url,
            method: Method::POST,
            headers,
            body: Some(
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("logout_token", &token)
                    .finish(),
            ),
            max_bytes: 0,
        };
        let response = tokio::time::timeout(DISPATCH_TIMEOUT, sender.fetch(request))
            .await
            .unwrap_or_else(|_| Err(FetchFailure::Transient("request timed out".into())))
            .map_err(Error::other)?;
        Ok(response.status)
    };
    join_all(plan.targets.iter().map(async |target| {
        let client_id = &target.client.client_id;
        match deliver(target).await {
            Ok(200 | 204) => {}
            Ok(status) => ctx.context.logger.warn(
                &format!("back-channel logout to client {client_id} returned {status}"),
                &[],
            ),
            Err(error) => ctx.context.logger.warn(
                &format!("back-channel logout to client {client_id} failed"),
                &[error.into()],
            ),
        }
    }))
    .await;
    Ok(())
}

/// What the confirmation page remembers, in a signed cookie.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmationState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    post_logout_redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    redirect_invalid: bool,
    /// In milliseconds.
    expires_at: i64,
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            character => escaped.push(character),
        }
    }
    escaped
}

/// Whether a person sees the response.
pub(crate) fn is_browser_navigation(headers: &HeaderMap) -> bool {
    if is_browser_fetch_request(Some(headers)) {
        return false;
    }
    let accept = header(headers, "accept").unwrap_or_default();
    sec_fetch_mode(headers).as_deref() == Some("navigate")
        || accept.contains("text/html")
        || accept.contains("application/xhtml+xml")
}

fn is_navigation(ctx: &AuthEndpointContext) -> bool {
    let headers = ctx.request.as_ref().map(|request| request.headers());
    is_browser_navigation(headers.unwrap_or(&ctx.headers))
}

fn page(title: &str, body: &str, status: StatusCode, policy: &'static str) -> EndpointResponse {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body>{body}</body></html>",
        escape_html(title)
    );
    let mut response = AuthResponse::new(Bytes::from(html));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (CACHE_CONTROL, "no-store"),
        (CONTENT_SECURITY_POLICY, policy),
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (PRAGMA, "no-cache"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    EndpointResponse::Response(response)
}

fn confirmation_url(ctx: &AuthEndpointContext) -> String {
    get_auth_endpoint_url(&ctx.context, "/oauth2/end-session/confirm")
}

fn confirmation_page(ctx: &AuthEndpointContext) -> EndpointResponse {
    let action = escape_html(&confirmation_url(ctx));
    page(
        "Confirm logout",
        &format!(
            "<main><h1>Confirm logout</h1><p>Do you want to log out of this account?</p><form method=\"post\" data-oidc-logout-confirmation action=\"{action}\"><button type=\"submit\" name=\"action\" value=\"confirm\">Confirm logout</button></form></main>"
        ),
        StatusCode::OK,
        CONFIRMATION_PAGE_POLICY,
    )
}

fn success_page(note: Option<&str>) -> EndpointResponse {
    let message = match note {
        Some(note) => format!("Logged out. {}", escape_html(note)),
        None => "Logged out.".to_owned(),
    };
    page(
        "Logged out",
        &format!("<main><p data-oidc-logout-state=\"logged-out\">{message}</p></main>"),
        StatusCode::OK,
        PAGE_POLICY,
    )
}

/// Refuses a request, with a page when a person sees the response.
fn refuse(
    ctx: &AuthEndpointContext,
    status: StatusCode,
    error: &str,
    description: &str,
) -> Result<EndpointResponse> {
    if !is_navigation(ctx) {
        return Err(oauth_error(status, error, description));
    }
    Ok(page(
        "Logout error",
        &format!(
            "<main><h1>Logout error</h1><p data-oidc-logout-state=\"error\">{}</p></main>",
            escape_html(description)
        ),
        status,
        PAGE_POLICY,
    ))
}

fn confirmation_cookie(ctx: &AuthEndpointContext, max_age: i64) -> BetterAuthCookie {
    let session = &ctx.context.auth_cookies.session_token;
    let path = Url::parse(&confirmation_url(ctx)).map_or_else(
        |_| "/oauth2/end-session/confirm".to_owned(),
        |url| url.path().to_owned(),
    );
    let mut attributes = session.attributes.clone();
    attributes.http_only = Some(true);
    attributes.max_age = Some(max_age);
    attributes.path = Some(path);
    attributes.same_site = Some(SameSite::Lax);
    BetterAuthCookie {
        name: format!("{}{CONFIRMATION_COOKIE_SUFFIX}", session.name),
        attributes,
    }
}

fn read_confirmation(ctx: &AuthEndpointContext) -> Option<ConfirmationState> {
    let value = get_signed_cookie(ctx, &confirmation_cookie(ctx, 0).name)?;
    let state: ConfirmationState = serde_json::from_str(&value).ok()?;
    let is_empty = |value: &Option<String>| value.as_ref().is_some_and(String::is_empty);
    let is_malformed = is_empty(&state.session_id)
        || is_empty(&state.client_id)
        || is_empty(&state.post_logout_redirect_uri)
        || (state.post_logout_redirect_uri.is_some() && state.client_id.is_none());
    (!is_malformed).then_some(state)
}

fn clear_confirmation(ctx: &AuthEndpointContext) -> Result<()> {
    set_cookie(ctx, &confirmation_cookie(ctx, 0), "")
}

/// Logs a failure and hides it from the client.
fn server_error<'a>(
    ctx: &'a AuthEndpointContext,
    log: &'a str,
    description: &'a str,
) -> impl FnOnce(Error) -> Error + 'a {
    move |error| {
        ctx.context.logger.error(log, &[error.into()]);
        oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            description,
        )
    }
}

async fn get_browser_session(ctx: &AuthEndpointContext) -> Result<Option<Session>> {
    let name = &ctx.context.auth_cookies.session_token.name;
    let Some(token) = get_signed_cookie(ctx, name).filter(|token| !token.is_empty()) else {
        return Ok(None);
    };
    let session = ctx
        .context
        .require_internal_adapter()?
        .find_session(&token)
        .await
        .map_err(server_error(
            ctx,
            "Failed to read the current logout session",
            "Unable to read the current session",
        ))?;
    Ok(session.map(|found| found.session))
}

async fn find_hinted_session(ctx: &AuthEndpointContext, id: &str) -> Result<Option<Session>> {
    let args = FindOneArgs::new("session", [Where::eq("id", id)]);
    let session = ctx.context.adapter.find_one(args).await;
    session
        .and_then(|session| session.map(from_record).transpose())
        .map_err(server_error(
            ctx,
            "Failed to read the hinted logout session",
            "Unable to read the hinted session",
        ))
}

async fn delete_session(ctx: &AuthEndpointContext, session: &Session) -> Result<()> {
    if session.token.is_empty() {
        return Err(oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Unable to complete logout",
        ));
    }
    ctx.context
        .require_internal_adapter()?
        .delete_session(&session.token)
        .await
        .map_err(server_error(
            ctx,
            "Failed to delete the logout session",
            "Unable to complete logout",
        ))
}

async fn get_logout_client(
    ctx: &SharedContext,
    provider: &Provider,
    client_id: &str,
) -> Result<Option<Client>> {
    get_client(ctx, provider, client_id)
        .await
        .map_err(server_error(
            ctx,
            "Failed to resolve the logout client",
            "Unable to resolve the logout client",
        ))
}

fn audiences(payload: &Claims) -> Vec<&str> {
    match payload.get("aud") {
        Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
        value => value.and_then(Value::as_str).into_iter().collect(),
    }
}

fn non_empty_claim<'a>(payload: &'a Claims, name: &str) -> Option<&'a str> {
    let value = payload.get(name).and_then(Value::as_str);
    value.filter(|value| !value.is_empty())
}

/// The client a hint was issued to. The hint is not verified yet.
fn get_hint_client_id(payload: &Claims) -> Option<&str> {
    let only = match audiences(payload).as_slice() {
        [audience] => Some(*audience),
        _ => None,
    };
    non_empty_claim(payload, "aud")
        .or_else(|| non_empty_claim(payload, "azp"))
        .or(only)
}

/// Verifies an ID token. It may have expired.
async fn verify_logout_hint(
    ctx: &SharedContext,
    provider: &Provider,
    hint: &str,
    client: &Client,
) -> Option<Claims> {
    let mut options = JwtVerifyOptions {
        ignore_time_claims: true,
        ..JwtVerifyOptions::default()
    };
    let payload = if provider.disable_jwt_plugin {
        let secret = client.client_secret.as_deref()?;
        let secret = decrypt_stored_client_secret(ctx, provider, secret)
            .await
            .ok()?;
        let key = crate::token::client_secret_key(&secret).ok()?;
        // The only algorithm this server signs with a client secret.
        options.algorithms = Some(vec!["HS256".into()]);
        verify_jws_with_jwk(hint, &key, &options).ok()?.payload
    } else {
        verify_own_jwt(ctx, hint, &options).await.ok()?.payload
    };
    let issuer = payload.get("iss")?.as_str()?;
    let is_accepted = get_accepted_issuers(&ctx.context, provider)
        .iter()
        .any(|accepted| accepted == issuer)
        && audiences(&payload).contains(&client.client_id.as_str());
    non_empty_claim(&payload, "sid")?;
    non_empty_claim(&payload, "sub")?;
    is_accepted.then_some(payload)
}

/// Where a logout ends.
#[derive(Default)]
struct LogoutRedirect {
    uri: Option<String>,
    invalid: bool,
}

impl LogoutRedirect {
    const INVALID: Self = Self {
        uri: None,
        invalid: true,
    };
}

fn get_registered_redirect(
    client: &Client,
    requested: Option<&str>,
    state: Option<&str>,
) -> LogoutRedirect {
    let Some(requested) = requested.filter(|uri| !uri.is_empty()) else {
        return LogoutRedirect::default();
    };
    let is_registered = client
        .post_logout_redirect_uris
        .as_ref()
        .is_some_and(|uris| uris.iter().any(|uri| uri == requested));
    if !is_registered {
        return LogoutRedirect::INVALID;
    }
    let Some(state) = state.filter(|state| !state.is_empty()) else {
        return LogoutRedirect {
            uri: Some(requested.to_owned()),
            invalid: false,
        };
    };
    let Ok(mut url) = Url::parse(requested) else {
        return LogoutRedirect::INVALID;
    };
    let mut query = crate::utils::params::SearchParams::parse(url.query().unwrap_or_default());
    query.set("state", state);
    url.set_query(Some(&query.to_string()));
    LogoutRedirect {
        uri: Some(url.to_string()),
        invalid: false,
    }
}

/// The parameters of a logout request.
#[derive(Default)]
struct LogoutRequest {
    id_token_hint: Option<String>,
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

impl LogoutRequest {
    fn read(ctx: &AuthEndpointContext) -> Self {
        let body = body_fields(ctx);
        let get = |name: &str| {
            let from_query = || ctx.query.get(name).and_then(Value::as_str);
            let value = body.get(name).and_then(Value::as_str).or_else(from_query);
            value.map(str::to_owned)
        };
        Self {
            id_token_hint: get("id_token_hint"),
            client_id: get("client_id").filter(|id| !id.is_empty()),
            post_logout_redirect_uri: get("post_logout_redirect_uri").filter(|uri| !uri.is_empty()),
            state: get("state"),
        }
    }

    fn confirmation(&self, client: &Client) -> ConfirmationState {
        let Some(uri) = &self.post_logout_redirect_uri else {
            return ConfirmationState::default();
        };
        if get_registered_redirect(client, Some(uri), self.state.as_deref()).invalid {
            return ConfirmationState {
                redirect_invalid: true,
                ..ConfirmationState::default()
            };
        }
        ConfirmationState {
            client_id: Some(client.client_id.clone()),
            post_logout_redirect_uri: Some(uri.clone()),
            state: self.state.clone(),
            ..ConfirmationState::default()
        }
    }
}

/// Asks the user whether to log out.
fn require_confirmation(
    ctx: &AuthEndpointContext,
    session: Option<&Session>,
    confirmation: ConfirmationState,
) -> Result<EndpointResponse> {
    if !is_navigation(ctx) {
        let description = match session {
            Some(_) => "User confirmation is required to complete logout",
            None => "No active session is available for logout",
        };
        return refuse(ctx, StatusCode::BAD_REQUEST, "invalid_request", description);
    }
    let state = ConfirmationState {
        session_id: session.map(|session| session.id.clone()),
        expires_at: Utc::now().timestamp_millis() + CONFIRMATION_TTL_SECONDS * 1000,
        ..confirmation
    };
    let state = serde_json::to_string(&state).map_err(Error::other)?;
    let cookie = confirmation_cookie(ctx, CONFIRMATION_TTL_SECONDS);
    set_signed_cookie(ctx, &cookie, &state)?;
    Ok(confirmation_page(ctx))
}

/// Ends a completed logout.
fn finish(ctx: &AuthEndpointContext, redirect: &LogoutRedirect) -> Result<EndpointResponse> {
    clear_confirmation(ctx)?;
    if let Some(uri) = &redirect.uri {
        return handle_redirect(ctx, uri).map(EndpointResponse::Json);
    }
    Ok(if is_navigation(ctx) {
        success_page(redirect.invalid.then_some(NOT_REGISTERED))
    } else {
        EndpointResponse::Json(Value::Null)
    })
}

/// Refuses a client that may not start a logout.
fn check_logout_client(client: Option<&Client>) -> Result<(), (StatusCode, &'static str)> {
    match client {
        None => Err((StatusCode::BAD_REQUEST, "The logout client does not exist")),
        Some(client) if client.is_disabled() => {
            Err((StatusCode::BAD_REQUEST, "The logout client is disabled"))
        }
        Some(client) if client.enable_end_session != Some(true) => Err((
            StatusCode::UNAUTHORIZED,
            "The client is not allowed to initiate logout",
        )),
        Some(_) => Ok(()),
    }
}

/// Logs the user out at the request of a client.
pub(crate) async fn rp_initiated_logout_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<EndpointResponse> {
    let request = LogoutRequest::read(ctx);
    if let Some(uri) = &request.post_logout_redirect_uri
        && !is_redirect_uri_transport_allowed(provider, uri, false)
    {
        return refuse(
            ctx,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            INSECURE_REDIRECT_URI_MESSAGE,
        );
    }
    let session = get_browser_session(ctx).await?;
    let Some(hint) = &request.id_token_hint else {
        let mut confirmation = ConfirmationState::default();
        if let Some(client_id) = &request.client_id {
            let client = get_logout_client(ctx, provider, client_id).await?;
            if let Err((status, description)) = check_logout_client(client.as_ref()) {
                return refuse(ctx, status, "invalid_client", description);
            }
            if let Some(client) = &client {
                confirmation = request.confirmation(client);
            }
        }
        return require_confirmation(ctx, session.as_ref(), confirmation);
    };

    let client_id = match &request.client_id {
        Some(client_id) => Some(client_id.clone()),
        None => decode_jwt_payload(hint)
            .ok()
            .and_then(|payload| get_hint_client_id(&payload).map(str::to_owned)),
    };
    let client = match &client_id {
        Some(client_id) => get_logout_client(ctx, provider, client_id).await?,
        None => None,
    };
    // A person can still confirm a request with a useless hint.
    let can_confirm = session.is_some() && is_navigation(ctx);
    if client.is_none() && can_confirm {
        return require_confirmation(ctx, session.as_ref(), ConfirmationState::default());
    }
    if let Err((status, description)) = check_logout_client(client.as_ref()) {
        return refuse(ctx, status, "invalid_client", description);
    }
    let client = client.unwrap_or_default();
    let Some(payload) = verify_logout_hint(ctx, provider, hint, &client).await else {
        if can_confirm {
            let confirmation = match request.client_id {
                Some(_) => request.confirmation(&client),
                None => ConfirmationState::default(),
            };
            return require_confirmation(ctx, session.as_ref(), confirmation);
        }
        return refuse(
            ctx,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "The id_token_hint is invalid",
        );
    };
    let session_id = non_empty_claim(&payload, "sid").unwrap_or_default();
    let hinted = find_hinted_session(ctx, session_id).await?;
    let is_current = match &session {
        Some(session) if session.id != session_id => {
            // The hint is about another session than the one in this browser.
            return require_confirmation(ctx, Some(session), request.confirmation(&client));
        }
        session => session.is_some(),
    };
    let redirect = get_registered_redirect(
        &client,
        request.post_logout_redirect_uri.as_deref(),
        request.state.as_deref(),
    );
    if let Some(session) = hinted.or(session) {
        delete_session(ctx, &session).await?;
    }
    if is_current {
        delete_session_cookie(ctx, false)?;
    }
    finish(ctx, &redirect)
}

async fn get_confirmed_redirect(
    ctx: &SharedContext,
    provider: &Provider,
    state: &ConfirmationState,
) -> Result<LogoutRedirect> {
    if state.redirect_invalid {
        return Ok(LogoutRedirect::INVALID);
    }
    let (Some(client_id), Some(uri)) = (&state.client_id, &state.post_logout_redirect_uri) else {
        return Ok(LogoutRedirect::default());
    };
    if !is_redirect_uri_transport_allowed(provider, uri, false) {
        return Ok(LogoutRedirect::INVALID);
    }
    let client = get_logout_client(ctx, provider, client_id).await?;
    Ok(match client {
        Some(client) if check_logout_client(Some(&client)).is_ok() => {
            get_registered_redirect(&client, Some(uri), state.state.as_deref())
        }
        _ => LogoutRedirect::INVALID,
    })
}

/// Completes a logout the user confirmed.
pub(crate) async fn rp_initiated_logout_confirmation_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<EndpointResponse> {
    let state = read_confirmation(ctx);
    let session = get_browser_session(ctx).await?;
    let invalid = || {
        refuse(
            ctx,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The logout confirmation is invalid or expired",
        )
    };
    let Some(state) = state.filter(|state| state.expires_at > Utc::now().timestamp_millis()) else {
        return invalid();
    };
    let redirect = get_confirmed_redirect(ctx, provider, &state).await?;
    let Some(session) = session else {
        if redirect.uri.is_none() && !is_navigation(ctx) {
            clear_confirmation(ctx)?;
            return refuse(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "No active session is available for logout",
            );
        }
        return finish(ctx, &redirect);
    };
    if state.session_id.is_some_and(|id| id != session.id) {
        return invalid();
    }
    delete_session(ctx, &session).await?;
    delete_session_cookie(ctx, false)?;
    finish(ctx, &redirect)
}
