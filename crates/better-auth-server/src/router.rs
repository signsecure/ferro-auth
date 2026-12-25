//! Axum HTTP router wiring Better Auth, well-known discovery aliases, `/mcp`
//! protected resource handling, and conditional test-mode `/__test/*` routes.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, FromRequestParts, OriginalUri, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{any, get, post};
use better_auth::api::PeerAddr;
use better_auth::integrations::axum::into_response;
use better_auth_core::record;
use better_auth_core::types::AuthRequest;
use http::request::Parts;
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::auth_factory::{RuntimeInstance, build_runtime_instance};
use crate::config::ServerConfig;
use crate::outbox::Outbox;

/// Shared Axum application state supporting atomic test-mode database resets.
#[derive(Clone)]
pub struct AppState {
    /// Effective server configuration (with resolved `base_url`).
    pub config: Arc<ServerConfig>,
    /// Resolved base URL without trailing slash (e.g. `http://127.0.0.1:3000`).
    pub base_url: Arc<String>,
    /// Shared outbox capturing outbound emails, OTPs, magic links, and invitations.
    pub outbox: Outbox,
    /// Live runtime instance (swapped atomically by `POST /__test/reset`).
    pub runtime: Arc<RwLock<Arc<RuntimeInstance>>>,
}

impl AppState {
    /// Returns a snapshot handle to the active [`RuntimeInstance`].
    pub async fn current_runtime(&self) -> Arc<RuntimeInstance> {
        self.runtime.read().await.clone()
    }
}

/// Optional peer address extractor compatible with both `ConnectInfo<SocketAddr>` and in-process `oneshot`.
struct MaybePeer(Option<PeerAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybePeer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(peer) = parts.extensions.get::<PeerAddr>() {
            return Ok(Self(Some(*peer)));
        }
        let connection = ConnectInfo::<SocketAddr>::from_request_parts(parts, state).await;
        let address = connection.ok().map(|ConnectInfo(address)| address.ip());
        Ok(Self(address.map(PeerAddr)))
    }
}

fn build_auth_request(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    peer: Option<PeerAddr>,
) -> AuthRequest {
    let mut req = Request::new(body);
    if let Some(peer) = peer {
        req.extensions_mut().insert(peer);
    }
    *req.method_mut() = method;
    *req.headers_mut() = headers;
    *req.uri_mut() = uri;
    req
}

fn rewrite_uri_path(original: &Uri, new_path: &str) -> Uri {
    let path_and_query = match original.query() {
        Some(query) => format!("{new_path}?{query}"),
        None => new_path.to_owned(),
    };
    path_and_query
        .parse::<Uri>()
        .unwrap_or_else(|_| original.clone())
}

/// Dispatches requests to Better Auth (`/api/auth` and `/api/auth/{*path}`).
async fn handle_better_auth(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    // Allow `/api/auth/.well-known/oauth-protected-resource` as an alias for the
    // MCP protected-resource metadata document served at `/.well-known/oauth-protected-resource`.
    let effective_uri = if uri.path() == "/api/auth/.well-known/oauth-protected-resource" {
        rewrite_uri_path(&uri, "/.well-known/oauth-protected-resource")
    } else {
        uri
    };
    let runtime = state.current_runtime().await;
    let req = build_auth_request(method, effective_uri, headers, body, peer);
    let resp = Box::pin(runtime.auth.handler(req)).await;
    into_response(resp)
}

/// Forwards `GET /.well-known/openid-configuration` to `/api/auth/.well-known/openid-configuration`.
async fn handle_well_known_openid(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let rewritten = rewrite_uri_path(&uri, "/api/auth/.well-known/openid-configuration");
    let runtime = state.current_runtime().await;
    let req = build_auth_request(method, rewritten, headers, body, peer);
    let resp = Box::pin(runtime.auth.handler(req)).await;
    into_response(resp)
}

/// Forwards `GET /.well-known/oauth-authorization-server` to `/api/auth/.well-known/oauth-authorization-server`.
async fn handle_well_known_oauth_server(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let rewritten = rewrite_uri_path(&uri, "/api/auth/.well-known/oauth-authorization-server");
    let runtime = state.current_runtime().await;
    let req = build_auth_request(method, rewritten, headers, body, peer);
    let resp = Box::pin(runtime.auth.handler(req)).await;
    into_response(resp)
}

/// Serves `GET /.well-known/oauth-protected-resource` (and `/mcp` path suffix) via the MCP plugin.
async fn handle_well_known_protected_resource(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let runtime = state.current_runtime().await;
    let req = build_auth_request(method, uri, headers, body, peer);
    let resp = Box::pin(runtime.auth.handler(req)).await;
    into_response(resp)
}

/// Protected MCP resource endpoint (`/mcp`) guarded by `better-auth-mcp::require_mcp_auth`.
async fn handle_mcp(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    MaybePeer(peer): MaybePeer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let runtime = state.current_runtime().await;
    let req = build_auth_request(method, uri, headers, body, peer);
    match Box::pin((runtime.mcp_handler)(req)).await {
        Ok(resp) => into_response(resp),
        Err(err) => {
            tracing::error!("MCP protected resource error: {err}");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "error": "internal_server_error" }).to_string(),
                ))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

// =========================================================================
// Test-mode endpoints (mounted ONLY when BETTER_AUTH_TEST_MODE is enabled)
// =========================================================================

async fn handle_test_health(State(state): State<AppState>) -> Json<Value> {
    let runtime = state.current_runtime().await;
    Json(json!({
        "ok": true,
        "baseUrl": state.base_url.as_str(),
        "plugins": runtime.plugin_ids,
    }))
}

async fn handle_test_outbox_get(State(state): State<AppState>) -> Json<Value> {
    let messages = state.outbox.list();
    Json(json!({ "messages": messages }))
}

async fn handle_test_outbox_delete(State(state): State<AppState>) -> Json<Value> {
    state.outbox.clear();
    Json(json!({ "ok": true }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromoteAdminRequest {
    email: Option<String>,
    user_id: Option<String>,
}

async fn handle_test_promote_admin(
    State(state): State<AppState>,
    Json(payload): Json<PromoteAdminRequest>,
) -> (StatusCode, Json<Value>) {
    let runtime = state.current_runtime().await;
    let ctx = match Box::pin(runtime.auth.context()).await {
        Ok(ctx) => ctx,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": err.to_string() })),
            );
        }
    };
    let adapter = match ctx.require_internal_adapter() {
        Ok(adapter) => adapter,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": err.to_string() })),
            );
        }
    };

    let user = if let Some(user_id) = payload.user_id.as_deref().filter(|s| !s.is_empty()) {
        match adapter.find_user_by_id(user_id).await {
            Ok(user) => user,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": err.to_string() })),
                );
            }
        }
    } else if let Some(email) = payload.email.as_deref().filter(|s| !s.is_empty()) {
        match adapter.find_user_by_email(email, false).await {
            Ok(found) => found.map(|u| u.user),
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": err.to_string() })),
                );
            }
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "email or userId is required" })),
        );
    };

    let Some(user) = user else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "user not found" })),
        );
    };

    if let Err(err) = adapter
        .update_user(&user.id, record! { "role" => "admin" })
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err.to_string() })),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "userId": user.id,
            "role": "admin",
        })),
    )
}

async fn handle_test_verify_api_key(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let runtime = state.current_runtime().await;
    match Box::pin(runtime.auth.api().call(
        "verifyApiKey",
        better_auth::api::ApiInput::new().body(payload),
    ))
    .await
    {
        Ok(output) => (StatusCode::OK, Json(output.into_json())),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "valid": false, "error": err.to_string() })),
        ),
    }
}

async fn handle_test_reset(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    state.outbox.clear();
    // Always rebuild a fresh in-memory migrated SQLite instance on reset so state is 100% isolated.
    match Box::pin(build_runtime_instance(
        &state.config,
        &state.base_url,
        &state.outbox,
        true,
    ))
    .await
    {
        Ok(fresh) => {
            let mut guard = state.runtime.write().await;
            *guard = Arc::new(fresh);
            (StatusCode::OK, Json(json!({ "ok": true })))
        }
        Err(err) => {
            tracing::error!("Failed to reset test server instance: {err:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": err.to_string() })),
            )
        }
    }
}

/// Builds the complete Axum [`Router`] for `state`.
///
/// When `state.config.test_mode` is `false`, `/__test/*` routes are not registered
/// and return `404 Not Found`.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/api/auth", any(handle_better_auth))
        .route("/api/auth/{*path}", any(handle_better_auth))
        .route(
            "/.well-known/openid-configuration",
            get(handle_well_known_openid),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_well_known_oauth_server),
        )
        .route(
            "/.well-known/oauth-authorization-server/{*path}",
            get(handle_well_known_oauth_server),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_well_known_protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*path}",
            get(handle_well_known_protected_resource),
        )
        .route("/mcp", any(handle_mcp));

    if state.config.test_mode {
        router = router
            .route("/__test/health", get(handle_test_health))
            .route(
                "/__test/outbox",
                get(handle_test_outbox_get).delete(handle_test_outbox_delete),
            )
            .route("/__test/promote-admin", post(handle_test_promote_admin))
            .route("/__test/verify-api-key", post(handle_test_verify_api_key))
            .route("/__test/reset", post(handle_test_reset));
    }

    router.with_state(state)
}
