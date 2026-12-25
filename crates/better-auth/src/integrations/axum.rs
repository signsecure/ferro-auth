//! Serving an instance with Axum.
//!
//! ```
//! use axum::{Router, routing::get};
//! use better_auth::integrations::axum::{AuthSession, better_auth_router};
//! use better_auth::{BetterAuthOptions, better_auth};
//!
//! async fn greet(AuthSession(session): AuthSession) -> String {
//!     format!("Hello {}", session.user.name)
//! }
//!
//! let auth = better_auth(BetterAuthOptions {
//!     secret: Some("a-random-secret-of-at-least-32-characters".into()),
//!     ..Default::default()
//! });
//! let app: Router = Router::new()
//!     .route("/hello", get(greet))
//!     .with_state(auth.clone())
//!     .merge(better_auth_router(auth));
//! ```
//!
//! # The address of clients
//!
//! Rate limits count requests per client address. Headers such as
//! `X-Forwarded-For` tell it, but anyone can send them. Serve the app with
//! [`into_make_service_with_connect_info`], so that the instance knows who
//! opened the connection:
//!
//! ```no_run
//! # async fn run(app: axum::Router) -> std::io::Result<()> {
//! use std::net::SocketAddr;
//!
//! let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
//! let app = app.into_make_service_with_connect_info::<SocketAddr>();
//! axum::serve(listener, app).await
//! # }
//! ```
//!
//! It then believes the headers only if they come from one of the
//! [`trusted_proxies`], and counts by the address of the connection otherwise.
//! Behind a reverse proxy, list its address there, or all clients share one
//! limit.
//!
//! [`into_make_service_with_connect_info`]: axum::Router::into_make_service_with_connect_info
//! [`trusted_proxies`]: better_auth_core::types::IpAddressOptions::trusted_proxies

use std::convert::Infallible;
use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{
    ConnectInfo, FromRef, FromRequestParts, OptionalFromRequestParts, OriginalUri, State,
};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use better_auth_core::error::{ApiError, Error};
use better_auth_core::types::{AuthResponse, SessionWithUser};
use http::request::Parts;
use http::{HeaderMap, Method, Request, StatusCode};
use serde_json::Value;

use crate::BetterAuth;
use crate::api::{ApiInput, PeerAddr, error_to_response};

/// Turns a response of an instance into one of Axum.
pub fn into_response(response: AuthResponse) -> Response {
    response.map(Body::from)
}

/// Who opened the connection, if the server tells it. A layer may have set the
/// address already, such as one that reads it from the PROXY protocol.
struct Peer(Option<PeerAddr>);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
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

async fn serve(
    State(auth): State<BetterAuth>,
    OriginalUri(uri): OriginalUri,
    Peer(peer): Peer,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let mut request = Request::new(body);
    if let Some(peer) = peer {
        request.extensions_mut().insert(peer);
    }
    *request.method_mut() = method;
    *request.headers_mut() = headers;
    // Without the prefix that `Router::nest` removes, the instance would not
    // recognize its base path.
    *request.uri_mut() = uri;
    into_response(auth.handler(request).await)
}

/// A router that passes every request on to `auth`.
///
/// Merge it to serve the instance at its own base path, `/api/auth` by default,
/// next to other routes. It can also be nested at the base path. Requests to
/// other paths get the status 404.
///
/// See the [module](self) for how it tells the address of clients.
pub fn better_auth_router(auth: BetterAuth) -> Router {
    Router::new()
        .route("/", any(serve))
        .route("/{*path}", any(serve))
        .with_state(auth)
}

/// Why a handler with [`AuthSession`] did not run.
#[derive(Debug, Clone)]
pub struct SessionRejection(Error);

impl SessionRejection {
    /// The error, which is an API error with status 401 when there is no
    /// session.
    pub fn error(&self) -> &Error {
        &self.0
    }
}

impl std::fmt::Display for SessionRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for SessionRejection {}

impl IntoResponse for SessionRejection {
    fn into_response(self) -> Response {
        match self.0.as_api_error() {
            Some(error) => into_response(error_to_response(error, None)),
            // Details of other failures do not concern the client.
            None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

fn read_session(mut found: Value) -> better_auth_core::Result<Option<SessionWithUser>> {
    if found.is_null() {
        return Ok(None);
    }
    Ok(Some(SessionWithUser {
        session: serde_json::from_value(found["session"].take())?,
        user: serde_json::from_value(found["user"].take())?,
    }))
}

async fn session_of(
    parts: &Parts,
    auth: &BetterAuth,
) -> Result<Option<SessionWithUser>, SessionRejection> {
    // The response of the handler does not carry new cookies, so this must not
    // extend the session.
    let input = ApiInput::new()
        .headers(parts.headers.clone())
        .query("disableRefresh", true);
    let output = Box::pin(auth.api().call("getSession", input)).await;
    output
        .and_then(|output| read_session(output.into_json()))
        .map_err(SessionRejection)
}

/// The session of a request. Requests without one are answered with status 401.
///
/// The state of the router must be a [`BetterAuth`], or contain one that
/// [`FromRef`] finds. Looking up the session does not extend it. Clients do so
/// when they call `/get-session`.
#[derive(Debug, Clone)]
pub struct AuthSession(pub SessionWithUser);

impl<S> FromRequestParts<S> for AuthSession
where
    BetterAuth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = SessionRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = session_of(parts, &BetterAuth::from_ref(state)).await?;
        session.map(Self).ok_or_else(|| {
            let body = serde_json::json!({ "code": "UNAUTHORIZED", "message": "Unauthorized" });
            let error = ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body));
            SessionRejection(error.into())
        })
    }
}

impl<S> OptionalFromRequestParts<S> for AuthSession
where
    BetterAuth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = SessionRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        let session = session_of(parts, &BetterAuth::from_ref(state)).await?;
        Ok(session.map(Self))
    }
}

/// The session of a request, or none. See [`AuthSession`] for its state.
#[derive(Debug, Clone)]
pub struct MaybeAuthSession(pub Option<SessionWithUser>);

impl<S> FromRequestParts<S> for MaybeAuthSession
where
    BetterAuth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = SessionRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        session_of(parts, &BetterAuth::from_ref(state))
            .await
            .map(Self)
    }
}
