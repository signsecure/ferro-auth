//! Values that live as long as one request.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use better_auth_core::context::{RequestState, define_request_state};
use better_auth_core::error::Result;

pub use better_auth_social_providers::oauth2::{
    add_oauth_server_context, get_oauth_server_context, get_oauth_state, set_oauth_state,
};

type Tokens = Arc<Mutex<HashSet<String>>>;

/// Tokens of sessions that a plugin built without a stored session, such as
/// one authenticated by an API key on every request.
static TOKENS_OUTSIDE_STORE: LazyLock<RequestState<Tokens>> =
    LazyLock::new(|| define_request_state(|| async { Ok(Tokens::default()) }));

static SKIP_SESSION_REFRESH: LazyLock<RequestState<bool>> =
    LazyLock::new(|| define_request_state(|| async { Ok(false) }));

/// Marks the session with `token` as built without a stored session. Checks
/// that read the store again to catch a revocation skip such sessions.
///
/// # Errors
///
/// Fails outside of a request.
pub async fn mark_session_outside_store(token: impl Into<String>) -> Result<()> {
    let tokens = TOKENS_OUTSIDE_STORE.get().await?;
    let mut tokens = tokens.lock().unwrap_or_else(PoisonError::into_inner);
    tokens.insert(token.into());
    Ok(())
}

/// Whether [`mark_session_outside_store`] marked the session. Nothing is marked
/// outside of a request.
pub async fn is_session_outside_store(token: &str) -> bool {
    let Ok(tokens) = TOKENS_OUTSIDE_STORE.get().await else {
        return false;
    };
    let tokens = tokens.lock().unwrap_or_else(PoisonError::into_inner);
    tokens.contains(token)
}

/// Whether the session must not be extended during this request.
///
/// # Errors
///
/// Fails outside of a request.
pub async fn get_should_skip_session_refresh() -> Result<bool> {
    SKIP_SESSION_REFRESH.get().await
}

/// Keeps the session from being extended during this request, which matters
/// when the response cannot set cookies, as during server-side rendering.
///
/// # Errors
///
/// Fails outside of a request.
pub fn set_should_skip_session_refresh(skip: bool) -> Result<()> {
    SKIP_SESSION_REFRESH.set(skip)
}
