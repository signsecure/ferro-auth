//! The OAuth state of the current request.

use std::sync::LazyLock;

use better_auth_core::context::{RequestState, define_request_state};
use better_auth_core::error::Result;
use serde_json::{Map, Value};

use super::StateData;

static OAUTH_STATE: LazyLock<RequestState<Option<StateData>>> =
    LazyLock::new(|| define_request_state(|| async { Ok(None) }));

static SERVER_CONTEXT: LazyLock<RequestState<Option<Map<String, Value>>>> =
    LazyLock::new(|| define_request_state(|| async { Ok(None) }));

/// The OAuth state of the current request: the one parsed from the redirect
/// during a callback, and the one just generated during sign-in.
///
/// [`StateData::additional`] comes from the client and must not be trusted.
/// Trusted values are in [`StateData::server_context`].
///
/// # Errors
///
/// This and the other functions of this module fail outside of
/// [`run_with_request_state`](better_auth_core::context::run_with_request_state).
pub async fn get_oauth_state() -> Result<Option<StateData>> {
    OAUTH_STATE.get().await
}

/// Replaces the OAuth state of the current request.
pub fn set_oauth_state(state: Option<StateData>) -> Result<()> {
    OAUTH_STATE.set(state)
}

/// The values collected by [`add_oauth_server_context`].
pub async fn get_oauth_server_context() -> Result<Option<Map<String, Value>>> {
    SERVER_CONTEXT.get().await
}

/// Attaches trusted data to the current OAuth flow, so that it survives the
/// redirect to the provider.
///
/// Call it from a `before` hook on a sign-in path. The callback finds the
/// values in the [`server_context`](StateData::server_context) of
/// [`get_oauth_state`]. Unlike the additional data of the request body, the
/// client cannot forge them. Further calls add to the values.
pub async fn add_oauth_server_context(values: Map<String, Value>) -> Result<()> {
    let mut context = get_oauth_server_context().await?.unwrap_or_default();
    context.extend(values);
    SERVER_CONTEXT.set(Some(context))
}
