//! Values that live as long as one call of an endpoint.

use std::sync::{Arc, Mutex, PoisonError};

use better_auth_core::async_hooks::AsyncLocalStorage;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::types::Extensions;

struct CallState {
    has_headers: bool,
    values: Mutex<Extensions>,
}

static CALL: AsyncLocalStorage<CallState> = AsyncLocalStorage::new();

/// Runs a call with values of its own. `has_headers` tells whether the caller
/// passed headers, which may have been empty.
pub(crate) async fn run_call<F: Future>(has_headers: bool, run: F) -> F::Output {
    let state = CallState {
        has_headers,
        values: Mutex::default(),
    };
    CALL.run(Arc::new(state), run).await
}

/// Keeps a value until the call ends. Does nothing outside of one.
pub(crate) fn insert<T: Send + Sync + 'static>(value: T) {
    if let Some(call) = CALL.get_store() {
        let mut values = call.values.lock().unwrap_or_else(PoisonError::into_inner);
        values.insert(value);
    }
}

/// The value of a type, if the current call has one.
pub(crate) fn get<T: Send + Sync + 'static>() -> Option<Arc<T>> {
    let call = CALL.get_store()?;
    let values = call.values.lock().unwrap_or_else(PoisonError::into_inner);
    values.get()
}

/// Whether a call was made on behalf of a client. Server code makes others by
/// passing neither a request nor headers. Empty headers count as passed, since
/// they are those of a client that sent none.
pub(crate) fn is_from_client(ctx: &AuthEndpointContext) -> bool {
    ctx.request.is_some()
        || !ctx.headers.is_empty()
        || CALL.get_store().is_some_and(|call| call.has_headers)
}
