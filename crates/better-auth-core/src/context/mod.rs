//! State that follows a request through the code that handles it.
//!
//! - [`endpoint_context`]: the endpoint being served.
//! - [`request_state`]: a lazily filled, request-scoped key-value store.
//! - [`transaction`]: the active database transaction and its after-commit hooks.
//!
//! All of it is stored per task. Work moved to another task with
//! `tokio::spawn` does not see it.

pub mod endpoint_context;
pub mod request_state;
pub mod transaction;

pub use endpoint_context::{
    AuthEndpointContext, EndpointContext, current_endpoint_context, endpoint_context_storage,
    run_with_endpoint_context, try_current_endpoint_context,
};
pub use request_state::{
    RequestState, RequestStateStore, current_request_state, define_request_state,
    has_request_state, request_state_storage, run_with_request_state,
};
pub use transaction::{
    PendingHook, TransactionContext, TransactionOptions, current_adapter,
    current_transaction_context, queue_after_transaction_hook,
    queue_after_transaction_hook_with_handler, run_with_adapter, run_with_transaction,
    run_with_transaction_options, transaction_storage,
};

/// The version of Better Auth in this process.
pub fn better_auth_version() -> &'static str {
    crate::VERSION
}
