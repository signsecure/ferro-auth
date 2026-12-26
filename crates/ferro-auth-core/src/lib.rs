//! Core building blocks of FerroAuth for Rust.
//!
//! This crate is the counterpart of `@ferro-auth/core`. It holds everything
//! the framework, its database adapters, and its plugins share:
//!
//! - [`error`]: error codes, [`ApiError`], [`FerroAuthError`] and the crate-wide [`Error`].
//! - [`types`]: options, plugins, cookies, secrets and the auth context.
//! - [`db`]: schema definitions, schema validation, and the database adapter factory.
//! - [`mod@env`]: environment access and the logger.
//! - [`context`]: task-local request state, endpoint context and transactions.
//! - [`instrumentation`]: span attributes and tracing hooks.
//! - [`api`]: endpoint helpers such as `Cache-Control: no-store`.

pub mod api;
pub mod async_hooks;
pub mod context;
pub mod db;
pub mod env;
pub mod error;
pub mod instrumentation;
pub mod types;
pub mod utils;

#[cfg(test)]
mod test_utils;

pub use error::{ApiError, Error, FerroAuthError, Result, SharedError};

/// The version of FerroAuth reported by [`context::ferro_auth_version`].
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
