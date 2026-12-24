//! Core building blocks of Better Auth for Rust.
//!
//! This crate is the counterpart of `@better-auth/core`. It holds everything
//! the framework, its database adapters, and its plugins share:
//!
//! - [`error`]: error codes, [`ApiError`], [`BetterAuthError`] and the crate-wide [`Error`].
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

pub use error::{ApiError, BetterAuthError, Error, Result, SharedError};

/// The version of Better Auth reported by [`context::better_auth_version`].
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
