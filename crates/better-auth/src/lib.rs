//! The authentication engine of Better Auth.
//!
//! [`better_auth`] creates an instance from options. Its
//! [`handler`](BetterAuth::handler) answers HTTP requests, and its
//! [`api`](BetterAuth::api) calls the same endpoints directly.
//! [`integrations`] mounts it in a web framework.

pub mod api;
mod auth;
pub mod context;
pub mod cookies;
pub mod db;
pub mod integrations;
pub mod password;
pub mod test_utils;

pub use auth::{BetterAuth, BetterAuthBuilder, better_auth, better_auth_minimal};
pub use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
pub use better_auth_core::types::BetterAuthOptions;
