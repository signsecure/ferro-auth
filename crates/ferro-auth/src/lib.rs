//! The authentication engine of FerroAuth.
//!
//! [`ferro-auth`] creates an instance from options. Its
//! [`handler`](FerroAuth::handler) answers HTTP requests, and its
//! [`api`](FerroAuth::api) calls the same endpoints directly.
//! [`integrations`] mounts it in a web framework.

pub mod api;
mod auth;
pub mod context;
pub mod cookies;
pub mod db;
pub mod integrations;
pub mod password;
pub mod test_utils;

pub use auth::{FerroAuth, FerroAuthBuilder, ferro_auth, ferro_auth_minimal};
pub use ferro_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
pub use ferro_auth_core::types::FerroAuthOptions;
