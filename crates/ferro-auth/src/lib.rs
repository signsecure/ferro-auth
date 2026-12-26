//! The authentication engine of FerroAuth.
//!
//! Create a shared instance with [`ferro_auth`] or configure SQLite with
//! [`FerroAuthBuilder::sqlite`]. Use [`integrations::axum`] to mount the
//! HTTP routes and require a session on your own handlers.
//!
//! For other frameworks, pass requests to [`FerroAuth::handler`].
//! To call endpoints directly from Rust, use [`FerroAuth::api`].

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
