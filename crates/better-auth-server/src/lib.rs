//! Full Better Auth Rust HTTP server wiring core auth, built-in plugins, and
//! standalone ecosystem plugins onto Axum.
//!
//! # Re-exports
//!
//! Downstream Rust consumers can import core crates and every plugin from a single
//! unified entry point via [`plugins`] and the top-level crate re-exports.

pub mod auth_factory;
pub mod config;
pub mod outbox;
pub mod router;

/// Unified facade re-exporting all Better Auth built-in and ecosystem plugin crates
/// along with access control, client, social provider, and telemetry support crates.
pub mod plugins {
    pub use better_auth_access as access;
    pub use better_auth_api_key as api_key;
    pub use better_auth_cimd as cimd;
    pub use better_auth_client as client;
    pub use better_auth_i18n as i18n;
    pub use better_auth_mcp as mcp;
    pub use better_auth_oauth_provider as oauth_provider;
    pub use better_auth_passkey as passkey;
    pub use better_auth_plugins_auth as auth;
    pub use better_auth_plugins_org as org;
    pub use better_auth_plugins_web as web;
    pub use better_auth_scim as scim;
    pub use better_auth_social_providers as social_providers;
    pub use better_auth_sso as sso;
    pub use better_auth_stripe as stripe;
    pub use better_auth_telemetry as telemetry;
}

pub use better_auth;
pub use better_auth_adapters;
pub use better_auth_core;
pub use better_auth_crypto;
pub use better_auth_oauth2;
pub use better_auth_utils;

pub use auth_factory::{RuntimeInstance, build_options, build_runtime_instance};
pub use config::{DEFAULT_TEST_SECRET, DEFAULT_TEST_STRIPE_WEBHOOK_SECRET, ServerConfig};
pub use outbox::{Outbox, OutboxMessage};
pub use router::{AppState, build_router};

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

/// Builds an initialized Axum [`Router`] and [`AppState`] from [`ServerConfig`].
///
/// The `base_url` is taken from `config.effective_base_url()`.
pub async fn build_app(config: ServerConfig) -> Result<(Router, AppState)> {
    let base_url = config.effective_base_url();
    let config = config.with_resolved_base_url(base_url.clone());
    let outbox = Outbox::new();
    let runtime = Box::pin(build_runtime_instance(&config, &base_url, &outbox, false)).await?;
    let state = AppState {
        config: Arc::new(config),
        base_url: Arc::new(base_url),
        outbox,
        runtime: Arc::new(RwLock::new(Arc::new(runtime))),
    };
    let router = build_router(state.clone());
    Ok((router, state))
}

/// Binds a TCP listener using `config.host` and `config.port`, resolves `base_url`,
/// builds the migrated [`Router`], and returns `(listener, local_addr, base_url, router, state)`.
pub async fn bind_server(
    config: ServerConfig,
) -> Result<(TcpListener, SocketAddr, String, Router, AppState)> {
    let bind_addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("failed to read bound local socket address")?;
    let base_url = config.resolve_base_url(local_addr);
    let resolved_config = config.with_resolved_base_url(base_url.clone());
    let (router, state) = Box::pin(build_app(resolved_config)).await?;
    Ok((listener, local_addr, base_url, router, state))
}
