//! Executable HTTP server binary for FerroAuth Rust.
//!
//! Resolves configuration from environment variables, binds a TCP listener,
//! initializes and migrates the SQLite database with all FerroAuth plugins,
//! prints `READY <base_url>` to stdout (immediately flushed), and serves
//! requests on Axum.

use std::io::{self, Write};
use std::net::SocketAddr;

use anyhow::Result;
use ferro_auth_server::{ServerConfig, bind_server};

#[tokio::main]
async fn main() -> Result<()> {
    Box::pin(run()).await
}

async fn run() -> Result<()> {
    let config = ServerConfig::from_env()?;
    let (listener, _local_addr, base_url, router, _state) = Box::pin(bind_server(config)).await?;

    tracing::info!(%base_url, "ferro-auth-server listening");

    // Emit the exact readiness line expected by external harnesses (e.g. compat-tests).
    println!("READY {base_url}");
    io::stdout().flush()?;

    let app = router.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
