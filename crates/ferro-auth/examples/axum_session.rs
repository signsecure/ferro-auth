//! Run with `cargo run -p ferro-auth --example axum_session`.
//! The in-memory accounts and signing secret last for one run.

use std::net::SocketAddr;

use axum::{Router, routing::get};
use ferro_auth::integrations::axum::{AuthSession, ferro_auth_router};
use ferro_auth::{FerroAuthOptions, ferro_auth};
use ferro_auth_crypto::{Alphabet, generate_random_string};

async fn me(AuthSession(session): AuthSession) -> String {
    format!("Hello, {}!", session.user.name)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let mut options = FerroAuthOptions {
        base_url: Some(origin.clone().into()),
        secret: Some(generate_random_string(48, Alphabet::UrlSafe)?),
        ..Default::default()
    };
    options.email_and_password.enabled = Some(true);
    let auth = ferro_auth(options);
    auth.context().await?;

    let app = Router::new()
        .route("/me", get(me))
        .with_state(auth.clone())
        .merge(ferro_auth_router(auth));

    println!("Listening on {origin}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
