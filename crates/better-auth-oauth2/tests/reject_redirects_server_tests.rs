//! Complete port of `packages/core/src/oauth2/reject-redirects.server.test.ts`.
//!
//! Drives the real HTTP stack against a real loopback `axum` server that 302-redirects
//! to internal endpoints, proving every OAuth fetch rejects redirects AND never connects
//! to the redirect target.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::any;
use better_auth_oauth2::client_credentials_token::{
    ClientCredentialsTokenParams, client_credentials_token,
};
use better_auth_oauth2::jws::{JwtHeader, SigningKeyMaterial, generate_jwk_keypair, sign_jws};
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use better_auth_oauth2::refresh_access_token::{RefreshAccessTokenParams, refresh_access_token};
use better_auth_oauth2::validate_authorization_code::{
    ValidateAuthorizationCodeParams, validate_authorization_code, validate_token,
};
use chrono::Utc;
use serde_json::{Map, json};
use tokio::net::TcpListener;

#[tokio::test]
async fn server_side_oauth_fetches_never_follow_redirect_to_internal_host() {
    let (priv_jwk, mut pub_jwk) = generate_jwk_keypair("ES256").unwrap();
    pub_jwk.kid = Some("test-key".to_string());
    pub_jwk.alg = Some("ES256".to_string());

    let now = Utc::now().timestamp();
    let mut payload = Map::new();
    payload.insert("sub".into(), json!("user"));
    payload.insert("iat".into(), json!(now));
    payload.insert("exp".into(), json!(now + 3600));
    let signed_token = sign_jws(
        &JwtHeader {
            alg: Some("ES256".to_string()),
            kid: Some("test-key".to_string()),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(&priv_jwk),
    )
    .unwrap();

    let internal_hit = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let base_for_tok = base_url.clone();
    let base_for_jwks = base_url.clone();
    let hit_tok = Arc::clone(&internal_hit);
    let hit_jwks = Arc::clone(&internal_hit);
    let jwks_body = json!({ "keys": [pub_jwk] });

    let app = Router::new()
        .route(
            "/redirecting-token",
            any(move || {
                let loc = format!("{base_for_tok}/internal-token");
                async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, HeaderValue::from_str(&loc).unwrap())],
                        "",
                    )
                }
            }),
        )
        .route(
            "/redirecting-jwks",
            any(move || {
                let loc = format!("{base_for_jwks}/internal-jwks");
                async move {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, HeaderValue::from_str(&loc).unwrap())],
                        "",
                    )
                }
            }),
        )
        .route(
            "/internal-token",
            any(move || {
                let hit = Arc::clone(&hit_tok);
                async move {
                    hit.store(true, Ordering::SeqCst);
                    axum::Json(json!({
                        "access_token": "leaked-internal-token",
                        "token_type": "Bearer"
                    }))
                }
            }),
        )
        .route(
            "/internal-jwks",
            any(move || {
                let hit = Arc::clone(&hit_jwks);
                let body = jwks_body.clone();
                async move {
                    hit.store(true, Ordering::SeqCst);
                    axum::Json(body)
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Sanity check: a default reqwest client that follows redirects DOES reach /internal-token
    let resp = reqwest::get(format!("{base_url}/redirecting-token"))
        .await
        .unwrap();
    let _ = resp.text().await.unwrap();
    assert!(internal_hit.load(Ordering::SeqCst));

    // 1. validateAuthorizationCode
    internal_hit.store(false, Ordering::SeqCst);
    let err = validate_authorization_code(&ValidateAuthorizationCodeParams {
        code: "auth-code".to_string(),
        redirect_uri: format!("{base_url}/callback"),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("client")),
            client_secret: Some("secret".to_string()),
            ..Default::default()
        },
        token_endpoint: format!("{base_url}/redirecting-token"),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
    assert!(!internal_hit.load(Ordering::SeqCst));

    // 2. refreshAccessToken
    internal_hit.store(false, Ordering::SeqCst);
    let err = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "refresh-token".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("client")),
            client_secret: Some("secret".to_string()),
            ..Default::default()
        },
        token_endpoint: format!("{base_url}/redirecting-token"),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
    assert!(!internal_hit.load(Ordering::SeqCst));

    // 3. clientCredentialsToken
    internal_hit.store(false, Ordering::SeqCst);
    let err = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("client")),
            client_secret: Some("secret".to_string()),
            ..Default::default()
        },
        token_endpoint: format!("{base_url}/redirecting-token"),
        scope: "openid".to_string(),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
    assert!(!internal_hit.load(Ordering::SeqCst));

    // 4. validateToken (JWKS)
    internal_hit.store(false, Ordering::SeqCst);
    let err = validate_token(&signed_token, &format!("{base_url}/redirecting-jwks"), None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
    assert!(!internal_hit.load(Ordering::SeqCst));
}
