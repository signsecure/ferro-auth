//! Complete port of `packages/core/src/oauth2/client-credentials-token.test.ts`
//! running against a real local `axum` HTTP server.

use axum::routing::post;
use axum::{Json, Router};
use better_auth_oauth2::client_credentials_token::{
    ClientCredentialsTokenParams, client_credentials_token,
};
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_token_server(response: Value) -> String {
    let app = Router::new().route(
        "/token",
        post(move || {
            let body = response.clone();
            async move { Json(body) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/token")
}

#[tokio::test]
async fn accepts_a_scope_array() {
    let endpoint = spawn_token_server(json!({
        "access_token": "access-token",
        "scope": ["read", "write"]
    }))
    .await;

    let tokens = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            client_secret: Some("test-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: endpoint,
        scope: "read write".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    assert_eq!(
        tokens.scopes,
        Some(vec!["read".to_string(), "write".to_string()])
    );
}

#[tokio::test]
async fn leaves_scopes_none_when_response_omits_scope() {
    let endpoint = spawn_token_server(json!({
        "access_token": "access-token"
    }))
    .await;

    let tokens = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            client_secret: Some("test-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: endpoint,
        scope: "read write".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    assert_eq!(tokens.scopes, None);
}

#[tokio::test]
async fn coerces_string_expires_in_and_ignores_overflowing_expires_in() {
    let endpoint = spawn_token_server(json!({
        "access_token": "str-exp-token",
        "expires_in": "3600"
    }))
    .await;
    let tokens = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            client_secret: Some("test-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: endpoint,
        scope: "read".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(tokens.access_token_expires_at.is_some());

    let endpoint_huge = spawn_token_server(json!({
        "access_token": "huge-exp-token",
        "expires_in": i64::MAX
    }))
    .await;
    let tokens_huge = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            client_secret: Some("test-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: endpoint_huge,
        scope: "read".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(tokens_huge.access_token_expires_at.is_none());
}
