//! Complete port of `packages/core/src/oauth2/refresh-access-token.test.ts`
//! running against a real local `axum` HTTP server.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::routing::post;
use better_auth_oauth2::error::OAuth2Error;
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use better_auth_oauth2::refresh_access_token::{
    RefreshAccessTokenParams, RefreshAccessTokenRequestParams, refresh_access_token,
    refresh_access_token_request,
};
use better_auth_oauth2::token_endpoint_auth::{
    TokenEndpointAuth, TokenEndpointSecretAuthentication,
};
use chrono::Utc;
use indexmap::IndexMap;
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_refresh_server(response: Value) -> (String, Arc<Mutex<Vec<Vec<(String, String)>>>>) {
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&bodies);
    let app = Router::new().route(
        "/token",
        post(move |body: String| {
            let cap = Arc::clone(&cap);
            let resp = response.clone();
            async move {
                let parsed: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                cap.lock().unwrap().push(parsed);
                axum::Json(resp)
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/token"), bodies)
}

fn default_opts() -> ProviderOptions {
    ProviderOptions {
        client_id: Some(ClientIdConfig::from("test-client")),
        client_secret: Some("test-secret".to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn sets_access_and_refresh_token_expiries_and_normalizes_scope() {
    let now = Utc::now().timestamp_millis();
    let (ep, _) = spawn_refresh_server(json!({
        "access_token": "new-access-token",
        "refresh_token": "new-refresh-token",
        "expires_in": 3600,
        "token_type": "Bearer"
    }))
    .await;

    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("new-access-token"));
    assert_eq!(tokens.refresh_token.as_deref(), Some("new-refresh-token"));
    assert!(tokens.access_token_expires_at.unwrap().timestamp_millis() >= now + 3600 * 1000 - 1000);
    assert!(tokens.refresh_token_expires_at.is_none());

    // With refresh_token_expires_in
    let now = Utc::now().timestamp_millis();
    let (ep, _) = spawn_refresh_server(json!({
        "access_token": "new-access-token",
        "refresh_token": "new-refresh-token",
        "expires_in": 3600,
        "refresh_token_expires_in": 86400,
        "token_type": "Bearer"
    }))
    .await;
    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(
        tokens.refresh_token_expires_at.unwrap().timestamp_millis() >= now + 86400 * 1000 - 1000
    );

    // Normalizes scope
    let (ep, _) = spawn_refresh_server(json!({
        "access_token": "new-access-token",
        "token_type": "Bearer",
        "scope": "openid  email "
    }))
    .await;
    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        tokens.scopes,
        Some(vec!["openid".to_string(), "email".to_string()])
    );

    // M7: Numeric string expires_in & huge expires_in without panicking
    let now = Utc::now().timestamp_millis();
    let (ep, _) = spawn_refresh_server(json!({
        "access_token": "string-exp-token",
        "expires_in": "3600",
        "refresh_token_expires_in": "86400",
        "token_type": "Bearer"
    }))
    .await;
    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(tokens.access_token_expires_at.unwrap().timestamp_millis() >= now + 3600 * 1000 - 1000);
    assert!(
        tokens.refresh_token_expires_at.unwrap().timestamp_millis() >= now + 86400 * 1000 - 1000
    );

    let (ep, _) = spawn_refresh_server(json!({
        "access_token": "huge-exp-token",
        "expires_in": i64::MAX,
        "refresh_token_expires_in": "9999999999999999999999",
        "token_type": "Bearer"
    }))
    .await;
    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(tokens.access_token_expires_at.is_none());
    assert!(tokens.refresh_token_expires_at.is_none());
}

#[tokio::test]
async fn rejects_200_status_with_oauth_error_empty_or_non_string_access_token() {
    let bad_bodies = [
        json!({
            "error": "bad_refresh_token",
            "error_description": "The refresh token passed is incorrect or expired."
        }),
        json!({ "access_token": "" }),
        json!({ "access_token": 123 }),
    ];

    for body in bad_bodies {
        let (ep, _) = spawn_refresh_server(body.clone()).await;
        let err = refresh_access_token(&RefreshAccessTokenParams {
            refresh_token: "spent-refresh-token".to_string(),
            options: default_opts(),
            token_endpoint: ep,
            ..Default::default()
        })
        .await
        .unwrap_err();
        match err {
            OAuth2Error::TokenResponse(val) => assert_eq!(val, body),
            other => panic!("expected TokenResponse, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn passes_resource_indicators_and_drops_blocked_extra_params() {
    let (ep, bodies) = spawn_refresh_server(json!({
        "access_token": "new-access-token",
        "token_type": "Bearer"
    }))
    .await;

    let mut extra = IndexMap::new();
    extra.insert("grant_type".into(), "client_credentials".into());
    extra.insert("refresh_token".into(), "attacker-refresh-token".into());
    extra.insert("__proto__".into(), "polluted".into());
    extra.insert("constructor".into(), "polluted".into());
    extra.insert("prototype".into(), "polluted".into());
    extra.insert("audience".into(), "https://api.example.com".into());

    refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        token_endpoint: ep,
        resource: vec![
            "https://api.example.com/resource-a".to_string(),
            "https://api.example.com/resource-b".to_string(),
        ],
        extra_params: Some(extra),
        ..Default::default()
    })
    .await
    .unwrap();

    let captured = bodies.lock().unwrap()[0].clone();
    let resources: Vec<&str> = captured
        .iter()
        .filter(|(k, _)| k == "resource")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        resources,
        vec![
            "https://api.example.com/resource-a",
            "https://api.example.com/resource-b"
        ]
    );
    let get = |key: &str| {
        captured
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("grant_type"), Some("refresh_token"));
    assert_eq!(get("refresh_token"), Some("old-refresh-token"));
    assert_eq!(get("__proto__"), None);
    assert_eq!(get("constructor"), None);
    assert_eq!(get("prototype"), None);
    assert_eq!(get("audience"), Some("https://api.example.com"));
}

#[tokio::test]
async fn refresh_access_token_request_headers_and_custom_hook() {
    let mut headers = IndexMap::new();
    headers.insert("X-Custom-Header".into(), "test-value".into());
    headers.insert("Authorization".into(), "spoofed".into());

    let req = refresh_access_token_request(&RefreshAccessTokenRequestParams {
        refresh_token: "old-refresh-token".to_string(),
        options: default_opts(),
        authentication: Some(TokenEndpointSecretAuthentication::Basic),
        headers: Some(headers),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(req.headers.get("x-custom-header"), Some("test-value"));
    assert!(
        req.headers
            .get("authorization")
            .unwrap()
            .starts_with("Basic ")
    );

    let mut headers = IndexMap::new();
    headers.insert("Authorization".into(), "Bearer caller".into());
    let req = refresh_access_token_request(&RefreshAccessTokenRequestParams {
        refresh_token: "old-refresh-token".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            ..Default::default()
        },
        headers: Some(headers),
        token_endpoint_auth: Some(TokenEndpointAuth::Custom {
            customize_request: Arc::new(|ctx| {
                Box::pin(async move {
                    ctx.headers.set("Authorization", "first");
                    ctx.headers.set("authorization", "Custom hook");
                    Ok(())
                })
            }),
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(req.headers.get("authorization"), Some("Custom hook"));
}
