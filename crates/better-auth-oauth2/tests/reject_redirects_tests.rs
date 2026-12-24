//! Complete port of `packages/core/src/oauth2/reject-redirects.test.ts` and
//! `packages/core/src/oauth2/reject-redirects.runtime.test.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use better_auth_oauth2::error::OAuth2Error;
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use better_auth_oauth2::refresh_access_token::{RefreshAccessTokenParams, refresh_access_token};
use better_auth_oauth2::reject_redirects::{
    FetchOptions, check_not_redirect, fetch_refusing_redirects,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_router(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn refuses_http_301_302_303_307_308_without_following() {
    for status_code in [301u16, 302, 303, 307, 308] {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&target_hits);
        let code = StatusCode::from_u16(status_code).unwrap();

        let app = Router::new()
            .route(
                "/token",
                any(move || async move {
                    (
                        code,
                        [(header::LOCATION, HeaderValue::from_static("/internal"))],
                        "",
                    )
                }),
            )
            .route(
                "/internal",
                any(move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        "secret"
                    }
                }),
            );
        let base = spawn_router(app).await;

        let err =
            fetch_refusing_redirects::<Value>(&format!("{base}/token"), FetchOptions::default())
                .await
                .unwrap_err();
        assert!(
            err.to_string().contains("refuse redirects"),
            "status={status_code}, err={err}"
        );
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn refuses_an_opaque_redirect_response() {
    let err =
        check_not_redirect("https://idp.example/token", 0, Some("opaqueredirect")).unwrap_err();
    assert!(err.to_string().contains("refuse redirects"));
}

#[tokio::test]
async fn preserves_http_200_304_400_401_responses() {
    for status_code in [200u16, 304, 400, 401] {
        let code = StatusCode::from_u16(status_code).unwrap();
        let app = Router::new().route("/ep", get(move || async move { (code, "") }));
        let base = spawn_router(app).await;

        let res = fetch_refusing_redirects::<Value>(&format!("{base}/ep"), FetchOptions::default())
            .await
            .unwrap();
        assert_eq!(res.status, status_code);
    }
}

#[tokio::test]
async fn preserves_redirect_refusal_when_error_callback_fails() {
    let app = Router::new().route(
        "/token",
        get(|| async {
            (
                StatusCode::FOUND,
                [(
                    header::LOCATION,
                    HeaderValue::from_static("http://169.254.169.254/"),
                )],
                "",
            )
        }),
    );
    let base = spawn_router(app).await;

    let err = fetch_refusing_redirects::<Value>(
        &format!("{base}/token"),
        FetchOptions {
            on_error: Some(Box::new(|_, _| {
                Err(OAuth2Error::Http("custom callback".to_string()))
            })),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("refuse redirects"));
}

#[tokio::test]
async fn runtime_rejects_302_from_refresh_access_token_and_preserves_on_error() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);

    let app = Router::new()
        .route(
            "/token-302",
            post(move || {
                let c = Arc::clone(&c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            HeaderValue::from_static("http://169.254.169.254/"),
                        )],
                        "",
                    )
                }
            }),
        )
        .route(
            "/token-401",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(json!({ "error": "invalid_client" })),
                )
                    .into_response()
            }),
        );
    let base = spawn_router(app).await;

    let err = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "refresh-token".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("client")),
            client_secret: Some("secret".to_string()),
            ..Default::default()
        },
        token_endpoint: format!("{base}/token-302"),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let observed_status = Arc::new(AtomicUsize::new(0));
    let obs = Arc::clone(&observed_status);
    let res = fetch_refusing_redirects::<Value>(
        &format!("{base}/token-401"),
        FetchOptions {
            on_error: Some(Box::new(move |status, _| {
                obs.store(status as usize, Ordering::SeqCst);
                Ok(())
            })),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(res.error.is_some());
    assert_eq!(observed_status.load(Ordering::SeqCst), 401);
}
