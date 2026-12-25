//! Faithful port of `packages/better-auth/src/client/url.test.ts`
//! plus trailing-slash and query-merging coverage.

mod common;

use better_auth_client::{
    ClientEnvironment, ClientError, ClientOptions, FnTransport, ReqwestTransport,
    build_request_url, create_auth_client, is_same_origin_request, json_response,
};
use common::TestClientPlugin;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::json;

#[tokio::test]
async fn should_not_require_base_url() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("")
            .load_env(false)
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|_req| async {
                Ok(json_response(StatusCode::OK, &json!({ "hello": "world" })))
            })),
    )
    .unwrap();

    let response = client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();
    assert_eq!(response.data, Some(json!({ "hello": "world" })));
}

#[tokio::test]
async fn should_use_base_url_and_append_api_auth_by_default() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|req| async move {
                let url = req.uri().to_string();
                Ok(json_response(StatusCode::OK, &json!({ "url": url })))
            })),
    )
    .unwrap();

    let response = client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();
    assert_eq!(
        response.data,
        Some(json!({ "url": "http://localhost:3000/api/auth/test" }))
    );
}

#[tokio::test]
async fn should_use_base_url_and_use_the_provided_path_if_provided() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000/auth")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|req| async move {
                let url = req.uri().to_string();
                Ok(json_response(StatusCode::OK, &json!({ "url": url })))
            })),
    )
    .unwrap();

    let response = client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();
    assert_eq!(
        response.data,
        Some(json!({ "url": "http://localhost:3000/auth/test" }))
    );
}

#[tokio::test]
async fn should_be_able_to_detect_root_slash_base_path() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .base_path("/")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|req| async move {
                let url = req.uri().to_string();
                Ok(json_response(StatusCode::OK, &json!({ "url": url })))
            })),
    )
    .unwrap();

    let response = client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();
    assert_eq!(
        response.data,
        Some(json!({ "url": "http://localhost:3000/test" }))
    );
}

#[test]
fn should_normalize_trailing_slashes_and_merge_query_params() {
    let mut query = IndexMap::new();
    query.insert("foo".to_string(), "bar".to_string());
    query.insert("a".to_string(), "1 2".to_string());

    let url = build_request_url(
        "http://localhost:3000/api/auth///",
        "/verify-email?existing=1",
        Some(&query),
    )
    .unwrap();
    assert_eq!(
        url,
        "http://localhost:3000/api/auth/verify-email?existing=1&foo=bar&a=1+2"
    );

    let rel = build_request_url("/", "/test", None).unwrap();
    assert_eq!(rel, "/test");

    // Protocol-relative route paths are rejected
    assert!(matches!(
        build_request_url(
            "https://auth.example.com/api/auth",
            "//evil.com/steal",
            None
        ),
        Err(ClientError::InvalidUrl(_))
    ));
}

#[test]
fn validates_same_origin_for_relative_and_absolute_urls() {
    assert!(is_same_origin_request(
        "https://auth.example.com/api/auth",
        "https://auth.example.com/api/auth/get-session"
    ));
    assert!(is_same_origin_request("/api/auth", "/api/auth/get-session"));
    assert!(!is_same_origin_request(
        "https://auth.example.com/api/auth",
        "https://evil.example.com/api/auth/get-session"
    ));
    assert!(!is_same_origin_request(
        "https://auth.example.com/api/auth",
        "http://auth.example.com/api/auth/get-session"
    ));
    assert!(!is_same_origin_request(
        "https://auth.example.com/api/auth",
        "https://auth.example.com:8443/api/auth/get-session"
    ));
    assert!(!is_same_origin_request(
        "/api/auth",
        "https://evil.example.com/steal"
    ));
    assert!(!is_same_origin_request(
        "https://auth.example.com/api/auth",
        "//evil.example.com/steal"
    ));
}

#[tokio::test]
async fn reqwest_transport_returns_clear_error_for_relative_url_without_base_origin() {
    let client = create_auth_client(
        ClientOptions::new()
            .load_env(false)
            .transport(ReqwestTransport::new()),
    )
    .unwrap();

    let err = client
        .get_session(None, None)
        .await
        .expect_err("relative URL on ReqwestTransport should fail with InvalidUrl");

    match err {
        ClientError::InvalidUrl(msg) => {
            assert!(
                msg.contains("base origin") || msg.contains("base_url"),
                "expected clear configuration guidance, got: {msg}"
            );
        }
        other => panic!("expected ClientError::InvalidUrl, got {other:?}"),
    }
}
