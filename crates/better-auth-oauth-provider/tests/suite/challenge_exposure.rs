//! `challenge-exposure.test.ts`

use ::http::{HeaderName, HeaderValue};
use better_auth::test_utils::TestResponse;
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, GlobalHooks, HookEndpointContext, MiddlewareOutcome,
};
use better_auth_oauth_provider::types::OAuthOptions;
use serde_json::json;

use super::common::*;

async fn server() -> Server {
    let before = AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
        if ctx.endpoint.path == "/oauth2/register" {
            ctx.endpoint.set_header(
                HeaderName::from_static("access-control-expose-headers"),
                HeaderValue::from_static("X-Request-Id"),
            );
        }
        Ok(MiddlewareOutcome::Continue)
    });
    Server::with(BetterAuthOptions {
        hooks: GlobalHooks {
            before: Some(before),
            after: None,
        },
        plugins: plugins(OAuthOptions {
            allow_dynamic_client_registration: true,
            validate_initial_access_token: Some(AsyncCallback::from_async(|_| async { Ok(None) })),
            ..options()
        }),
        ..Default::default()
    })
    .await
}

async fn token(server: &Server, authorization: &str) -> TestResponse {
    let headers = [(
        ::http::header::AUTHORIZATION,
        HeaderValue::from_str(authorization).unwrap(),
    )]
    .into_iter()
    .collect();
    let form = [("grant_type", "client_credentials")];
    server.form_with("/oauth2/token", &headers, &form).await
}

fn basic_header(credentials: &str) -> String {
    use base64::Engine;
    let credentials = base64::engine::general_purpose::STANDARD.encode(credentials);
    format!("Basic {credentials}")
}

const EXPOSE: &str = "access-control-expose-headers";

#[tokio::test]
async fn exposes_registration_challenges_and_keeps_exposed_names() {
    let server = server().await;
    for (authorization, challenge) in [
        (None, "Bearer"),
        (
            Some("Bearer not-a-valid-token"),
            "Bearer error=\"invalid_token\"",
        ),
    ] {
        let body = json!({ "redirect_uris": ["https://app.example.com/callback"] });
        let mut request = server.post("/oauth2/register", body);
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        let response = request.await;
        assert_eq!(response.status(), 401);
        assert_eq!(response.header("www-authenticate"), Some(challenge));
        assert_eq!(
            response.header(EXPOSE),
            Some("X-Request-Id, WWW-Authenticate")
        );
    }
}

#[tokio::test]
async fn exposes_other_challenges() {
    let server = server().await;
    for response in [
        token(&server, "Basic %%%").await,
        token(&server, &basic_header("unknown-client:secret")).await,
        server.userinfo("not-a-valid-token").await,
    ] {
        assert_eq!(response.status(), 401);
        assert!(response.header("www-authenticate").is_some());
        assert_eq!(response.header(EXPOSE), Some("WWW-Authenticate"));
    }
}

#[tokio::test]
async fn challenges_with_the_scheme_the_client_used() {
    let server = server().await;
    for (authorization, challenge) in [
        ("Basic %%%", "Basic realm=\"oauth\""),
        ("Basic", "Basic realm=\"oauth\""),
        (&basic_header(":"), "Basic realm=\"oauth\""),
        ("bAsIc", "Basic realm=\"oauth\""),
        (
            &basic_header("unknown-client:secret"),
            "Basic realm=\"oauth\"",
        ),
        ("Digest username=client", "Digest"),
    ] {
        let response = token(&server, authorization).await;
        assert_eq!(response.status(), 401, "{authorization}");
        let received = response.header("www-authenticate");
        assert_eq!(received, Some(challenge), "{authorization}");
    }
}
