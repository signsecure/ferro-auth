//! `revoke.test.ts`

use better_auth::test_utils::TestResponse;
use serde_json::Value;

use super::common::*;
use super::introspect::{
    client, failing_formats, prefixed_access_token, prefixed_refresh_token, provider_options,
    sealed_format, with_format,
};

const RESOURCE: &str = "https://myapi.example.com";
const SCOPE: &str = "openid profile email offline_access";

async fn setup() -> (Server, Value) {
    let server = Server::with_plugins(plugins_for(provider_options(), ORIGIN)).await;
    let client = client(&server, None).await;
    (server, client)
}

async fn revoke(server: &Server, client: &Value, token: &str, hint: Option<&str>) -> TestResponse {
    let mut form = vec![("token", token)];
    form.extend(hint.map(|hint| ("token_type_hint", hint)));
    server.form_as(client, "/oauth2/revoke", &form).await
}

async fn refresh(server: &Server, client: &Value, token: &str) -> TestResponse {
    let form = [("grant_type", "refresh_token"), ("refresh_token", token)];
    server.token_as(client, &form).await
}

fn assert_revoked(response: &TestResponse) {
    assert_eq!(assert_ok(response), Value::Null);
}

#[tokio::test]
async fn requires_client_authentication() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let form = [("token", text(&tokens, "access_token"))];
    let response = server.form("/oauth2/revoke", &form).await;
    assert_eq!(response.status(), 401);
    assert_eq!(
        response.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );
    let exposed = response.header("access-control-expose-headers");
    assert_eq!(exposed, Some("WWW-Authenticate"));
}

#[tokio::test]
async fn does_not_support_the_revocation_of_jwts() {
    let (server, client) = setup().await;
    let tokens = server
        .tokens(&client, SCOPE, &[("resource", RESOURCE)])
        .await;
    for hint in [Some("access_token"), None] {
        let response = revoke(&server, &client, text(&tokens, "access_token"), hint).await;
        assert_error(&response, 400, "unsupported_token_type");
    }
}

#[tokio::test]
async fn does_not_tell_that_a_foreign_token_is_a_jwt() {
    let (server, first) = setup().await;
    let second = client(&server, None).await;
    let jwt = server
        .tokens(&first, SCOPE, &[("resource", RESOURCE)])
        .await;
    let opaque = server.tokens(&first, SCOPE, &[]).await;
    for hint in [Some("access_token"), None] {
        for tokens in [&jwt, &opaque] {
            let token = text(tokens, "access_token");
            assert_revoked(&revoke(&server, &second, token, hint).await);
        }
        let own = revoke(&server, &first, text(&jwt, "access_token"), hint).await;
        assert_error(&own, 400, "unsupported_token_type");
    }
    let info = server.userinfo(text(&opaque, "access_token")).await;
    assert_ok(&info);
}

#[tokio::test]
async fn no_response_is_stored() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let token = text(&tokens, "access_token");
    let revoked = revoke(&server, &client, token, None).await;
    assert_revoked(&revoked);
    let refused = server.form("/oauth2/revoke", &[("token", token)]).await;
    assert_eq!(refused.status(), 401);
    let unknown = revoke(&server, &client, "unknown", None).await;
    assert_eq!(unknown.status(), 400);
    for response in [revoked, refused, unknown] {
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("pragma"), Some("no-cache"));
    }
}

#[tokio::test]
async fn revokes_tokens_with_and_without_the_right_hint() {
    let (server, client) = setup().await;
    for kind in ["access_token", "refresh_token"] {
        for hint in [Some(kind), None] {
            let tokens = server.tokens(&client, SCOPE, &[]).await;
            let token = text(&tokens, kind);
            assert_revoked(&revoke(&server, &client, token, hint).await);
            let form = [("token", token)];
            let introspected = server.form_as(&client, "/oauth2/introspect", &form).await;
            assert_eq!(introspected.json()["active"], false);
        }
    }
}

#[tokio::test]
async fn refuses_wrong_hints() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    for (kind, hint) in [
        ("refresh_token", "access_token"),
        ("access_token", "refresh_token"),
    ] {
        let response = revoke(&server, &client, text(&tokens, kind), Some(hint)).await;
        assert_eq!(response.status(), 400);
    }
}

#[tokio::test]
async fn keeps_the_tokens_of_a_client_that_presents_a_foreign_revoked_token() {
    let (server, first) = setup().await;
    let second = client(&server, None).await;
    let first_tokens = server.tokens(&first, SCOPE, &[]).await;
    let second_tokens = server.tokens(&second, SCOPE, &[]).await;
    let rotated = text(&first_tokens, "refresh_token");
    let refreshed = assert_ok(&refresh(&server, &first, rotated).await);
    assert_ne!(refreshed["refresh_token"], rotated);

    let response = revoke(&server, &second, rotated, Some("refresh_token")).await;
    let description = assert_error(&response, 400, "invalid_request");
    assert_eq!(description, "refresh token revoked");
    for (client, tokens) in [(&second, &second_tokens), (&first, &refreshed)] {
        let response = refresh(&server, client, text(tokens, "refresh_token")).await;
        assert!(assert_ok(&response)["refresh_token"].is_string());
    }
}

#[tokio::test]
async fn revokes_the_family_when_a_client_presents_its_own_revoked_token() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let rotated = text(&tokens, "refresh_token");
    let refreshed = assert_ok(&refresh(&server, &client, rotated).await);
    let response = revoke(&server, &client, rotated, Some("refresh_token")).await;
    assert_eq!(response.status(), 400);
    let reused = refresh(&server, &client, text(&refreshed, "refresh_token")).await;
    assert_eq!(reused.status(), 400);
}

#[tokio::test]
async fn accepts_prefixed_tokens() {
    let (server, client, token) = prefixed_access_token("hello_").await;
    assert_revoked(&revoke(&server, &client, &token, Some("access_token")).await);
    let (server, client, token) = prefixed_refresh_token("hello_rt_").await;
    assert_revoked(&revoke(&server, &client, &token, Some("refresh_token")).await);
}

#[tokio::test]
async fn treats_values_a_custom_format_refuses_as_unknown() {
    let (server, client) = with_format(sealed_format()).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    for hint in [None, Some("refresh_token")] {
        assert_eq!(revoke(&server, &client, "bogus", hint).await.status(), 400);
    }
    let access = text(&tokens, "access_token");
    let response = revoke(&server, &client, access, Some("refresh_token")).await;
    assert_eq!(response.status(), 400);
    let token = text(&tokens, "refresh_token");
    assert!(token.starts_with("sealed."));
    assert_revoked(&revoke(&server, &client, token, None).await);
}

#[tokio::test]
async fn reports_other_failures_of_a_custom_format_as_server_errors() {
    for format in failing_formats() {
        let (server, client) = with_format(format).await;
        for hint in [None, Some("refresh_token")] {
            assert_eq!(revoke(&server, &client, "bogus", hint).await.status(), 500);
        }
    }
}
