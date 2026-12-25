//! `no-store.test.ts`

use better_auth::test_utils::TestResponse;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{ClientAction, ClientPrivilegesInput, OAuthOptions};
use serde_json::{Value, json};

use super::common::*;

async fn setup() -> (Server, Value) {
    let privileges = AsyncCallback::from_async(|input: ClientPrivilegesInput| async move {
        Ok(Some(matches!(
            input.action,
            ClientAction::Create | ClientAction::ConfigureClientCredentialsScopes
        )))
    });
    let server = Server::new(OAuthOptions {
        scopes: Some(strings(&["m2m:read"])),
        client_privileges: Some(privileges),
        allow_dynamic_client_registration: true,
        ..options()
    })
    .await;
    let client = server
        .admin_client(json!({
            "grant_types": ["client_credentials"],
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "skip_consent": true,
            "client_credentials_scopes": ["m2m:read"],
        }))
        .await;
    (server, client)
}

#[track_caller]
fn expect_no_store(response: &TestResponse) {
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));
}

const GRANT: [(&str, &str); 1] = [("grant_type", "client_credentials")];

#[tokio::test]
async fn a_token_response_is_not_stored() {
    let (server, client) = setup().await;
    let response = server.token_as(&client, &GRANT).await;
    assert!(response.json()["access_token"].is_string());
    expect_no_store(&response);
}

#[tokio::test]
async fn a_token_error_is_not_stored() {
    let (server, _) = setup().await;
    let client = json!({ "client_id": "client-that-does-not-exist", "client_secret": "wrong" });
    let response = server.token_as(&client, &GRANT).await;
    assert!(response.status() >= 400);
    expect_no_store(&response);
}

#[tokio::test]
async fn a_registration_response_is_created_and_not_stored() {
    let (server, _) = setup().await;
    let body = json!({ "redirect_uris": [CALLBACK], "application_type": "native" });
    let response = server
        .post("/oauth2/register", body)
        .headers(&server.headers())
        .await;
    assert!(
        response.json()["client_id"].is_string(),
        "{}",
        response.text()
    );
    assert_eq!(response.status(), 201);
    expect_no_store(&response);
}

#[tokio::test]
async fn an_introspection_response_is_not_stored() {
    let (server, client) = setup().await;
    let tokens = server.token_as(&client, &GRANT).await.json();
    let response = server
        .introspect(&client, text(&tokens, "access_token"))
        .await;
    assert!(response.is_ok());
    expect_no_store(&response);
}
