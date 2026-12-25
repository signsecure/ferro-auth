//! `oauthClient/endpoints.test.ts`

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::types::{BetterAuthOptions, Callback, TrustedOrigins};
use better_auth_oauth_provider::types::OAuthOptions;
use chrono::Utc;
use serde_json::{Value, json};

use crate::common::keys::Key;
use crate::common::*;

const REDIRECT: &str = "https://rp.example.com/api/auth/callback/test";

async fn setup() -> Server {
    let scopes = ["openid", "profile", "email", "offline_access", "m2m:read"];
    Server::new(OAuthOptions {
        scopes: Some(strings(&scopes)),
        allow_public_client_prelogin: true,
        ..options()
    })
    .await
}

fn ui() -> Value {
    json!({
        "client_name": "accept name",
        "client_uri": "https://example.com/ok",
        "logo_uri": "https://example.com/logo.png",
        "contacts": ["test@example.com"],
        "tos_uri": "https://example.com/terms",
        "policy_uri": "https://example.com/policy",
    })
}

/// Posts JSON as the user.
async fn post(server: &Server, path: &str, body: Value) -> TestResponse {
    server.post(path, body).headers(&server.headers()).await
}

async fn get(server: &Server, path: &str) -> TestResponse {
    server.get(path).headers(&server.headers()).await
}

async fn create(server: &Server, body: Value) -> Value {
    let response = post(server, "/oauth2/create-client", body).await;
    assert!(response.is_ok(), "{}", response.text());
    response.json()
}

async fn update(server: &Server, client: &Value, update: Value) -> TestResponse {
    let body = json!({ "client_id": client["client_id"], "update": update });
    post(server, "/oauth2/update-client", body).await
}

async fn delete(server: &Server, client: &Value) {
    let body = json!({ "client_id": client["client_id"] });
    let response = post(server, "/oauth2/delete-client", body).await;
    assert_eq!(assert_ok(&response), Value::Null);
}

/// Checks that a client is another one with these changes, without a secret.
#[track_caller]
fn assert_client(client: &Value, expected: &Value, changes: Value) {
    let mut expected = expected.clone();
    expected.as_object_mut().unwrap().remove("client_secret");
    for (name, value) in changes.as_object().unwrap() {
        expected[name] = value.clone();
    }
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(client.get(name), Some(value), "{name}");
    }
    assert_eq!(client.get("client_secret"), None);
}

fn without_legacy_fields(client: &Value) {
    assert_eq!(client.get("public"), None);
    assert_eq!(client.get("type"), None);
}

#[tokio::test]
async fn checks_redirect_uris_again_when_the_application_type_changes() {
    let server = setup().await;
    let created = create(
        &server,
        json!({
            "application_type": "native",
            "redirect_uris": ["com.example.desktop:/callback"],
            "token_endpoint_auth_method": "client_secret_post",
        }),
    )
    .await;
    assert_eq!(created["application_type"], "native");
    assert_eq!(created["token_endpoint_auth_method"], "client_secret_post");
    assert!(created["client_secret"].is_string());
    without_legacy_fields(&created);
    let refused = update(&server, &created, json!({ "application_type": "web" })).await;
    assert_eq!(refused.status(), 400);
    let web = json!({
        "application_type": "web",
        "redirect_uris": ["https://client.example.com/callback"],
    });
    let updated = assert_ok(&update(&server, &created, web.clone()).await);
    assert_eq!(updated["application_type"], "web");
    delete(&server, &created).await;

    let body = json!({
        "application_type": "native",
        "redirect_uris": ["com.example.admin:/callback"],
        "token_endpoint_auth_method": "client_secret_basic",
    });
    let created = server.admin_client(body).await;
    assert_eq!(created["application_type"], "native");
    assert!(created["client_secret"].is_string());
    let update = |update: Value| {
        let body = json!({ "client_id": created["client_id"], "update": update });
        server.as_user("adminUpdateOAuthClient", body)
    };
    let refused = update(json!({ "application_type": "web" }))
        .await
        .unwrap_err();
    assert_eq!(refused.error(), "invalid_redirect_uri");
    let updated = update(web).await.unwrap();
    assert_eq!(updated["application_type"], "web");
    without_legacy_fields(&updated);
    delete(&server, &created).await;
}

#[tokio::test]
async fn guards_the_scopes_of_client_credentials() {
    let server = setup().await;
    // No callback decides who may set them.
    let body = json!({
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["m2m:read"],
    });
    let refused = server.as_user("adminCreateOAuthClient", body).await;
    assert_eq!(refused.unwrap_err().status, 401);

    let mut body = json!({
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "none",
        "client_credentials_scopes": ["m2m:read"],
    });
    let refused = server.as_user("adminCreateOAuthClient", body.clone()).await;
    assert_eq!(refused.unwrap_err().status, 400);
    body.as_object_mut()
        .unwrap()
        .remove("client_credentials_scopes");
    let public = server.admin_client(body).await;
    let update = json!({
        "client_id": public["client_id"],
        "update": { "client_credentials_scopes": ["m2m:read"] },
    });
    let refused = server.as_user("adminUpdateOAuthClient", update).await;
    assert_eq!(refused.unwrap_err().status, 400);
}

#[tokio::test]
async fn admins_cannot_change_clients_without_an_owner() {
    let server = setup().await;
    let client = server
        .admin_client(json!({ "redirect_uris": [REDIRECT] }))
        .await;
    let id = text(&client, "client_id");
    let orphaned = json!({ "userId": null, "referenceId": null });
    server
        .update("oauthClient", &[("clientId", id)], orphaned)
        .await;
    let body = json!({ "client_id": id, "update": { "client_name": "Cross-owner mutation" } });
    let refused = server.as_user("adminUpdateOAuthClient", body).await;
    assert_eq!(refused.unwrap_err().status, 401);
}

#[tokio::test]
async fn manages_the_clients_of_a_user() {
    let server = setup().await;
    let client = create(&server, json!({ "redirect_uris": [REDIRECT] })).await;
    let body = json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" });
    let public = create(&server, body).await;
    let mut body = ui();
    body["redirect_uris"] = json!([REDIRECT]);
    let described = create(&server, body).await;
    for created in [&client, &public, &described] {
        assert!(created["client_id"].is_string());
        assert_eq!(created["user_id"], server.user_id());
        assert_eq!(created.get("client_secret").is_some(), created != &public);
        assert!(created["client_id_issued_at"].is_i64());
    }

    let id = text(&client, "client_id");
    let path = format!("/oauth2/get-client?client_id={id}");
    assert_client(&assert_ok(&get(&server, &path).await), &client, json!({}));
    let id = text(&described, "client_id");
    let path = format!("/oauth2/public-client?client_id={id}");
    let mut expected = ui();
    expected["client_id"] = id.into();
    assert_client(&assert_ok(&get(&server, &path).await), &expected, json!({}));

    let clients = assert_ok(&get(&server, "/oauth2/get-clients").await);
    assert_eq!(clients.as_array().unwrap().len(), 3);
    assert_client(&clients[0], &client, json!({}));
    assert_client(&clients[1], &public, json!({}));

    // Neither the secret nor the authentication method can be updated.
    for ignored in [
        json!({ "token_endpoint_auth_method": "none" }),
        json!({ "client_secret": "bad_request" }),
    ] {
        let response = update(&server, &client, ignored).await;
        assert_client(&assert_ok(&response), &client, json!({}));
    }
    let change =
        json!({ "redirect_uris": [REDIRECT, "https://example.com/api/auth/callback/test"] });
    let updated = assert_ok(&update(&server, &client, change.clone()).await);
    assert_client(&updated, &client, change);

    let body = json!({ "client_id": client["client_id"] });
    let response = post(&server, "/oauth2/client/rotate-secret", body).await;
    let mut rotated = assert_ok(&response);
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));
    assert!(rotated["client_secret"].is_string());
    assert_ne!(rotated["client_secret"], client["client_secret"]);
    rotated.as_object_mut().unwrap().remove("client_secret");
    let mut expected = updated.clone();
    expected["updated_at"] = rotated["updated_at"].clone();
    expected
        .as_object_mut()
        .unwrap()
        .retain(|_, value| !value.is_null());
    assert_client(&rotated, &expected, json!({}));
    delete(&server, &client).await;
    let clients = assert_ok(&get(&server, "/oauth2/get-clients").await);
    assert_eq!(clients.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn describes_a_client_to_the_login_page() {
    let server = setup().await;
    let other = create(&server, json!({ "redirect_uris": [REDIRECT] })).await;
    let mut body = ui();
    body["redirect_uris"] = json!([REDIRECT]);
    let client = create(&server, body).await;
    let id = text(&client, "client_id");
    let expires = Utc::now().timestamp() + 60;
    let query = resign(&format!("client_id={id}&exp={expires}"), |_| {});
    let ask = |client: &Value| {
        let body = json!({ "client_id": client["client_id"], "oauth_query": query });
        post(&server, "/oauth2/public-client-prelogin", body)
    };
    let mut expected = ui();
    expected["client_id"] = id.into();
    assert_client(&assert_ok(&ask(&client).await), &expected, json!({}));
    assert_eq!(ask(&other).await.status(), 401);
}

#[tokio::test]
async fn manages_clients_that_sign_assertions() {
    const TRUSTED: &str = "https://trusted.example.com/.well-known/jwks.json";
    let origins = [
        "https://trusted.example.com",
        "https://trusted-updated.example.com",
    ];
    let server = Server::with(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(strings(&origins))),
        plugins: plugins(options()),
        ..Default::default()
    })
    .await;
    let mut key = Key::new("RS256").jwk();
    key["kid"] = "crud-inline-key".into();
    key["use"] = "sig".into();
    let body = |name: &str, value: Value| {
        let mut body = json!({
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
        });
        body[name] = value;
        body
    };
    let bare = post(&server, "/oauth2/create-client", body("jwks", json!([key]))).await;
    assert_eq!(bare.status(), 400);

    for (name, value, redirect) in [
        (
            "jwks",
            json!({ "keys": [key] }),
            "https://example.com/callback",
        ),
        (
            "jwks_uri",
            TRUSTED.into(),
            "https://trusted-updated.example.com/callback",
        ),
    ] {
        let client = create(&server, body(name, value.clone())).await;
        assert_eq!(client.get("client_secret"), None);
        assert_eq!(client["token_endpoint_auth_method"], "private_key_jwt");
        assert_eq!(client[name], value);
        let id = text(&client, "client_id");
        let path = format!("/oauth2/get-client?client_id={id}");
        assert_client(&assert_ok(&get(&server, &path).await), &client, json!({}));
        let clients = assert_ok(&get(&server, "/oauth2/get-clients").await);
        let mut clients = clients.as_array().unwrap().iter();
        let listed = clients.find(|listed| listed["client_id"] == id).unwrap();
        assert_client(listed, &client, json!({}));

        let changes = json!({ "client_name": "Updated", "redirect_uris": [REDIRECT, redirect] });
        let updated = assert_ok(&update(&server, &client, changes.clone()).await);
        assert_client(&updated, &client, changes);
        assert_eq!(updated[name], value);
        let rotated = post(
            &server,
            "/oauth2/client/rotate-secret",
            json!({ "client_id": id }),
        )
        .await;
        assert!((400..500).contains(&rotated.status()));
    }
}

#[tokio::test]
async fn refuses_to_change_trusted_clients() {
    const TRUSTED: &str = "trusted-client";
    let server = Server::new(OAuthOptions {
        cached_trusted_clients: vec![TRUSTED.into()],
        generate_client_id: Some(Callback(Arc::new(|| TRUSTED.into()))),
        ..options()
    })
    .await;
    let input = ApiInput::new().headers(server.headers());
    let input = input.body(json!({ "redirect_uris": [REDIRECT] }));
    let created = server.api("createOAuthClient", input).await.unwrap();
    assert_eq!(created["client_id"], TRUSTED);
    for (path, body) in [
        (
            "update-client",
            json!({ "client_id": TRUSTED, "update": { "client_name": "x" } }),
        ),
        ("client/rotate-secret", json!({ "client_id": TRUSTED })),
        ("delete-client", json!({ "client_id": TRUSTED })),
    ] {
        let refused = post(&server, &format!("/oauth2/{path}"), body).await;
        assert_error(&refused, 400, "invalid_client");
    }
}
