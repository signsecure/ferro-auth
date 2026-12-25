//! Client secrets that expire.

use better_auth::api::ApiInput;
use better_auth_oauth_provider::types::{Expiration, OAuthOptions};
use chrono::{Duration, Utc};
use serde_json::{Value, json};

use super::common::*;

const GRANT: [(&str, &str); 1] = [("grant_type", "client_credentials")];

fn provider_options() -> OAuthOptions {
    OAuthOptions {
        scopes: Some(strings(&["openid", "read"])),
        allow_dynamic_client_registration: true,
        client_privileges: everyone(),
        ..options()
    }
}

fn with_lifetime(seconds: i64) -> OAuthOptions {
    OAuthOptions {
        client_registration_client_secret_expiration: Some(Expiration::Seconds(seconds)),
        ..provider_options()
    }
}

fn machine(extra: Value) -> Value {
    let mut body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["read"],
    });
    let extra = extra.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(extra);
    body
}

async fn stored(server: &Server, client: &Value) -> Value {
    let id = text(client, "client_id");
    server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap()
}

/// What the server says about the client after it read it again.
async fn reloaded(server: &Server, client: &Value) -> Value {
    let input = ApiInput::new()
        .headers(server.headers())
        .query("client_id", text(client, "client_id"));
    server.api("getOAuthClient", input).await.unwrap()
}

async fn expire(server: &Server, client: &Value) {
    let id = text(client, "client_id");
    let past = json!({ "expiresAt": Utc::now() - Duration::seconds(1) });
    server
        .update("oauthClient", &[("clientId", id)], past)
        .await;
}

async fn rotate(server: &Server, client: &Value) -> Result<Value, Failure> {
    let body = json!({ "client_id": client["client_id"] });
    server.as_user("rotateClientSecret", body).await
}

async fn set(server: &Server, client: &Value, update: Value) -> Result<Value, Failure> {
    let body = json!({ "client_id": client["client_id"], "update": update });
    server.as_user("adminUpdateOAuthClient", body).await
}

async fn assert_expired(server: &Server, client: &Value) {
    let response = server.token_as(client, &GRANT).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert_eq!(description, "client_secret has expired");
    let introspected = server.introspect(client, "unknown").await;
    assert_error(&introspected, 400, "invalid_client");
    // Whoever does not know the secret does not learn that it has expired.
    let mut wrong = client.clone();
    wrong["client_secret"] = "wrong".into();
    let response = server.token_as(&wrong, &GRANT).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert_eq!(description, "invalid client_secret");
}

#[tokio::test]
async fn keeps_and_enforces_the_date_an_admin_chose() {
    let server = Server::new(provider_options()).await;
    let date = Utc::now().timestamp() + 3600;
    for value in [json!(date), json!(date.to_string())] {
        let body = machine(json!({ "client_secret_expires_at": value }));
        let client = server.admin_client(body).await;
        assert_eq!(client["client_secret_expires_at"], date);
        let stored = stored(&server, &client).await;
        let expires_at = text(&stored, "expiresAt");
        let expires_at: chrono::DateTime<Utc> = expires_at.parse().unwrap();
        assert_eq!(expires_at.timestamp(), date);
        let reloaded = reloaded(&server, &client).await;
        assert_eq!(reloaded["client_secret_expires_at"], date);
        assert_ok(&server.token_as(&client, &GRANT).await);
        expire(&server, &client).await;
        assert_expired(&server, &client).await;
    }

    let forever = server.admin_client(machine(json!({}))).await;
    assert_eq!(forever["client_secret_expires_at"], 0);
    assert!(stored(&server, &forever).await["expiresAt"].is_null());
    assert_ok(&server.token_as(&forever, &GRANT).await);
}

#[tokio::test]
async fn enforces_the_lifetime_of_registered_secrets() {
    let server = Server::new(with_lifetime(600)).await;
    let body = json!({ "redirect_uris": ["https://client.example.com/callback"] });
    let response = server
        .post("/oauth2/register", body)
        .headers(&server.headers())
        .await;
    let client = response.json();
    let expires_at = client["client_secret_expires_at"].as_i64().unwrap();
    let remaining = expires_at - Utc::now().timestamp();
    assert!((590..=600).contains(&remaining), "{remaining}");
    let known = reloaded(&server, &client).await;
    assert_eq!(known["client_secret_expires_at"], expires_at);
    let introspected = server.introspect(&client, "unknown").await;
    assert_eq!(introspected.json()["active"], false);

    expire(&server, &client).await;
    let introspected = server.introspect(&client, "unknown").await;
    let description = assert_error(&introspected, 401, "invalid_client");
    assert_eq!(description, "client_secret has expired");
}

#[tokio::test]
async fn a_rotated_secret_expires_later() {
    let server = Server::new(with_lifetime(7200)).await;
    let soon = Utc::now().timestamp() + 60;
    let body = machine(json!({ "client_secret_expires_at": soon }));
    let client = server.admin_client(body).await;
    expire(&server, &client).await;
    let rotated = rotate(&server, &client).await.unwrap();
    let expires_at = rotated["client_secret_expires_at"].as_i64().unwrap();
    let remaining = expires_at - Utc::now().timestamp();
    assert!((7190..=7200).contains(&remaining), "{remaining}");
    let known = reloaded(&server, &client).await;
    assert_eq!(known["client_secret_expires_at"], expires_at);
    assert_ok(&server.token_as(&rotated, &GRANT).await);
    let old = server.token_as(&client, &GRANT).await;
    assert_error(&old, 400, "invalid_client");

    // A secret that never expires stays that way.
    let client = server.admin_client(machine(json!({}))).await;
    let rotated = rotate(&server, &client).await.unwrap();
    assert_eq!(rotated["client_secret_expires_at"], 0);
}

#[tokio::test]
async fn a_rotation_without_a_lifetime_keeps_the_date() {
    let server = Server::new(provider_options()).await;
    let date = Utc::now().timestamp() + 3600;
    let body = machine(json!({ "client_secret_expires_at": date }));
    let client = server.admin_client(body).await;
    let rotated = rotate(&server, &client).await.unwrap();
    assert_eq!(rotated["client_secret_expires_at"], date);
    assert_ok(&server.token_as(&rotated, &GRANT).await);

    // Its owner cannot extend what an admin decided.
    expire(&server, &client).await;
    let refused = rotate(&server, &client).await.unwrap_err();
    assert_eq!((refused.status, refused.error()), (400, "invalid_client"));
    let later = date + 3600;
    let update = json!({ "client_secret_expires_at": later });
    let updated = set(&server, &client, update).await.unwrap();
    assert_eq!(updated["client_secret_expires_at"], later);
    let rotated = rotate(&server, &client).await.unwrap();
    assert_eq!(rotated["client_secret_expires_at"], later);
    assert_ok(&server.token_as(&rotated, &GRANT).await);
}

#[tokio::test]
async fn an_admin_changes_and_removes_the_date() {
    let server = Server::new(provider_options()).await;
    let client = server.admin_client(machine(json!({}))).await;
    let date = Utc::now().timestamp() + 60;
    let update = json!({ "client_secret_expires_at": date });
    let updated = set(&server, &client, update).await.unwrap();
    assert_eq!(updated["client_secret_expires_at"], date);
    // Other changes keep it.
    let update = json!({ "client_name": "Renamed" });
    let updated = set(&server, &client, update).await.unwrap();
    assert_eq!(updated["client_secret_expires_at"], date);
    let update = json!({ "client_secret_expires_at": 0 });
    let updated = set(&server, &client, update).await.unwrap();
    assert_eq!(updated["client_secret_expires_at"], 0);
    assert!(stored(&server, &client).await["expiresAt"].is_null());

    for unusable in [json!("soon"), json!("-1"), json!(-1), json!(1.5)] {
        let body = json!({ "client_secret_expires_at": unusable });
        for refused in [
            set(&server, &client, body.clone()).await,
            server
                .as_user("adminCreateOAuthClient", machine(body.clone()))
                .await,
        ] {
            let refused = refused.unwrap_err();
            let error = (refused.status, refused.error());
            assert_eq!(error, (400, "invalid_client_metadata"), "{body}");
        }
    }
}

#[tokio::test]
async fn only_an_admin_chooses_the_date_of_a_secret() {
    let server = Server::new(provider_options()).await;
    let date = Utc::now().timestamp() + 60;
    let body = json!({
        "redirect_uris": ["https://client.example.com/callback"],
        "client_secret_expires_at": date,
    });
    let client = server.as_user("createOAuthClient", body.clone()).await;
    assert_eq!(client.unwrap()["client_secret_expires_at"], 0);

    let mut limited = body;
    limited["grant_types"] = json!(["authorization_code"]);
    let client = server.admin_client(limited).await;
    let update = json!({ "client_secret_expires_at": 0, "client_name": "Renamed" });
    let body = json!({ "client_id": client["client_id"], "update": update });
    let updated = server.as_user("updateOAuthClient", body).await.unwrap();
    assert_eq!(updated["client_name"], "Renamed");
    assert_eq!(updated["client_secret_expires_at"], date);

    // A client without a secret has no date.
    let public = json!({
        "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none",
        "client_secret_expires_at": date,
    });
    let client = server.admin_client(public).await;
    assert_eq!(client.get("client_secret_expires_at"), None);
    assert!(stored(&server, &client).await["expiresAt"].is_null());
}
