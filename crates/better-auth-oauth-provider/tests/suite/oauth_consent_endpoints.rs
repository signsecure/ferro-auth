//! `oauthConsent/endpoints.test.ts`

use better_auth::test_utils::TestResponse;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::*;

async fn store(server: &Server, client: &Value, user_id: &str, scopes: &[&str]) -> Value {
    let consent = json!({
        "clientId": client["client_id"],
        "userId": user_id,
        "scopes": scopes,
        "createdAt": Utc::now(),
        "updatedAt": Utc::now(),
    });
    server.insert("oauthConsent", consent).await
}

async fn post(server: &Server, path: &str, body: Value) -> TestResponse {
    server.post(path, body).headers(&server.headers()).await
}

async fn list(server: &Server) -> Vec<Value> {
    let response = server
        .get("/oauth2/get-consents")
        .headers(&server.headers())
        .await;
    assert_ok(&response).as_array().unwrap().clone()
}

#[tokio::test]
async fn manages_the_consents_of_a_user() {
    let server = Server::new(options()).await;
    let any = server.client(false).await;
    let limited = server
        .admin_client(json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "scope": "openid profile",
        }))
        .await;
    assert_eq!(limited["scope"], "openid profile");
    let user = server.user_id();
    let first = store(&server, &any, &user, &["profile"]).await;
    let second = store(&server, &limited, &user, &["openid", "profile"]).await;
    let (first_id, second_id) = (text(&first, "id"), text(&second, "id"));

    let found = server
        .get("/oauth2/get-consent")
        .query("id", first_id)
        .headers(&server.headers())
        .await;
    let found = assert_ok(&found);
    for field in ["id", "clientId", "userId", "scopes"] {
        assert_eq!(found[field], first[field], "{field}");
    }
    let ids: Vec<_> = list(&server)
        .await
        .iter()
        .map(|it| it["id"].clone())
        .collect();
    assert_eq!(ids, [first["id"].clone(), second["id"].clone()]);

    let update = |id: &str, scopes: &[&str]| json!({ "id": id, "update": { "scopes": scopes } });
    let path = "/oauth2/update-consent";
    let refused = post(&server, path, update(second_id, &["email"])).await;
    assert_eq!(refused.status(), 400);
    let updated = post(&server, path, update(first_id, &["email"])).await;
    assert_eq!(assert_ok(&updated)["scopes"], json!(["email"]));

    let deleted = post(&server, "/oauth2/delete-consent", json!({ "id": first_id })).await;
    assert_eq!(assert_ok(&deleted), Value::Null);
    let remaining = list(&server).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["id"], second["id"]);
}

#[tokio::test]
async fn refuses_changes_to_the_consent_of_another_user() {
    let server = Server::new(options()).await;
    let client = server.client(false).await;
    let sign_up = json!({
        "email": "other-consent-owner@test.com",
        "password": "password123",
        "name": "Other Consent Owner",
    });
    let other = assert_ok(&server.post("/sign-up/email", sign_up).await);
    let consent = store(&server, &client, text(&other["user"], "id"), &["profile"]).await;
    let body = json!({ "id": consent["id"], "update": { "scopes": ["profile"] } });
    let refused = post(&server, "/oauth2/update-consent", body).await;
    assert_eq!(refused.status(), 401);
}
