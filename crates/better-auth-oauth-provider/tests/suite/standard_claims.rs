//! `standard-claims.test.ts`

use better_auth_core::db::schema::User;
use better_auth_oauth_provider::standard_claims::resolve_standard_claim;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::*;

/// The given and the family name of a user with this name.
fn names(name: &str) -> (Option<Value>, Option<Value>) {
    let user: User = serde_json::from_value(json!({
        "id": "user-id",
        "name": name,
        "email": "ada@example.com",
        "emailVerified": true,
        "image": null,
        "createdAt": Utc::now(),
        "updatedAt": Utc::now(),
    }))
    .unwrap();
    (
        resolve_standard_claim("given_name", &user),
        resolve_standard_claim("family_name", &user),
    )
}

#[test]
fn splits_a_display_name() {
    let split = |given: &str, family: &str| (Some(json!(given)), Some(json!(family)));
    assert_eq!(names("Ada Lovelace"), split("Ada", "Lovelace"));
    assert_eq!(names("Ada King Lovelace"), split("Ada King", "Lovelace"));
}

#[tokio::test]
async fn describes_a_stored_user_without_a_name() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let scope = "openid profile email";
    let before = server.tokens(&client, scope, &[]).await;
    // The own schema of the server requires a name. Others do not.
    let database = server.sqlite.as_ref().unwrap();
    let nullable = r#"
        ALTER TABLE "user" DROP COLUMN "name";
        ALTER TABLE "user" ADD COLUMN "name" TEXT;
    "#;
    database.execute_batch(nullable).await.unwrap();
    let user = server.record("user", &[]).await.unwrap();
    assert_eq!(user["name"], Value::Null);

    let after = server.tokens(&client, scope, &[]).await;
    for tokens in [&before, &after] {
        let info = server.userinfo(text(tokens, "access_token")).await;
        let info = assert_ok(&info);
        assert_eq!(info["sub"], server.user_id());
        assert_eq!(info["email"], server.test_user.email);
        for name in ["name", "given_name", "family_name"] {
            assert_eq!(info.get(name), None, "{name}");
        }
    }
}

#[test]
fn omits_both_names_without_a_family_name() {
    for name in ["Ada", "", "   "] {
        assert_eq!(names(name), (None, None), "{name:?}");
    }
}
