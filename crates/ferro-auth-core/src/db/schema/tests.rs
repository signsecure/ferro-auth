//! Ported from `packages/core/src/db/schema/schema.test.ts`.

use serde_json::json;

use super::*;
use crate::db::{from_record, to_record};

#[test]
fn rejects_a_session_without_a_user_id() {
    let result = serde_json::from_value::<Session>(json!({
        "id": "session-id",
        "expiresAt": "2030-01-01T00:00:00.000Z",
        "token": "session-token",
        "ipAddress": null,
        "userAgent": null,
    }));
    assert!(result.unwrap_err().to_string().contains("userId"));
}

#[test]
fn rejects_an_account_without_a_user_id() {
    let result = serde_json::from_value::<Account>(json!({
        "id": "account-id",
        "providerId": "credential",
        "accountId": "account-id",
    }));
    assert!(result.unwrap_err().to_string().contains("userId"));
}

#[test]
fn coerces_a_numeric_user_id_to_a_string() {
    let session: Session = serde_json::from_value(json!({
        "id": "session-id",
        "userId": 42,
        "expiresAt": "2030-01-01T00:00:00.000Z",
        "token": "session-token",
        "ipAddress": null,
        "userAgent": null,
    }))
    .unwrap();
    assert_eq!(session.user_id, "42");
}

#[test]
fn flattens_additional_fields() {
    let json = json!({
        "id": "user-id",
        "createdAt": "2030-01-01T00:00:00.000Z",
        "updatedAt": "2030-01-01T00:00:00.120Z",
        "email": "ada@example.com",
        "emailVerified": true,
        "name": "Ada",
        "image": null,
        "role": "admin",
    });
    let user: User = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(user.additional_fields["role"], "admin");
    assert_eq!(user.additional_fields.len(), 1);
    assert_eq!(serde_json::to_value(&user).unwrap(), json);
}

#[test]
fn converts_models_to_records_and_back() {
    let account: Account = serde_json::from_value(json!({
        "id": "account-id",
        "providerId": "google",
        "accountId": "sub",
        "userId": "user-id",
        "accessTokenExpiresAt": "2030-01-01T00:00:00.000Z",
    }))
    .unwrap();
    let mut expected = account.clone();
    let record = to_record(&account).unwrap();
    assert_eq!(record["providerId"].as_str(), Some("google"));
    // JSON keeps milliseconds only.
    for date in [&mut expected.created_at, &mut expected.updated_at] {
        *date = chrono::DateTime::from_timestamp_millis(date.timestamp_millis()).unwrap();
    }
    assert_eq!(from_record::<Account>(record).unwrap(), expected);
}

#[test]
fn hides_credentials_in_debug_output() {
    use crate::utils::redact::testing::{SENTINEL, assert_redacted};

    let date = "2030-01-01T00:00:00.000Z";
    let account: Account = serde_json::from_value(json!({
        "id": "id", "userId": "user", "accountId": "sub", "providerId": "google",
        "accessToken": SENTINEL, "refreshToken": SENTINEL, "idToken": SENTINEL,
        "password": SENTINEL, "customToken": SENTINEL,
    }))
    .unwrap();
    let debug = assert_redacted(&account);
    assert!(debug.contains("access_token: Some([redacted])"), "{debug}");
    assert!(debug.contains("google") && debug.contains("customToken"));

    let session: Session = serde_json::from_value(json!({
        "id": "id", "userId": "user", "expiresAt": date, "token": SENTINEL,
        "customToken": SENTINEL,
    }))
    .unwrap();
    assert_redacted(&session);

    let verification: Verification = serde_json::from_value(json!({
        "id": "id", "expiresAt": date, "value": SENTINEL,
        "identifier": format!("reset-password:{SENTINEL}"), "customToken": SENTINEL,
    }))
    .unwrap();
    assert_redacted(&verification);

    let user: User = serde_json::from_value(json!({
        "id": "id", "email": "ada@example.com", "name": "Ada", "twoFactorSecret": SENTINEL,
    }))
    .unwrap();
    assert!(assert_redacted(&user).contains("twoFactorSecret"));
}
