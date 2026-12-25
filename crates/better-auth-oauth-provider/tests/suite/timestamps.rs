//! `utils/timestamps.test.ts`

use better_auth_oauth_provider::utils::{normalize_timestamp_value, resolve_session_auth_time};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

const MILLIS: i64 = 1_774_295_570_569;

fn date() -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(MILLIS)
}

#[test]
fn normalizes_timestamps() {
    assert_eq!(normalize_timestamp_value(&json!("1774295570569.0")), date());
    for invalid in [json!("not-a-date"), Value::Null, json!(9e15), json!("9e15")] {
        assert_eq!(normalize_timestamp_value(&invalid), None, "{invalid}");
    }
}

#[test]
fn reads_when_a_session_was_created() {
    for session in [
        json!({ "createdAt": "1774295570569.0" }),
        json!({ "session": { "created_at": MILLIS } }),
        json!(date()),
    ] {
        assert_eq!(resolve_session_auth_time(&session), date(), "{session}");
    }
    for session in [
        json!({ "updatedAt": MILLIS }),
        json!({ "session": { "updated_at": "1774295570569.0" } }),
    ] {
        assert_eq!(resolve_session_auth_time(&session), None, "{session}");
    }
}
