//! Port of `packages/better-auth/src/utils/request.test.ts` plus misc utils tests
//! (time, date, id, json, state).

use better_auth_utils::date::{DateUnit, get_date};
use better_auth_utils::id::generate_id;
use better_auth_utils::json::{is_iso8601_utc_date, safe_json_parse};
use better_auth_utils::request::{CloneableRequest, parse_request_headers, safe_clone_request};
use better_auth_utils::state::get_auth_state_verification_identifier;
use better_auth_utils::time::{ms, sec};
use http::{HeaderMap, HeaderValue, Method};

#[test]
fn safe_clone_request_returns_bodyless_request_when_cloning_throws() {
    let mut request =
        CloneableRequest::new(Method::POST, "http://localhost/clone-throws").with_body("{}");
    request.body_locked = true;

    let fallback = safe_clone_request(Some(&request)).unwrap();
    assert_eq!(fallback.method, Method::POST);
    assert_eq!(fallback.url, "http://localhost/clone-throws");
    assert_eq!(fallback.body_as_str().unwrap(), "");
}

#[test]
fn safe_clone_request_clones_body_when_unlocked() {
    let request = CloneableRequest::new(Method::POST, "http://localhost/ok").with_body("{}");
    let cloned = safe_clone_request(Some(&request)).unwrap();
    assert_eq!(cloned.body_as_str().unwrap(), "{}");
    assert!(safe_clone_request(None).is_none());
}

#[test]
fn parse_request_headers_extracts_fields() {
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("origin", HeaderValue::from_static("https://example.com"));
    headers.insert("user-agent", HeaderValue::from_static("test-agent"));
    headers.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    headers.append("x-forwarded-for", HeaderValue::from_static("5.6.7.8"));
    let parsed = parse_request_headers(&headers);
    assert_eq!(parsed.host.as_deref(), Some("example.com"));
    assert_eq!(parsed.origin.as_deref(), Some("https://example.com"));
    assert_eq!(parsed.user_agent.as_deref(), Some("test-agent"));
    assert_eq!(parsed.forwarded_for.as_deref(), Some("1.2.3.4, 5.6.7.8"));
}

#[test]
fn time_ms_and_sec_parsing() {
    assert_eq!(ms("1d").unwrap(), 86_400_000.0);
    assert_eq!(ms("2 hours").unwrap(), 7_200_000.0);
    assert_eq!(ms("30s").unwrap(), 30_000.0);
    assert_eq!(ms("2 hours ago").unwrap(), -7_200_000.0);
    assert_eq!(sec("7d").unwrap(), 604_800);
    assert_eq!(sec("1h").unwrap(), 3_600);
    assert_eq!(sec("30m").unwrap(), 1_800);
    assert_eq!(sec("60s").unwrap(), 60);
    assert_eq!(sec("60").unwrap(), 60);
    assert_eq!(sec("-30s").unwrap(), -30);
    assert_eq!(sec("2 hours ago").unwrap(), -7_200);
    assert!(ms("+2 hours ago").is_err());
    assert!(ms("invalid").is_err());
    // Non-ASCII digits must be rejected
    assert!(ms("١٠s").is_err());
}

#[test]
fn misc_date_id_json_state() {
    let future = get_date(60, DateUnit::Sec);
    assert!(future > chrono::Utc::now());

    let id = generate_id(None);
    assert_eq!(id.len(), 32);
    assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(generate_id(Some(0)).len(), 32);
    assert_eq!(generate_id(Some(16)).len(), 16);

    assert!(is_iso8601_utc_date("2025-01-02T03:04:05.123Z"));
    assert!(!is_iso8601_utc_date("not-a-date"));
    assert!(!is_iso8601_utc_date("٢٠٢٥-01-02T03:04:05Z"));

    let parsed: serde_json::Value = safe_json_parse(r#"{"ok":true}"#).unwrap();
    assert_eq!(parsed["ok"], true);
    assert!(safe_json_parse::<serde_json::Value>("not-json").is_none());

    assert_eq!(
        get_auth_state_verification_identifier("abc123"),
        "auth-state:abc123"
    );
}
