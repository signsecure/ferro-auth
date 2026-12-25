//! The public functions of `signed-query.test.ts` and
//! `utils/query-serialization.test.ts`

use better_auth_oauth_provider::signed_query::{
    SIGNED_QUERY_ISSUED_AT_PARAM, build_signed_oauth_query, get_signed_query_issued_at,
};
use better_auth_oauth_provider::utils::params::SearchParams;
use better_auth_oauth_provider::utils::{
    is_session_fresh_for_signed_query, remove_max_age_from_query, remove_prompt_from_query,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

fn query(text: &str) -> Value {
    json!(SearchParams::parse(text).to_query())
}

fn without_prompt(text: &str, prompt: &str) -> Value {
    json!(remove_prompt_from_query(&SearchParams::parse(text), prompt).to_query())
}

#[test]
fn ignores_signed_queries_that_do_not_declare_their_parameters() {
    let undeclared = build_signed_oauth_query("?client_id=client-a&sig=test-sig");
    assert_eq!(undeclared, None);
}

#[test]
fn converts_parameters_to_strings_and_arrays() {
    assert_eq!(
        query("client_id=abc&scope=openid"),
        json!({ "client_id": "abc", "scope": "openid" })
    );
    assert_eq!(
        query(
            "client_id=abc&resource=https://api.example.com&resource=https://other.example.com&scope=openid+profile"
        ),
        json!({
            "client_id": "abc",
            "resource": ["https://api.example.com", "https://other.example.com"],
            "scope": "openid profile",
        })
    );
    assert_eq!(query(""), json!({}));
}

#[test]
fn removes_a_prompt() {
    assert_eq!(
        without_prompt("client_id=abc&prompt=login consent&scope=openid", "login"),
        json!({ "client_id": "abc", "prompt": "consent", "scope": "openid" })
    );
    assert_eq!(
        without_prompt("client_id=abc&prompt=consent&scope=openid", "consent"),
        json!({ "client_id": "abc", "scope": "openid" })
    );
    assert_eq!(
        without_prompt(
            "prompt=login consent&resource=https://a.test&resource=https://b.test",
            "login"
        ),
        json!({ "prompt": "consent", "resource": ["https://a.test", "https://b.test"] })
    );
    assert_eq!(
        without_prompt("client_id=abc&prompt=consent", "login"),
        json!({ "client_id": "abc", "prompt": "consent" })
    );
    let original = SearchParams::parse("client_id=abc&prompt=login consent");
    remove_prompt_from_query(&original, "login");
    assert_eq!(original.get("prompt"), Some("login consent"));
}

#[test]
fn removes_the_maximum_age() {
    let original = SearchParams::parse("client_id=abc&max_age=0&prompt=login&scope=openid");
    let removed = remove_max_age_from_query(&original);
    assert_eq!(
        json!(removed.to_query()),
        json!({ "client_id": "abc", "prompt": "login", "scope": "openid" })
    );
    assert_eq!(original.get("max_age"), Some("0"));
}

#[test]
fn reads_when_a_query_was_signed() {
    let signed = format!("client_id=abc&{SIGNED_QUERY_ISSUED_AT_PARAM}=1777026004123");
    let issued_at = DateTime::from_timestamp_millis(1_777_026_004_123);
    assert_eq!(get_signed_query_issued_at(&signed), issued_at);
    assert_eq!(
        get_signed_query_issued_at("client_id=abc&exp=1777026604"),
        None
    );
    let invalid = format!("{SIGNED_QUERY_ISSUED_AT_PARAM}=not-a-number");
    assert_eq!(get_signed_query_issued_at(&invalid), None);
}

#[test]
fn compares_a_session_with_a_signed_query() {
    let issued_at: DateTime<Utc> = "2026-06-08T12:00:00Z".parse().unwrap();
    let is_fresh = |created_at| is_session_fresh_for_signed_query(created_at, Some(issued_at));
    assert!(is_fresh(Some(issued_at)));
    assert!(is_fresh(Some(issued_at + Duration::milliseconds(1))));
    assert!(!is_fresh(Some(issued_at - Duration::milliseconds(1))));
    assert!(!is_fresh(None));
    assert!(!is_session_fresh_for_signed_query(Some(issued_at), None));
}
