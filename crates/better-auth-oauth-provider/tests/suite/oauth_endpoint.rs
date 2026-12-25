//! `oauth-endpoint.test.ts`

use better_auth_oauth_provider::oauth_endpoint::{
    FieldErrorCode, FieldErrorCodes, OAuthEndpointError, is_missing_value_issue,
    map_issues_to_oauth_error,
};
use better_auth_oauth_provider::validation::{
    Issue, IssueCode, Schema, array, object, one_of, string, text_of,
};
use serde_json::{Value, json};

fn issues(schema: &Schema, value: Value) -> Vec<Issue> {
    schema.parse(Some(&value)).unwrap_err()
}

fn map(issues: &[Issue], codes: FieldErrorCodes) -> OAuthEndpointError {
    map_issues_to_oauth_error(issues, codes, "invalid_request")
}

fn error(error: &str, description: &str) -> OAuthEndpointError {
    OAuthEndpointError {
        error: error.into(),
        error_description: description.into(),
    }
}

#[test]
fn returns_the_default_error_without_issues() {
    assert_eq!(map(&[], &[]), error("invalid_request", "Invalid request."));
}

#[test]
fn honors_a_custom_default_error() {
    let issues = issues(&object(vec![("foo", string())]), json!({}));
    assert_eq!(
        map_issues_to_oauth_error(&issues, &[], "invalid_client_metadata"),
        error("invalid_client_metadata", "foo is required")
    );
}

#[test]
fn applies_one_error_to_missing_and_invalid_fields() {
    let schema = object(vec![("redirect_uris", array(string()).min(1))]);
    let codes: FieldErrorCodes = &[(
        "redirect_uris",
        FieldErrorCode::Always("invalid_redirect_uri"),
    )];
    for value in [json!({}), json!({ "redirect_uris": "nope" })] {
        assert_eq!(
            map(&issues(&schema, value), codes).error,
            "invalid_redirect_uri"
        );
    }
}

const GRANT_TYPES: &[&str] = &["authorization_code", "client_credentials", "refresh_token"];

#[test]
fn distinguishes_missing_from_invalid_fields() {
    let schema = object(vec![("grant_type", text_of(GRANT_TYPES))]);
    let codes: FieldErrorCodes = &[(
        "grant_type",
        FieldErrorCode::By {
            missing: Some("invalid_request"),
            invalid: Some("unsupported_grant_type"),
        },
    )];
    assert_eq!(
        map(&issues(&schema, json!({})), codes),
        error("invalid_request", "grant_type is required")
    );
    let invalid = issues(&schema, json!({ "grant_type": "password" }));
    assert_eq!(map(&invalid, codes).error, "unsupported_grant_type");
}

#[test]
fn accepts_an_error_for_only_one_case() {
    let hints = one_of(&["access_token", "refresh_token"]).optional();
    let schema = object(vec![("token_type_hint", hints)]);
    let codes: FieldErrorCodes = &[(
        "token_type_hint",
        FieldErrorCode::By {
            missing: None,
            invalid: Some("unsupported_token_type"),
        },
    )];
    let invalid = issues(&schema, json!({ "token_type_hint": "id_token" }));
    assert_eq!(map(&invalid, codes).error, "unsupported_token_type");
}

#[test]
fn describes_repeated_fields() {
    let schema = object(vec![("resource", string())]);
    let issues = issues(&schema, json!({ "resource": ["one", "two"] }));
    assert_eq!(
        map(&issues, &[]),
        error("invalid_request", "resource must not appear more than once")
    );
}

const RESPONSE_TYPE: FieldErrorCodes = &[(
    "response_type",
    FieldErrorCode::By {
        missing: None,
        invalid: Some("unsupported_response_type"),
    },
)];

#[test]
fn repeated_fields_get_the_default_error() {
    let schema = object(vec![("response_type", text_of(&["code"]).optional())]);
    let issues = issues(&schema, json!({ "response_type": ["code", "token"] }));
    assert_eq!(
        map(&issues, RESPONSE_TYPE),
        error(
            "invalid_request",
            "response_type must not appear more than once"
        )
    );
}

#[test]
fn unsupported_values_get_the_error_of_invalid_fields() {
    let schema = object(vec![("response_type", text_of(&["code"]).optional())]);
    let issues = issues(&schema, json!({ "response_type": "token" }));
    let result = map(&issues, RESPONSE_TYPE);
    assert_eq!(result.error, "unsupported_response_type");
    assert!(result.error_description.contains("response_type"));
}

// The contract of validation issues.

#[test]
fn reports_a_missing_text() {
    let issue = &issues(&object(vec![("grant_type", string())]), json!({}))[0];
    assert!(matches!(issue.code, IssueCode::InvalidType { .. }));
    assert!(issue.message.ends_with("received undefined"));
    assert!(is_missing_value_issue(issue));
}

#[test]
fn reports_a_repeated_text() {
    let schema = object(vec![("resource", string())]);
    let issue = &issues(&schema, json!({ "resource": ["a", "b"] }))[0];
    assert!(matches!(issue.code, IssueCode::InvalidType { .. }));
    assert!(issue.message.ends_with("received array"));
    assert!(!is_missing_value_issue(issue));
}

#[test]
fn reports_an_unsupported_value() {
    let schema = object(vec![("grant_type", text_of(&["authorization_code"]))]);
    let issue = &issues(&schema, json!({ "grant_type": "password" }))[0];
    assert!(matches!(issue.code, IssueCode::InvalidValue { .. }));
    assert!(!is_missing_value_issue(issue));
}
