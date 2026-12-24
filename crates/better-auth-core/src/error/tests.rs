//! Ported from `packages/core/src/error/index.test.ts`.

use std::error::Error as _;
use std::sync::Arc;

use http::StatusCode;
use serde_json::json;

use super::*;

const FAILED: RawError = RawError::new("FAILED", "Failed");

#[test]
fn keeps_the_cause_on_the_error_and_out_of_the_serialized_body() {
    let cause: SharedError = Arc::new(MessageError("Connection timeout".into()));
    let error = ApiError::from(StatusCode::INTERNAL_SERVER_ERROR, FAILED).with_cause(cause.clone());

    assert!(Arc::ptr_eq(error.cause.as_ref().unwrap(), &cause));
    assert_eq!(error.source().unwrap().to_string(), "Connection timeout");
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        json!({ "code": "FAILED", "message": "Failed" })
    );
}

#[test]
fn does_not_add_a_cause_when_none_is_given() {
    let error = ApiError::from(StatusCode::BAD_REQUEST, FAILED);

    assert!(error.cause.is_none());
    assert!(error.source().is_none());
    assert_eq!(
        error.body,
        Some(json!({ "code": "FAILED", "message": "Failed" }))
    );
    assert!(error.body.unwrap().get("cause").is_none());
}

#[test]
fn moves_a_cause_out_of_the_body() {
    let error = ApiError::from_status(
        StatusCode::BAD_REQUEST,
        Some(json!({
            "code": "FAILED",
            "message": "Failed",
            "cause": "connect postgres://admin:hunter2@db",
            "retryAfter": 5,
            "details": { "cause": "nested, so it is shown" },
        })),
    );
    let public = json!({
        "code": "FAILED",
        "message": "Failed",
        "retryAfter": 5,
        "details": { "cause": "nested, so it is shown" },
    });
    assert_eq!(error.body.as_ref(), Some(&public));
    assert_eq!(serde_json::to_value(&error).unwrap(), public);
    assert_eq!(
        error.source().unwrap().to_string(),
        "connect postgres://admin:hunter2@db"
    );
}

#[test]
fn keeps_a_structured_cause_on_the_server() {
    let cause = json!({ "query": "select 1", "params": ["hunter2"] });
    let error = ApiError::from_status(
        StatusCode::INTERNAL_SERVER_ERROR,
        Some(json!({ "message": "Failed", "cause": cause })),
    );
    assert_eq!(
        serde_json::to_string(&error).unwrap(),
        r#"{"message":"Failed"}"#
    );
    let kept = error.cause.as_ref().unwrap();
    assert_eq!(kept.downcast_ref(), Some(&BodyCause(cause)));

    let error = ApiError::from_status(StatusCode::OK, Some(json!({ "cause": null })));
    assert!(error.cause.is_none());
    assert_eq!(error.body, Some(json!({})));
}

#[test]
fn excludes_a_cause_added_to_the_body_later() {
    let public = json!({ "code": "FAILED", "message": "Failed", "custom": [1] });
    for mut error in [
        ApiError::from(StatusCode::BAD_REQUEST, FAILED),
        ApiError::from_status(
            StatusCode::BAD_REQUEST,
            Some(json!({ "code": "FAILED", "message": "Failed" })),
        ),
    ] {
        let body = error.body.as_mut().unwrap();
        body["custom"] = json!([1]);
        body["cause"] = json!({ "password": "hunter2" });
        assert_eq!(serde_json::to_value(&error).unwrap(), public);
        assert_eq!(error.public_body().as_deref(), Some(&public));
        assert!(!format!("{error:?}").contains("hunter2"));
    }
}

#[test]
fn serializes_bodies_that_are_not_objects() {
    for body in [None, Some(json!("cause")), Some(json!(["cause"]))] {
        let error = ApiError::from_status(StatusCode::BAD_REQUEST, body.clone());
        assert_eq!(serde_json::to_value(&error).unwrap(), json!(body));
    }
}

#[test]
fn hides_header_values_in_debug_output() {
    let mut headers = http::HeaderMap::new();
    headers.insert("set-cookie", "session_token=sentinel".parse().unwrap());
    let mut error = ApiError::from(StatusCode::FOUND, FAILED).with_headers(headers.clone());
    error.response_headers = Some(Box::new(headers));
    for debug in [format!("{error:?}"), format!("{error:#?}")] {
        assert!(debug.contains("set-cookie"));
        assert!(!debug.contains("sentinel"), "{debug}");
    }
}

#[test]
fn base_error_codes_name_themselves() {
    assert_eq!(BaseErrorCodes::ALL.len(), 50);
    assert_eq!(BASE_ERROR_CODES.USER_NOT_FOUND.code, "USER_NOT_FOUND");
    assert_eq!(BASE_ERROR_CODES.USER_NOT_FOUND.message, "User not found");
    assert_eq!(
        BASE_ERROR_CODES.USER_NOT_FOUND.to_string(),
        "USER_NOT_FOUND"
    );
    assert_eq!(
        BaseErrorCodes::get("SESSION_EXPIRED"),
        Some(BASE_ERROR_CODES.SESSION_EXPIRED)
    );
    assert_eq!(BaseErrorCodes::get("NOPE"), None);
}

#[test]
fn error_codes_only_hold_uppercase_letters_and_underscores() {
    assert!(is_valid_error_code("USER_NOT_FOUND"));
    assert!(!is_valid_error_code("userNotFound"));
    assert!(!is_valid_error_code("TOTP_2FA"));
}

#[test]
fn recognizes_api_errors_through_the_crate_error() {
    let api = ApiError::from(StatusCode::NOT_FOUND, FAILED);
    assert!(is_api_error(&api));
    assert!(is_api_error(&Error::from(api.clone())));
    assert!(is_api_error(&Error::other(api)));
    assert!(!is_api_error(&BetterAuthError::new("nope")));
}

#[test]
fn status_names_round_trip() {
    for code in 100..600 {
        let status = StatusCode::from_u16(code).unwrap();
        if let Some(name) = status_name(status) {
            assert_eq!(status_from_name(name), Some(status));
        }
    }
    assert_eq!(status_name(StatusCode::BAD_REQUEST), Some("BAD_REQUEST"));
}
