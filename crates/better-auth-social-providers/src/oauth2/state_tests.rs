//! Ported from `packages/better-auth/src/oauth2/state.test.ts`, see
//! <https://github.com/better-auth/better-auth/issues/9215>.

use std::sync::Arc;

use better_auth_adapters::MemoryDb;
use better_auth_core::env::{Logger, LoggerOptions};
use better_auth_core::types::{AuthContext, BaseUrlConfig, BetterAuthOptions, OnApiErrorOptions};

use super::*;

/// Where a callback leads whose state cannot be read because of `error`.
fn redirect(error: impl Into<Error>, configured_error_url: Option<&str>) -> String {
    let options = Arc::new(BetterAuthOptions {
        base_url: Some(BaseUrlConfig::Static("http://localhost:3000".into())),
        on_api_error: OnApiErrorOptions {
            error_url: configured_error_url.map(Into::into),
            ..Default::default()
        },
        logger: Some(Logger::new(LoggerOptions {
            disabled: true,
            ..Default::default()
        })),
        ..Default::default()
    });
    let adapter = MemoryDb::default().adapter(options.clone()).unwrap();
    let mut context = AuthContext::new(options, adapter).unwrap();
    context.base_url = "http://localhost:3000/api/auth".into();
    let ctx = AuthEndpointContext::new(Arc::new(context));

    let error = state_redirect(&ctx, error.into());

    let error = error.as_api_error().unwrap();
    assert_eq!(error.status, StatusCode::FOUND);
    error.headers["location"].to_str().unwrap().to_owned()
}

fn maps(code: StateErrorCode, expected: &str) {
    let location = redirect(StateError::new(code, code.as_str()), None);
    assert!(
        location.contains(&format!("error={expected}")),
        "{location}"
    );
    assert!(!location.contains("please_restart_the_process"));
}

#[test]
fn maps_state_error_state_not_found_to_error_state_not_found() {
    maps(StateErrorCode::NotFound, "state_not_found");
}

#[test]
fn maps_state_error_state_invalid_to_error_state_invalid() {
    maps(StateErrorCode::Invalid, "state_invalid");
}

#[test]
fn maps_state_error_state_mismatch_to_error_state_mismatch() {
    maps(StateErrorCode::Mismatch, "state_mismatch");
}

#[test]
fn maps_state_error_state_security_mismatch_to_error_state_mismatch() {
    maps(StateErrorCode::SecurityMismatch, "state_mismatch");
}

#[test]
fn maps_an_unexpected_failure_to_internal_server_error() {
    let location = redirect(Error::msg("boom"), None);
    assert!(
        location.contains("error=internal_server_error"),
        "{location}"
    );
}

#[test]
fn appends_error_with_an_ampersand_when_the_error_url_already_has_a_query_string() {
    let error = StateError::new(StateErrorCode::Invalid, "state_invalid");
    assert_eq!(
        redirect(error, Some("https://example.com/error?foo=bar")),
        "https://example.com/error?foo=bar&error=state_invalid"
    );
}

/// See <https://github.com/better-auth/better-auth/issues/10022>.
#[test]
fn appends_error_parameters_before_the_url_fragment() {
    let error = StateError::new(StateErrorCode::Invalid, "state_invalid");
    assert_eq!(
        redirect(error, Some("https://example.com/error?source=oauth#retry")),
        "https://example.com/error?source=oauth&error=state_invalid#retry"
    );
}

/// See <https://github.com/better-auth/better-auth/issues/5467>.
#[test]
fn prefers_the_recovered_per_flow_error_url_and_appends_with_an_ampersand_when_it_has_a_query() {
    let error = StateError::new(StateErrorCode::SecurityMismatch, "State mismatch")
        .with_error_url(Some("/oauth-error?source=expo".into()));
    assert_eq!(
        redirect(error, None),
        "/oauth-error?source=expo&error=state_mismatch"
    );
}

#[test]
fn falls_back_to_the_default_error_url_when_the_recovered_url_is_empty() {
    let error = StateError::new(StateErrorCode::SecurityMismatch, "State mismatch")
        .with_error_url(Some(String::new()));
    assert_eq!(
        redirect(error, None),
        "http://localhost:3000/api/auth/error?error=state_mismatch"
    );
}
