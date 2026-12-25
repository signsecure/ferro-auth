//! OAuth error responses.

use better_auth_core::error::{ApiError, Error};
use http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

/// The challenge for clients that authenticate with a secret.
pub(crate) const BASIC_CHALLENGE: &str = "Basic realm=\"oauth\"";

/// An OAuth error body with a status.
pub(crate) fn oauth_api_error(
    status: StatusCode,
    error: &str,
    description: impl AsRef<str>,
) -> ApiError {
    let body = json!({ "error": error, "error_description": description.as_ref() });
    ApiError::from_status(status, Some(body))
}

/// An OAuth error with a status.
pub(crate) fn oauth_error(status: StatusCode, error: &str, description: impl AsRef<str>) -> Error {
    oauth_api_error(status, error, description).into()
}

/// A `400` OAuth error.
pub(crate) fn bad_request(error: &str, description: impl AsRef<str>) -> Error {
    oauth_error(StatusCode::BAD_REQUEST, error, description)
}

/// An error without a body.
pub(crate) fn status_error(status: StatusCode) -> Error {
    ApiError::from_status(status, None).into()
}

/// The error of a request without the required session.
pub(crate) fn unauthorized() -> Error {
    status_error(StatusCode::UNAUTHORIZED)
}

/// The headers of an authentication challenge that browsers may read.
pub(crate) fn challenge_headers(challenge: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(challenge) = HeaderValue::from_str(challenge) {
        headers.insert(WWW_AUTHENTICATE, challenge);
    }
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate"),
    );
    headers
}

/// The value of `error` in the body of an API error.
pub(crate) fn error_field<'a>(error: &'a ApiError, field: &str) -> Option<&'a str> {
    error.body.as_ref()?.get(field)?.as_str()
}
