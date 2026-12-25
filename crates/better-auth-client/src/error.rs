//! Error and response types for `better-auth-client`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Details of a non-2xx HTTP response stored behind a `Box` inside [`ClientError::Http`]
/// so `Result<T, ClientError>` stays small even when `serde_json/preserve_order` is active.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpError {
    pub status: u16,
    pub status_text: String,
    pub message: Option<String>,
    pub code: Option<String>,
    pub body: Option<Value>,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HTTP {} {}: {}",
            self.status,
            self.status_text,
            self.message.as_deref().unwrap_or("request failed")
        )
    }
}

/// Low-level transport, URL, parsing, and HTTP client errors.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ClientError {
    /// Non-2xx HTTP response returned by the server.
    #[error("{0}")]
    Http(Box<HttpError>),
    /// Underlying network or transport error.
    #[error("Network error: {0}")]
    Network(String),
    /// Invalid base URL or request URL.
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    /// Response parsing error.
    #[error("Parse error: {0}")]
    Parse(String),
    /// Request serialization error.
    #[error("Serialization error: {0}")]
    Serialization(String),
    /// Request was aborted via [`better_auth_utils::AbortSignal`].
    #[error("Request aborted")]
    Aborted,
    /// Other client error.
    #[error("{0}")]
    Other(String),
}

/// Structured fetch error returned in [`FetchResponse::error`] and [`AuthQueryState::error`](crate::query::AuthQueryState),
/// mirroring `@better-fetch/fetch`'s `BetterFetchError`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchError {
    /// HTTP status code if the server returned a response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// HTTP status reason phrase if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    /// Human-readable error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Better Auth machine-readable error code (e.g. `"USER_NOT_FOUND"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Raw parsed error payload from the response body, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

impl FetchError {
    /// Creates a [`FetchError`] from an HTTP status and optional parsed JSON body.
    #[must_use]
    pub fn from_http(status: u16, status_text: impl Into<String>, body: Option<Value>) -> Self {
        let status_text = status_text.into();
        let message = body.as_ref().and_then(|v| {
            v.get("message")
                .and_then(Value::as_str)
                .or_else(|| v.get("error").and_then(Value::as_str))
                .map(str::to_owned)
        });
        let code = body
            .as_ref()
            .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned));

        Self {
            status: Some(status),
            status_text: Some(status_text),
            message,
            code,
            body,
        }
    }

    /// Creates a [`FetchError`] from a [`ClientError`].
    #[must_use]
    pub fn from_client_error(err: &ClientError) -> Self {
        match err {
            ClientError::Http(http) => Self {
                status: Some(http.status),
                status_text: Some(http.status_text.clone()),
                message: http.message.clone(),
                code: http.code.clone(),
                body: http.body.clone(),
            },
            other => Self {
                status: None,
                status_text: None,
                message: Some(other.to_string()),
                code: None,
                body: None,
            },
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref msg) = self.message {
            write!(f, "{msg}")
        } else if let Some(status) = self.status {
            write!(
                f,
                "HTTP {status} {}",
                self.status_text.as_deref().unwrap_or("")
            )
        } else {
            write!(f, "Fetch error")
        }
    }
}

impl std::error::Error for FetchError {}

impl From<ClientError> for FetchError {
    fn from(err: ClientError) -> Self {
        Self::from_client_error(&err)
    }
}

/// Envelope returned by client fetch calls, matching `@better-fetch/fetch`'s `{ data, error }`.
#[derive(Debug, Clone, PartialEq)]
pub struct FetchResponse<T> {
    pub data: Option<T>,
    pub error: Option<FetchError>,
}

impl<T> FetchResponse<T> {
    /// Creates a successful response with `data`.
    #[must_use]
    pub fn ok(data: Option<T>) -> Self {
        Self { data, error: None }
    }

    /// Creates an error response with `error`.
    #[must_use]
    pub fn err(error: FetchError) -> Self {
        Self {
            data: None,
            error: Some(error),
        }
    }

    /// Returns `true` when `error` is `None`.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }

    /// Returns `true` when `error` is `Some`.
    #[must_use]
    pub fn is_err(&self) -> bool {
        self.error.is_some()
    }

    /// Converts this `{ data, error }` envelope into a standard `Result`.
    #[allow(clippy::result_large_err)]
    pub fn into_result(self) -> Result<Option<T>, FetchError> {
        match self.error {
            Some(err) => Err(err),
            None => Ok(self.data),
        }
    }
}
