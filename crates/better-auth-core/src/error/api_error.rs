use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use http::{HeaderMap, StatusCode};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use super::{Error, RawError, SharedError, source_of};
use crate::utils::redact::header_names;

/// The body field that never leaves the server.
const CAUSE: &str = "cause";

/// An error an endpoint returns to its HTTP client.
///
/// `body` is what the client receives. The `cause` stays on the server: it is
/// reachable through [`std::error::Error::source`] and never serialized. That
/// includes a `cause` field of the body, which the constructors move out of it.
///
/// Build responses by serializing the error, or from
/// [`public_body`](Self::public_body). The `body` can change after the error is
/// created, so it may hold a `cause` again.
#[derive(Clone)]
pub struct ApiError {
    /// The HTTP status of the response.
    pub status: StatusCode,
    /// The JSON body of the response, usually `{ "code", "message" }`.
    pub body: Option<Value>,
    /// Headers set on the error itself, such as `Location` on a redirect.
    pub headers: Box<HeaderMap>,
    /// Headers the endpoint had accumulated when it failed, such as a
    /// `Set-Cookie` written before the error was returned. The response
    /// pipeline merges them into the error response.
    pub response_headers: Option<Box<HeaderMap>>,
    /// The failure that led to this error.
    pub cause: Option<SharedError>,
}

impl ApiError {
    /// Creates an error whose body is the code and message of `error`.
    pub fn from(status: StatusCode, error: RawError) -> Self {
        Self::from_status(
            status,
            Some(json!({ "code": error.code, "message": error.message })),
        )
    }

    /// Creates an error with an arbitrary JSON body.
    ///
    /// A `cause` at the top level of the body becomes the [`cause`](Self::cause)
    /// of the error, as a [`BodyCause`], and is not sent to the client.
    pub fn from_status(status: StatusCode, mut body: Option<Value>) -> Self {
        let cause = body
            .as_mut()
            .and_then(Value::as_object_mut)
            .and_then(|body| body.remove(CAUSE))
            .filter(|cause| !cause.is_null());
        Self {
            status,
            body,
            headers: Box::default(),
            response_headers: None,
            cause: cause.map(|cause| Arc::new(BodyCause(cause)) as SharedError),
        }
    }

    /// The body as the client may see it, without a top-level `cause`.
    pub fn public_body(&self) -> Option<Cow<'_, Value>> {
        let body = self.body.as_ref()?;
        if body.get(CAUSE).is_none() {
            return Some(Cow::Borrowed(body));
        }
        let mut body = body.clone();
        if let Some(fields) = body.as_object_mut() {
            fields.remove(CAUSE);
        }
        Some(Cow::Owned(body))
    }

    /// Creates an error whose body holds only a message.
    pub fn with_message(status: StatusCode, message: impl Into<String>) -> Self {
        Self::from_status(status, Some(json!({ "message": message.into() })))
    }

    /// Attaches the failure that led to this error, without exposing it.
    #[must_use]
    pub fn with_cause(mut self, cause: SharedError) -> Self {
        self.cause = Some(cause);
        self
    }

    /// Replaces the headers set on the error.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        *self.headers = headers;
        self
    }

    /// The `code` of the body, if it has one.
    pub fn code(&self) -> Option<&str> {
        self.body.as_ref()?.get("code")?.as_str()
    }

    /// The `message` of the body, or an empty string.
    pub fn message(&self) -> &str {
        self.body
            .as_ref()
            .and_then(|body| body.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// The numeric HTTP status.
    pub fn status_code(&self) -> u16 {
        self.status.as_u16()
    }

    /// Whether this error is used for flow control, as a redirect is.
    pub fn is_redirect(&self) -> bool {
        self.status.is_redirection()
    }
}

/// A failure described by the `cause` field of an [`ApiError`] body.
#[derive(Debug, Clone, PartialEq)]
pub struct BodyCause(pub Value);

/// Shows a text as it is, and anything else as JSON.
impl fmt::Display for BodyCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Value::String(text) => f.write_str(text),
            value => write!(f, "{value}"),
        }
    }
}

impl std::error::Error for BodyCause {}

/// Lists header names only, since the values include session cookies.
impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiError")
            .field("status", &self.status)
            .field("body", &self.public_body())
            .field("headers", &header_names(&self.headers))
            .field(
                "response_headers",
                &self.response_headers.as_deref().map(header_names),
            )
            .field("cause", &self.cause)
            .finish()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.message() {
            "" => f.write_str(status_name(self.status).unwrap_or("API error")),
            message => f.write_str(message),
        }
    }
}

impl std::error::Error for ApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        source_of(&self.cause)
    }
}

/// Serializes the body the client receives. It never includes a cause, not even
/// one written to the body after the error was created.
impl Serialize for ApiError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.public_body().serialize(serializer)
    }
}

/// Whether an error is an [`ApiError`], on its own or held by [`Error`].
pub fn is_api_error(error: &(dyn std::error::Error + 'static)) -> bool {
    api_error_of(error).is_some()
}

/// The [`ApiError`] behind an error, if it is one.
pub(crate) fn api_error_of<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a ApiError> {
    error
        .downcast_ref::<ApiError>()
        .or_else(|| error.downcast_ref::<Error>().and_then(Error::as_api_error))
}

macro_rules! status_names {
    ($($name:literal => $code:literal),* $(,)?) => {
        /// The upper-snake-case name of a status, such as `BAD_REQUEST`.
        pub fn status_name(status: StatusCode) -> Option<&'static str> {
            match status.as_u16() {
                $($code => Some($name),)*
                _ => None,
            }
        }

        /// The status behind an upper-snake-case name.
        pub fn status_from_name(name: &str) -> Option<StatusCode> {
            let code: u16 = match name {
                $($name => $code,)*
                _ => return None,
            };
            StatusCode::from_u16(code).ok()
        }
    };
}

status_names! {
    "OK" => 200,
    "CREATED" => 201,
    "ACCEPTED" => 202,
    "NO_CONTENT" => 204,
    "MULTIPLE_CHOICES" => 300,
    "MOVED_PERMANENTLY" => 301,
    "FOUND" => 302,
    "SEE_OTHER" => 303,
    "NOT_MODIFIED" => 304,
    "TEMPORARY_REDIRECT" => 307,
    "BAD_REQUEST" => 400,
    "UNAUTHORIZED" => 401,
    "PAYMENT_REQUIRED" => 402,
    "FORBIDDEN" => 403,
    "NOT_FOUND" => 404,
    "METHOD_NOT_ALLOWED" => 405,
    "NOT_ACCEPTABLE" => 406,
    "PROXY_AUTHENTICATION_REQUIRED" => 407,
    "REQUEST_TIMEOUT" => 408,
    "CONFLICT" => 409,
    "GONE" => 410,
    "LENGTH_REQUIRED" => 411,
    "PRECONDITION_FAILED" => 412,
    "PAYLOAD_TOO_LARGE" => 413,
    "URI_TOO_LONG" => 414,
    "UNSUPPORTED_MEDIA_TYPE" => 415,
    "RANGE_NOT_SATISFIABLE" => 416,
    "EXPECTATION_FAILED" => 417,
    "I'M_A_TEAPOT" => 418,
    "MISDIRECTED_REQUEST" => 421,
    "UNPROCESSABLE_ENTITY" => 422,
    "LOCKED" => 423,
    "FAILED_DEPENDENCY" => 424,
    "TOO_EARLY" => 425,
    "UPGRADE_REQUIRED" => 426,
    "PRECONDITION_REQUIRED" => 428,
    "TOO_MANY_REQUESTS" => 429,
    "REQUEST_HEADER_FIELDS_TOO_LARGE" => 431,
    "UNAVAILABLE_FOR_LEGAL_REASONS" => 451,
    "INTERNAL_SERVER_ERROR" => 500,
    "NOT_IMPLEMENTED" => 501,
    "BAD_GATEWAY" => 502,
    "SERVICE_UNAVAILABLE" => 503,
    "GATEWAY_TIMEOUT" => 504,
    "HTTP_VERSION_NOT_SUPPORTED" => 505,
    "VARIANT_ALSO_NEGOTIATES" => 506,
    "INSUFFICIENT_STORAGE" => 507,
    "LOOP_DETECTED" => 508,
    "NOT_EXTENDED" => 510,
    "NETWORK_AUTHENTICATION_REQUIRED" => 511,
}
