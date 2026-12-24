//! Error types shared across Better Auth.
//!
//! - [`RawError`] is a `{ code, message }` pair declared with
//!   [`define_error_codes!`](crate::define_error_codes).
//! - [`ApiError`] is an error an endpoint returns to its HTTP client.
//! - [`BetterAuthError`] reports a misconfiguration or misuse of the library.
//! - [`Error`] is the crate-wide error the async traits return.

mod api_error;
mod chain;
mod codes;
mod raw;

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Arc;

pub(crate) use api_error::api_error_of;
pub use api_error::{ApiError, BodyCause, is_api_error, status_from_name, status_name};
pub(crate) use chain::{ChainEnd, ErrorChain};
pub use codes::{BASE_ERROR_CODES, BaseErrorCodes};
pub use raw::{RawError, is_valid_error_code};

use crate::db::schema_diff::SchemaMismatchError;
use crate::db::secondary_storage_errors::SecondaryStorageError;

/// A reference-counted error, cloneable so one failure can reach every caller
/// that shares its work.
pub type SharedError = Arc<dyn std::error::Error + Send + Sync + 'static>;

/// The result type returned across the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A configuration or usage error raised by Better Auth itself.
#[derive(Debug, Clone)]
pub struct BetterAuthError {
    /// What went wrong, addressed to the developer.
    pub message: String,
    /// The underlying failure, if any.
    pub cause: Option<SharedError>,
}

impl BetterAuthError {
    /// Creates an error with no cause.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cause: None,
        }
    }

    /// Creates an error that wraps the failure that led to it.
    pub fn with_cause(message: impl Into<String>, cause: SharedError) -> Self {
        Self {
            message: message.into(),
            cause: Some(cause),
        }
    }
}

impl fmt::Display for BetterAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BetterAuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        source_of(&self.cause)
    }
}

/// A plain message, used for failures that have no dedicated type.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MessageError(String);

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MessageError {}

/// The error type of Better Auth's async traits.
///
/// Every variant is cheap to clone. The enum is transparent: its display and
/// source are those of the error it holds.
#[derive(Debug, Clone)]
pub enum Error {
    /// An error meant for the HTTP client.
    Api(ApiError),
    /// A configuration or usage error.
    BetterAuth(BetterAuthError),
    /// The database cannot hold what the configuration writes.
    SchemaMismatch(Arc<SchemaMismatchError>),
    /// A secondary storage operation failed.
    SecondaryStorage(Arc<SecondaryStorageError>),
    /// Any other failure, such as one raised by a database driver.
    Other(SharedError),
}

impl Error {
    /// Wraps an arbitrary error.
    pub fn other(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Other(Arc::new(error))
    }

    /// Creates an error from a plain message.
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Other(Arc::new(MessageError(message.into())))
    }

    /// The error this enum holds.
    pub fn inner(&self) -> &(dyn std::error::Error + 'static) {
        match self {
            Self::Api(error) => error,
            Self::BetterAuth(error) => error,
            Self::SchemaMismatch(error) => error.as_ref(),
            Self::SecondaryStorage(error) => error.as_ref(),
            Self::Other(error) => error.as_ref(),
        }
    }

    /// The error held by this enum, ready to be used as a cause.
    pub fn into_shared(self) -> SharedError {
        match self {
            Self::Api(error) => Arc::new(error),
            Self::BetterAuth(error) => Arc::new(error),
            Self::SchemaMismatch(error) => error,
            Self::SecondaryStorage(error) => error,
            Self::Other(error) => error,
        }
    }

    /// Whether two values share one underlying error instance.
    ///
    /// API and usage errors are plain values, so they never compare equal.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::SchemaMismatch(a), Self::SchemaMismatch(b)) => Arc::ptr_eq(a, b),
            (Self::SecondaryStorage(a), Self::SecondaryStorage(b)) => Arc::ptr_eq(a, b),
            (Self::Other(a), Self::Other(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            _ => false,
        }
    }

    /// The API error held by this value, if it is one.
    pub fn as_api_error(&self) -> Option<&ApiError> {
        match self {
            Self::Api(error) => Some(error),
            Self::Other(error) => error.downcast_ref(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.inner(), f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner().source()
    }
}

impl From<ApiError> for Error {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<BetterAuthError> for Error {
    fn from(error: BetterAuthError) -> Self {
        Self::BetterAuth(error)
    }
}

impl From<SchemaMismatchError> for Error {
    fn from(error: SchemaMismatchError) -> Self {
        Self::SchemaMismatch(Arc::new(error))
    }
}

impl From<SecondaryStorageError> for Error {
    fn from(error: SecondaryStorageError) -> Self {
        Self::SecondaryStorage(Arc::new(error))
    }
}

impl From<SharedError> for Error {
    fn from(error: SharedError) -> Self {
        Self::Other(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::other(error)
    }
}

/// Exposes a shared cause through [`std::error::Error::source`].
pub(crate) fn source_of(cause: &Option<SharedError>) -> Option<&(dyn std::error::Error + 'static)> {
    cause
        .as_ref()
        .map(|cause| cause.as_ref() as &(dyn std::error::Error + 'static))
}
