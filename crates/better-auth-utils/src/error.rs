//! Error types for `better-auth-utils`.

use thiserror::Error;

/// Errors returned by Better Auth utility functions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UtilsError {
    /// Invalid URL or base URL.
    #[error("{0}")]
    InvalidUrl(String),

    /// Expected an absolute or root-relative URL.
    #[error("Expected an absolute or root-relative URL")]
    InvalidRelativeUrl,

    /// Invalid placeholder email.
    #[error("Invalid placeholder email")]
    InvalidPlaceholderEmail,

    /// Invalid time duration string.
    #[error("{0}")]
    InvalidTimeString(String),

    /// Host could not be determined from request headers.
    #[error(
        "Could not determine host from request headers. Please provide a fallback URL in your baseURL config."
    )]
    MissingHost,

    /// Host is not in the configured `allowedHosts` list.
    #[error(
        "Host \"{host}\" is not in the allowed hosts list. Allowed hosts: {allowed}. Add this host to your allowedHosts config or provide a fallback URL."
    )]
    HostNotAllowed { host: String, allowed: String },

    /// Invalid wildcard separator.
    #[error("{0}")]
    InvalidWildcardSeparator(String),
}
