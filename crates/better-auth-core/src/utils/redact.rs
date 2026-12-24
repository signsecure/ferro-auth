//! Debug output that names sensitive values without showing them.

use std::fmt;

use http::HeaderMap;

use crate::types::{AuthRequest, AuthResponse};

/// Stands in for a value that must not reach logs.
#[derive(Clone, Copy)]
pub(crate) struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Shows whether a value is set, but not the value.
pub(crate) fn redacted<T>(value: &Option<T>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

/// The names in a map whose values may be credentials, such as a row.
pub(crate) fn names<'a, V: 'a>(
    entries: impl IntoIterator<Item = (&'a String, &'a V)>,
) -> Vec<&'a str> {
    entries.into_iter().map(|(name, _)| name.as_str()).collect()
}

/// The names of headers, whose values include cookies and bearer tokens.
pub(crate) fn header_names(headers: &HeaderMap) -> Vec<&str> {
    headers.keys().map(http::HeaderName::as_str).collect()
}

/// Shows a request without its URL, which may contain a token.
pub(crate) struct RequestSummary<'a>(pub &'a AuthRequest);

impl fmt::Debug for RequestSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", self.0.method())
            .field("headers", &header_names(self.0.headers()))
            .finish_non_exhaustive()
    }
}

/// Shows a response without its body.
pub(crate) struct ResponseSummary<'a>(pub &'a AuthResponse);

impl fmt::Debug for ResponseSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.0.status())
            .field("headers", &header_names(self.0.headers()))
            .finish_non_exhaustive()
    }
}

/// Implements `Debug` for a struct that holds credentials.
///
/// Every field has to be listed, so a new one cannot leak unnoticed. `field`
/// shows its value, and `field => expression` shows the expression instead.
macro_rules! redacted_debug {
    ($type:ident { $($field:ident $(=> $shown:expr)?),* $(,)? }) => {
        impl ::std::fmt::Debug for $type {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                #[allow(unused_variables)]
                let Self { $($field),* } = self;
                f.debug_struct(stringify!($type))
                    $(.field(
                        stringify!($field),
                        &$crate::utils::redact::redacted_debug!(@shown $field $(, $shown)?),
                    ))*
                    .finish()
            }
        }
    };
    (@shown $field:ident) => { $field };
    (@shown $field:ident, $shown:expr) => { $shown };
}
pub(crate) use redacted_debug;

#[cfg(test)]
pub(crate) mod testing {
    use std::fmt::Debug;

    /// The credential hidden in the values under test.
    pub(crate) const SENTINEL: &str = "SENTINEL-credential";

    /// Checks that neither debug format shows [`SENTINEL`], and returns the
    /// compact one.
    #[track_caller]
    pub(crate) fn assert_redacted(value: &impl Debug) -> String {
        let compact = format!("{value:?}");
        assert!(!compact.contains(SENTINEL), "{compact}");
        let pretty = format!("{value:#?}");
        assert!(!pretty.contains(SENTINEL), "{pretty}");
        compact
    }
}
