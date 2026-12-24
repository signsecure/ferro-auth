//! Email validation, normalization, and RFC 6761 placeholder email creation.
//!
//! Ported from `packages/core/src/utils/email.ts`.

use std::sync::LazyLock;

use regex::Regex;

use crate::error::UtilsError;

/// Reserved non-routable placeholder domain per RFC 6761 §6.4.
pub const PLACEHOLDER_EMAIL_DOMAIN: &str = "placeholder.invalid";

// Matches Zod v4's standard `z.email()` validation regex:
// `/^(?!\.)(?!.*\.\.)([A-Za-z0-9_'+\-\.]*)[A-Za-z0-9_+-]@([A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$/`
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_'+\-.]*[A-Za-z0-9_+-]@([A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$")
        .unwrap()
});

/// Options for [`create_placeholder_email`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderEmailOptions<'a> {
    /// A stable identifier that distinguishes the account within the namespace.
    pub identifier: &'a str,
    /// A namespace that distinguishes identical identifiers from different sources.
    pub namespace: &'a str,
}

/// Returns `true` if `email` is a valid email address.
pub fn is_valid_email(email: &str) -> bool {
    !email.is_empty()
        && !email.starts_with('.')
        && !email.contains("..")
        && EMAIL_RE.is_match(email)
}

/// Normalizes an email address by trimming surrounding whitespace and lowercasing.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Creates a stable, non-routable email address for an account without an email.
///
/// Returns `Err(UtilsError::InvalidPlaceholderEmail)` if the generated email is invalid.
pub fn create_placeholder_email(opts: &PlaceholderEmailOptions<'_>) -> Result<String, UtilsError> {
    let candidate = format!(
        "{}@{}.{PLACEHOLDER_EMAIL_DOMAIN}",
        opts.identifier, opts.namespace
    );
    if !is_valid_email(&candidate) {
        return Err(UtilsError::InvalidPlaceholderEmail);
    }
    Ok(candidate)
}
