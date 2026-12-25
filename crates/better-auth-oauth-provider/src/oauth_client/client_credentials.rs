//! The scopes a client may request for itself.

use better_auth_core::error::Result;

use crate::error::bad_request;
use crate::types::OAuthOptions;
use crate::types::oauth::CLIENT_CREDENTIALS;
use crate::utils::unique;

/// Whether a scope only makes sense for a user.
pub(crate) fn is_user_delegated_scope(scope: &str) -> bool {
    ["openid", "profile", "email", "offline_access"].contains(&scope)
}

pub(crate) fn normalize_client_credentials_scopes(scopes: &[String]) -> Vec<String> {
    unique(
        scopes
            .iter()
            .map(|scope| scope.trim())
            .filter(|scope| !scope.is_empty()),
    )
}

pub(crate) fn validate_client_credentials_scopes(
    scopes: &[String],
    grant_types: &[String],
    token_endpoint_auth_method: Option<&str>,
    opts: &OAuthOptions,
) -> Result<()> {
    if scopes.is_empty() {
        return Ok(());
    }
    if !grant_types.iter().any(|grant| grant == CLIENT_CREDENTIALS) {
        return Err(bad_request(
            "invalid_client_metadata",
            "client_credentials_scopes requires the client_credentials grant",
        ));
    }
    if token_endpoint_auth_method == Some("none") {
        return Err(bad_request(
            "invalid_client_metadata",
            "public clients cannot be assigned client_credentials scopes",
        ));
    }
    let known = opts.scopes.as_deref().unwrap_or_default();
    let invalid: Vec<_> = scopes
        .iter()
        .filter(|scope| !known.contains(scope) || is_user_delegated_scope(scope))
        .map(String::as_str)
        .collect();
    if invalid.is_empty() {
        return Ok(());
    }
    Err(bad_request(
        "invalid_scope",
        format!(
            "The following client_credentials scopes are invalid: {}",
            invalid.join(", ")
        ),
    ))
}
