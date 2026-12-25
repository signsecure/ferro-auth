//! Initial access tokens of dynamic client registration.

use better_auth_core::api::apply_no_store_headers;
use better_auth_core::error::{Error, Result};
use http::StatusCode;

use crate::error::{challenge_headers, oauth_api_error, oauth_error};
use crate::types::{
    Claims, InitialAccessTokenAuthorization, InitialAccessTokenInput, OAuthOptions, SharedContext,
};
use crate::utils::{header, parse_bearer_token};

fn bearer_error(status: StatusCode, error: &str, description: &str) -> Error {
    let mut headers = challenge_headers(&format!("Bearer error=\"{error}\""));
    apply_no_store_headers(&mut headers);
    oauth_api_error(status, error, description)
        .with_headers(headers)
        .into()
}

/// Checks the initial access token of a registration request.
///
/// Returns `None` when the request has none.
pub(crate) async fn authorize_initial_access_token(
    ctx: &SharedContext,
    opts: &OAuthOptions,
    client_metadata: &Claims,
) -> Result<Option<InitialAccessTokenAuthorization>> {
    let token = parse_bearer_token(header(&ctx.headers, "authorization")).map_err(|_| {
        bearer_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Malformed initial access token Authorization header",
        )
    })?;
    let Some(initial_access_token) = token else {
        return Ok(None);
    };
    let invalid = || {
        bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Invalid initial access token",
        )
    };
    let validate = opts
        .validate_initial_access_token
        .as_ref()
        .ok_or_else(invalid)?;
    let authorization = validate(InitialAccessTokenInput {
        initial_access_token,
        headers: ctx.headers.clone(),
        client_metadata: client_metadata.clone(),
    })
    .await
    .map_err(|error| {
        if error.as_api_error().is_some() {
            return error;
        }
        oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Initial access token validation failed",
        )
    })?;
    authorization.map(Some).ok_or_else(invalid)
}
