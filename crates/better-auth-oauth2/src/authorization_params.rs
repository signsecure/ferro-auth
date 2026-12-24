//! Validation for caller-supplied `additionalParams` on OAuth authorization requests.
//!
//! Ported from `packages/core/src/oauth2/authorization-params.ts`.

use std::collections::HashMap;

use crate::create_authorization_url::{
    RESERVED_AUTHORIZATION_PARAMS, is_reserved_authorization_param,
};
use crate::error::OAuth2Error;

/// Validates `additionalParams`, rejecting any key reserved by the authorization-URL
/// builder (`RESERVED_AUTHORIZATION_PARAMS`).
pub fn validate_additional_authorization_params(
    params: Option<&HashMap<String, String>>,
) -> Result<(), OAuth2Error> {
    let Some(map) = params else {
        return Ok(());
    };
    if map.keys().any(|k| is_reserved_authorization_param(k)) {
        return Err(OAuth2Error::InvalidConfig(format!(
            "additionalParams cannot include reserved OAuth parameters: {}",
            RESERVED_AUTHORIZATION_PARAMS.join(", ")
        )));
    }
    Ok(())
}
