//! The authentication context of ID tokens.

use crate::claims::strip_claims;
use crate::types::Claims;

/// The only authentication context class this server asserts.
pub(crate) const LEVEL_0_ACR: &str = "0";

/// Claims only the authorization server may set.
const RESERVED_ID_TOKEN_CLAIMS: [&str; 16] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "sid",
    "at_hash",
    "c_hash",
    "s_hash",
];

pub(crate) fn strip_reserved_id_token_claims(claims: Claims) -> Claims {
    strip_claims(claims, &RESERVED_ID_TOKEN_CLAIMS, "id-token")
}
