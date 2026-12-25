//! Validation of the public keys of clients.

use better_auth_core::error::Result;
use serde_json::{Map, Value, json};

use crate::error::bad_request;

const NOT_A_KEY_SET: &str = "jwks must be an RFC 7517 JWK Set object with a non-empty keys array";
const NOT_PUBLIC: &str = "jwks must contain only public asymmetric keys";
const NOT_SUPPORTED: &str = "jwks keys must be supported public JWKs with required key parameters";
const BAD_ALGORITHM: &str = "jwks key alg must be supported for private_key_jwt and compatible with its key type and signing curve";

/// The signing algorithms clients can use for assertions.
pub(crate) const ASSERTION_ALGORITHMS: [&str; 10] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
];

fn curve_algorithm(key: &Map<String, Value>) -> Option<&'static str> {
    match (key.get("kty")?.as_str()?, key.get("crv")?.as_str()?) {
        ("EC", "P-256") => Some("ES256"),
        ("EC", "P-384") => Some("ES384"),
        ("EC", "P-521") => Some("ES512"),
        ("OKP", "Ed25519") => Some("EdDSA"),
        _ => None,
    }
}

fn is_supported_public_key(key: &Map<String, Value>) -> bool {
    let has = |member: &str| {
        key.get(member)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty())
    };
    match key.get("kty").and_then(Value::as_str) {
        Some("RSA") => has("n") && has("e"),
        Some("EC") => curve_algorithm(key).is_some() && has("x") && has("y"),
        Some("OKP") => curve_algorithm(key).is_some() && has("x"),
        _ => false,
    }
}

fn has_supported_algorithm(key: &Map<String, Value>) -> bool {
    let algorithm = match key.get("alg") {
        None => return true,
        Some(Value::String(algorithm)) => algorithm.as_str(),
        Some(_) => return false,
    };
    if !ASSERTION_ALGORITHMS.contains(&algorithm) {
        return false;
    }
    if key.get("kty").and_then(Value::as_str) == Some("RSA") {
        algorithm.starts_with("RS") || algorithm.starts_with("PS")
    } else {
        curve_algorithm(key) == Some(algorithm)
    }
}

/// Checks that a key set only has public keys usable for `private_key_jwt`.
///
/// Returns the key set without other members, or the reason it was refused.
pub fn validate_public_client_jwks(input: &Value) -> Result<Value, &'static str> {
    const PRIVATE_MEMBERS: [&str; 9] = ["k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv"];
    let keys = input
        .get("keys")
        .and_then(Value::as_array)
        .filter(|keys| !keys.is_empty())
        .ok_or(NOT_A_KEY_SET)?;
    for key in keys {
        let key = key.as_object().ok_or(NOT_SUPPORTED)?;
        let is_symmetric = key.get("kty").is_some_and(|kty| kty == "oct");
        if is_symmetric || PRIVATE_MEMBERS.iter().any(|name| key.contains_key(*name)) {
            return Err(NOT_PUBLIC);
        }
        if !is_supported_public_key(key) {
            return Err(NOT_SUPPORTED);
        }
        if !has_supported_algorithm(key) {
            return Err(BAD_ALGORITHM);
        }
    }
    Ok(json!({ "keys": keys }))
}

pub(crate) fn assert_valid_client_jwks(jwks: &Value) -> Result<()> {
    validate_public_client_jwks(jwks)
        .map(|_| ())
        .map_err(|reason| bad_request("invalid_client_metadata", reason))
}
