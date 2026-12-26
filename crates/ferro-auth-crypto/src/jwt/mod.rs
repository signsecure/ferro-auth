//! JOSE tokens.
mod jwe;
mod jws;
pub use jwe::*;
pub use jws::*;

use crate::{
    CryptoError::InvalidToken, Result, sign_hmac_base64url_nopad, verify_hmac_base64url_nopad,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::Utc;
use serde_json::{Value, json};

pub fn decode_protected_header(token: &str) -> Option<Value> {
    let header: Value = serde_json::from_slice(&B64.decode(token.split_once('.')?.0).ok()?).ok()?;
    (header.is_object() && header.get("crit").is_none() && header.get("b64").is_none())
        .then_some(header)
}

pub(crate) fn timed_payload(payload: &Value, expires_in: i64) -> Result<Value> {
    if !payload.is_object() {
        return Err(InvalidToken);
    }
    let mut claims = payload.clone();
    let now = Utc::now().timestamp();
    claims["iat"] = json!(now);
    claims["exp"] = json!(now.checked_add(expires_in).ok_or(InvalidToken)?);
    Ok(claims)
}

fn parse_claims(bytes: &[u8], tolerance: i64) -> Option<Value> {
    let data: Value = serde_json::from_slice(bytes).ok()?;
    let claims = data.as_object()?;
    let now = Utc::now().timestamp();
    if claims.get("iat").is_some_and(|v| !v.is_number())
        || claims
            .get("exp")
            .is_some_and(|v| v.as_f64().is_none_or(|exp| exp <= (now - tolerance) as f64))
        || claims
            .get("nbf")
            .is_some_and(|v| v.as_f64().is_none_or(|nbf| nbf > (now + tolerance) as f64))
    {
        return None;
    }
    Some(data)
}

pub fn sign_jwt(payload: &Value, secret: &str, expires_in: i64) -> Result<String> {
    let data = timed_payload(payload, expires_in)?;
    let input = format!(
        "{}.{}",
        B64.encode(br#"{"alg":"HS256"}"#),
        B64.encode(serde_json::to_vec(&data)?)
    );
    Ok(format!(
        "{input}.{}",
        sign_hmac_base64url_nopad(&input, secret.as_bytes())
    ))
}

pub fn verify_jwt(token: &str, secret: &str) -> Option<Value> {
    let (input, sig) = token.rsplit_once('.')?;
    if decode_protected_header(token)?["alg"] != "HS256"
        || !verify_hmac_base64url_nopad(input, secret.as_bytes(), sig)
    {
        return None;
    }
    parse_claims(&B64.decode(input.split_once('.')?.1).ok()?, 0)
}
