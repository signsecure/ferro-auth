//! OAuth2 token parsing, scope utilities, client ID resolution, and PKCE S256 challenge.
//!
//! Ported from `packages/core/src/oauth2/utils.ts`.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::oauth_provider::{ClientIdConfig, OAuth2Tokens};

/// Parses an OAuth2 `expires_in` / `refresh_token_expires_in` field (accepting JSON numbers
/// or numeric strings like `"3600"`) into an absolute expiry timestamp without panicking on
/// out-of-range durations.
pub(crate) fn parse_expires_in_at(
    value: Option<&Value>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let val = value?;
    let secs: i64 = match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
            {
                f.trunc() as i64
            } else {
                return None;
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(i) = trimmed.parse::<i64>() {
                i
            } else if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
                && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
            {
                f.trunc() as i64
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if secs == 0 {
        return None;
    }
    Duration::try_seconds(secs).and_then(|d| now.checked_add_signed(d))
}

/// Parses a provider's `scope` token-response field into a string vector.
///
/// Accepts both RFC 6749 §3.3 space-delimited strings and provider-returned JSON arrays,
/// dropping empty or non-string entries.
pub fn parse_scope_field(scope: Option<&Value>) -> Vec<String> {
    match scope {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split_whitespace()
            .filter(|part| !part.is_empty())
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Converts a raw OAuth2 token endpoint JSON object into [`OAuth2Tokens`].
pub fn get_oauth2_tokens(data: &Map<String, Value>) -> OAuth2Tokens {
    let now = Utc::now();

    OAuth2Tokens {
        token_type: data
            .get("token_type")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        access_token: data
            .get("access_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        refresh_token: data
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        access_token_expires_at: parse_expires_in_at(data.get("expires_in"), now),
        refresh_token_expires_at: parse_expires_in_at(data.get("refresh_token_expires_in"), now),
        scopes: Some(parse_scope_field(data.get("scope"))),
        id_token: data
            .get("id_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        raw: Some(data.clone()),
    }
}

/// Fills in `access_token_expires_at` from `access_token_expires_in` when the token response
/// omitted `expires_in`.
pub fn apply_default_access_token_expiry(
    mut tokens: OAuth2Tokens,
    access_token_expires_in: Option<i64>,
) -> OAuth2Tokens {
    if tokens.access_token_expires_at.is_none()
        && let Some(secs) = access_token_expires_in
        && secs != 0
    {
        tokens.access_token_expires_at =
            Duration::try_seconds(secs).and_then(|d| Utc::now().checked_add_signed(d));
    }
    tokens
}

/// Computes the union of stored (comma-separated) and incoming OAuth scopes,
/// preserving insertion order and dropping duplicates.
pub fn merge_scopes(stored: Option<&str>, incoming: Option<&[&str]>) -> String {
    let mut seen = HashSet::new();
    let mut merged = Vec::new();

    if let Some(s) = stored {
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if seen.insert(part.to_string()) {
                merged.push(part.to_string());
            }
        }
    }
    if let Some(list) = incoming {
        for part in list.iter().map(|s| s.trim()).filter(|p| !p.is_empty()) {
            if seen.insert(part.to_string()) {
                merged.push(part.to_string());
            }
        }
    }
    merged.join(",")
}

/// Reads a boolean that some providers send as a JSON boolean or exact `"true"`/`"false"` string.
pub fn parse_string_boolean(value: Option<&Value>) -> Option<bool> {
    match value {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) if s == "true" => Some(true),
        Some(Value::String(s)) if s == "false" => Some(false),
        _ => None,
    }
}

/// Returns the provider's primary Client ID (single string or index 0 of array).
pub fn get_primary_client_id(client_id: Option<&ClientIdConfig>) -> Option<&str> {
    client_id.and_then(ClientIdConfig::primary)
}

/// Generates an RFC 7636 PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(verifier)))`).
pub fn generate_code_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}
