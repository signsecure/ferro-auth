//! RFC 6749 §2.3.1 HTTP Basic authentication credentials encoding/decoding.
//!
//! Ported from `packages/core/src/oauth2/basic-credentials.ts`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::OAuth2Error;

/// Decoded HTTP Basic client credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicCredentials {
    pub client_id: String,
    pub client_secret: String,
}

/// Encodes a single value using `application/x-www-form-urlencoded` per the URL Living Standard
/// (escapes `!`, `'`, `(`, `)`, represents space as `+`, leaves `*` unescaped).
fn form_url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Decodes a single `application/x-www-form-urlencoded` value, handling both `+` and `%20`
/// as space and passing invalid percent-escapes through verbatim per the URL Living Standard.
fn form_url_decode(value: &str) -> String {
    let mut serializer_input = String::with_capacity(value.len() + 2);
    serializer_input.push_str("v=");
    serializer_input.push_str(value);
    url::form_urlencoded::parse(serializer_input.as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Encodes an OAuth client ID and secret as an HTTP `Authorization: Basic ...` header value
/// per RFC 6749 §2.3.1 (`application/x-www-form-urlencoded` before base64).
pub fn encode_basic_credentials(client_id: &str, client_secret: &str) -> String {
    let payload = format!(
        "{}:{}",
        form_url_encode(client_id),
        form_url_encode(client_secret)
    );
    format!("Basic {}", STANDARD.encode(payload.as_bytes()))
}

/// Decodes an `Authorization: Basic ...` header value into its OAuth client ID and secret.
///
/// Scheme matching is case-insensitive and tolerates one or more spaces (RFC 7235 §2.1).
/// Splits on the first `:` only and form-url-decodes each half per RFC 6749 §2.3.1.
pub fn decode_basic_credentials(authorization: &str) -> Result<BasicCredentials, OAuth2Error> {
    let Some(rest) = authorization
        .get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("basic"))
        .and_then(|_| authorization.get(5..))
    else {
        return Err(OAuth2Error::BasicCredentials(
            "Authorization header is not a Basic credential".to_string(),
        ));
    };

    if !rest.starts_with(' ') {
        return Err(OAuth2Error::BasicCredentials(
            "Authorization header is not a Basic credential".to_string(),
        ));
    }

    let encoded = rest.trim_start_matches(' ');
    let decoded_bytes = STANDARD.decode(encoded).map_err(|_| {
        OAuth2Error::BasicCredentials("Invalid base64 in Basic credential".to_string())
    })?;
    let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
        OAuth2Error::BasicCredentials("Invalid UTF-8 in Basic credential".to_string())
    })?;

    let Some(sep) = decoded.find(':') else {
        return Err(OAuth2Error::BasicCredentials(
            "Basic credential is missing the client id/secret separator".to_string(),
        ));
    };

    let raw_client_id = &decoded[..sep];
    let raw_client_secret = &decoded[sep + 1..];
    if raw_client_id.is_empty() || raw_client_secret.is_empty() {
        return Err(OAuth2Error::BasicCredentials(
            "Basic credential client id and secret must both be non-empty".to_string(),
        ));
    }

    Ok(BasicCredentials {
        client_id: form_url_decode(raw_client_id),
        client_secret: form_url_decode(raw_client_secret),
    })
}
