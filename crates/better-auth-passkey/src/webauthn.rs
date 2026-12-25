//! Pure-Rust WebAuthn L3 / `@simplewebauthn/server` compatible registration &
//! authentication ceremony verification (CBOR attestationObject, COSE public keys,
//! ES256/-7, ES384/-35, ES512/-36, EdDSA/-8, RS256/-257, RS384/-258, RS512/-259,
//! PS256/-37, PS384/-38, PS512/-39).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use better_auth_core::error::{Error, Result};
use ciborium::value::Value as CborValue;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519Key};
use rsa::BigUint;
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature as Pkcs1v15Sig, VerifyingKey as Pkcs1v15Key};
use rsa::pss::{Signature as PssSig, VerifyingKey as PssKey};
use rsa::traits::PublicKeyParts as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::types::CoseAlgorithmIdentifier;

/// Default COSE algorithms offered in `pubKeyCredParams` when none are configured:
/// EdDSA (-8), ES256 (-7), RS256 (-257).
pub const DEFAULT_OFFERED_ALGORITHM_IDS: &[CoseAlgorithmIdentifier] = &[-8, -7, -257];

/// Default COSE algorithms accepted during registration verification when
/// `supported_algorithm_ids` is unset (matches `@simplewebauthn/server`'s
/// `supportedCOSEAlgorithmIdentifiers`).
pub const DEFAULT_SUPPORTED_COSE_ALGORITHM_IDS: &[CoseAlgorithmIdentifier] =
    &[-8, -7, -36, -37, -38, -39, -257, -258, -259, -65535];

/// All COSE algorithms verifiable by this verifier (matches upstream's
/// `[...supportedCOSEAlgorithmIdentifiers, COSEALG.ES384]`).
pub const VERIFIABLE_ALGORITHM_IDS: &[CoseAlgorithmIdentifier] =
    &[-8, -7, -36, -37, -38, -39, -257, -258, -259, -65535, -35];

/// Decodes base64url (with or without padding) or standard base64.
pub fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| STANDARD.decode(input))
        .map_err(|e| Error::msg(format!("Invalid base64url encoding: {e}")))
}

/// Encodes bytes to base64url without padding.
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Credential summary extracted from a verified registration response.
#[derive(Debug, Clone)]
pub struct VerifiedCredential {
    pub id: String,
    pub public_key: Vec<u8>,
    pub counter: u32,
}

/// Details of a verified WebAuthn registration ceremony.
#[derive(Debug, Clone)]
pub struct RegistrationInfo {
    pub fmt: String,
    /// Authenticator AAGUID. Note: when `fmt == "none"`, this value is
    /// self-asserted (unattested) and must not be trusted for hardware
    /// attestation security decisions.
    pub aaguid: String,
    pub credential_device_type: String,
    pub credential_backed_up: bool,
    pub credential: VerifiedCredential,
    pub user_verified: bool,
    pub origin: String,
    pub rp_id: String,
}

/// Outcome of [`verify_registration_response`].
#[derive(Debug, Clone)]
pub struct VerifiedRegistrationResponse {
    pub verified: bool,
    pub registration_info: Option<RegistrationInfo>,
}

/// Details of a verified WebAuthn authentication ceremony.
#[derive(Debug, Clone)]
pub struct AuthenticationInfo {
    pub credential_id: String,
    pub new_counter: u32,
    pub user_verified: bool,
    pub credential_device_type: String,
    pub credential_backed_up: bool,
    pub origin: String,
    pub rp_id: String,
}

/// Outcome of [`verify_authentication_response`].
#[derive(Debug, Clone)]
pub struct VerifiedAuthenticationResponse {
    pub verified: bool,
    pub authentication_info: AuthenticationInfo,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    ceremony_type: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
}

/// Input parameters for [`verify_registration_response`].
pub struct VerifyRegistrationParams<'a> {
    pub response: &'a Value,
    pub expected_challenge: &'a str,
    pub expected_origins: &'a [String],
    pub expected_rp_id: &'a str,
    pub require_user_verification: bool,
    pub supported_algorithm_ids: Option<&'a [CoseAlgorithmIdentifier]>,
}

/// Input parameters for [`verify_authentication_response`].
pub struct VerifyAuthenticationParams<'a> {
    pub response: &'a Value,
    pub expected_challenge: &'a str,
    pub expected_origins: &'a [String],
    pub expected_rp_id: &'a str,
    pub credential_id: &'a str,
    pub credential_public_key: &'a [u8],
    pub credential_counter: u32,
    pub require_user_verification: bool,
}

/// Parses and validates `clientDataJSON` for a WebAuthn ceremony.
fn verify_client_data(
    client_data_b64: &str,
    expected_type: &str,
    expected_challenge: &str,
    expected_origins: &[String],
) -> Result<(Vec<u8>, CollectedClientData)> {
    let raw = decode_base64url(client_data_b64)?;
    let parsed: CollectedClientData = serde_json::from_slice(&raw)
        .map_err(|e| Error::msg(format!("Malformed clientDataJSON: {e}")))?;

    if parsed.ceremony_type != expected_type {
        return Err(Error::msg(format!(
            "Unexpected clientDataJSON type: expected {expected_type}, got {}",
            parsed.ceremony_type
        )));
    }

    if !bool::from(
        parsed
            .challenge
            .as_bytes()
            .ct_eq(expected_challenge.as_bytes()),
    ) {
        return Err(Error::msg("WebAuthn challenge mismatch"));
    }

    if !expected_origins.iter().any(|o| o == &parsed.origin) {
        return Err(Error::msg(format!(
            "Unexpected origin in clientDataJSON: {}",
            parsed.origin
        )));
    }

    if parsed.cross_origin == Some(true) {
        return Err(Error::msg(
            "Cross-origin WebAuthn ceremonies are not allowed",
        ));
    }

    Ok((raw, parsed))
}

/// Formats 16 raw AAGUID bytes as a lowercase hyphenated UUID string.
fn format_aaguid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

fn cbor_map_get_int(entries: &[(CborValue, CborValue)], key: i128) -> Option<&CborValue> {
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Integer(i) if i128::from(*i) == key => Some(v),
        _ => None,
    })
}

fn cbor_map_get_text<'a>(
    entries: &'a [(CborValue, CborValue)],
    key: &str,
) -> Option<&'a CborValue> {
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn cbor_as_i32(val: &CborValue) -> Option<i32> {
    match val {
        CborValue::Integer(i) => i32::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

fn cbor_as_bytes(val: &CborValue) -> Option<&[u8]> {
    match val {
        CborValue::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

/// Parsed COSE public key ready for signature verification.
enum ParsedCoseKey {
    Es256(p256::ecdsa::VerifyingKey),
    Es384(p384::ecdsa::VerifyingKey),
    Es512(p521::ecdsa::VerifyingKey),
    Ed25519(Ed25519Key),
    Rsa { alg: i32, key: RsaPublicKey },
}

fn build_uncompressed_point(x: &[u8], y: &[u8], coord_len: usize) -> Result<Vec<u8>> {
    if x.len() > coord_len || y.len() > coord_len {
        return Err(Error::msg("Invalid EC coordinate length"));
    }
    let mut point = Vec::with_capacity(1 + coord_len * 2);
    point.push(0x04);
    point.extend(std::iter::repeat_n(0u8, coord_len - x.len()));
    point.extend_from_slice(x);
    point.extend(std::iter::repeat_n(0u8, coord_len - y.len()));
    point.extend_from_slice(y);
    Ok(point)
}

/// Parses a CBOR-encoded COSE_Key and returns `(alg_id, ParsedCoseKey)`.
fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<(CoseAlgorithmIdentifier, ParsedCoseKey)> {
    let value: CborValue = ciborium::de::from_reader(cose_bytes)
        .map_err(|e| Error::msg(format!("Failed to decode COSE public key CBOR: {e}")))?;
    let CborValue::Map(entries) = value else {
        return Err(Error::msg("COSE public key is not a CBOR map"));
    };

    let kty = cbor_map_get_int(&entries, 1)
        .and_then(cbor_as_i32)
        .ok_or_else(|| Error::msg("COSE key missing kty (1)"))?;
    let alg = cbor_map_get_int(&entries, 3)
        .and_then(cbor_as_i32)
        .ok_or_else(|| Error::msg("COSE key missing alg (3)"))?;

    match (kty, alg) {
        // OKP (1), EdDSA (-8), curve Ed25519 (6)
        (1, -8) => {
            let crv = cbor_map_get_int(&entries, -1)
                .and_then(cbor_as_i32)
                .ok_or_else(|| Error::msg("COSE OKP key missing crv (-1)"))?;
            if crv != 6 {
                return Err(Error::msg(format!("Unsupported OKP curve: {crv}")));
            }
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE OKP key missing x (-2)"))?;
            let key_bytes: [u8; 32] = x
                .try_into()
                .map_err(|_| Error::msg("Invalid Ed25519 public key length"))?;
            let vk = Ed25519Key::from_bytes(&key_bytes)
                .map_err(|e| Error::msg(format!("Invalid Ed25519 public key: {e}")))?;
            if vk.is_weak() {
                return Err(Error::msg("Ed25519 public key is weak (small-order point)"));
            }
            Ok((alg, ParsedCoseKey::Ed25519(vk)))
        }
        // EC2 (2), ES256 (-7) / P-256 (1)
        (2, -7) => {
            let crv = cbor_map_get_int(&entries, -1)
                .and_then(cbor_as_i32)
                .ok_or_else(|| Error::msg("COSE EC2 key missing crv (-1)"))?;
            if crv != 1 {
                return Err(Error::msg(format!("Expected P-256 curve (1), got {crv}")));
            }
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing x (-2)"))?;
            let y = cbor_map_get_int(&entries, -3)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing y (-3)"))?;
            let sec1 = build_uncompressed_point(x, y, 32)?;
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| Error::msg(format!("Invalid P-256 public key: {e}")))?;
            Ok((alg, ParsedCoseKey::Es256(vk)))
        }
        // EC2 (2), ES384 (-35) / P-384 (2)
        (2, -35) => {
            let crv = cbor_map_get_int(&entries, -1)
                .and_then(cbor_as_i32)
                .ok_or_else(|| Error::msg("COSE EC2 key missing crv (-1)"))?;
            if crv != 2 {
                return Err(Error::msg(format!("Expected P-384 curve (2), got {crv}")));
            }
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing x (-2)"))?;
            let y = cbor_map_get_int(&entries, -3)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing y (-3)"))?;
            let sec1 = build_uncompressed_point(x, y, 48)?;
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| Error::msg(format!("Invalid P-384 public key: {e}")))?;
            Ok((alg, ParsedCoseKey::Es384(vk)))
        }
        // EC2 (2), ES512 (-36) / P-521 (3)
        (2, -36) => {
            let crv = cbor_map_get_int(&entries, -1)
                .and_then(cbor_as_i32)
                .ok_or_else(|| Error::msg("COSE EC2 key missing crv (-1)"))?;
            if crv != 3 {
                return Err(Error::msg(format!("Expected P-521 curve (3), got {crv}")));
            }
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing x (-2)"))?;
            let y = cbor_map_get_int(&entries, -3)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE EC2 key missing y (-3)"))?;
            let sec1 = build_uncompressed_point(x, y, 66)?;
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| Error::msg(format!("Invalid P-521 public key: {e}")))?;
            Ok((alg, ParsedCoseKey::Es512(vk)))
        }
        // RSA (3), RS256/RS384/RS512/PS256/PS384/PS512
        (3, -257 | -258 | -259 | -37 | -38 | -39) => {
            let n_bytes = cbor_map_get_int(&entries, -1)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE RSA key missing n (-1)"))?;
            let e_bytes = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| Error::msg("COSE RSA key missing e (-2)"))?;
            let n = BigUint::from_bytes_be(n_bytes);
            let e = BigUint::from_bytes_be(e_bytes);
            let key = RsaPublicKey::new(n, e)
                .map_err(|err| Error::msg(format!("Invalid RSA public key: {err}")))?;
            if key.n().bits() < 2048 || key.size() * 8 < 2048 {
                return Err(Error::msg(format!(
                    "RSA public key modulus too small: {} bits (minimum 2048)",
                    key.n().bits()
                )));
            }
            Ok((alg, ParsedCoseKey::Rsa { alg, key }))
        }
        _ => Err(Error::msg(format!(
            "Unsupported COSE key type ({kty}) / algorithm ({alg})"
        ))),
    }
}

/// Verifies a WebAuthn registration response (`webauthn.create`).
///
/// Only `fmt == "none"` with an empty `attStmt` CBOR map is accepted; AAGUID in
/// `RegistrationInfo` is therefore self-asserted (unattested).
pub fn verify_registration_response(
    params: VerifyRegistrationParams<'_>,
) -> Result<VerifiedRegistrationResponse> {
    if params.response.get("type").and_then(Value::as_str) != Some("public-key") {
        return Err(Error::msg(
            "Invalid credential type in registration response (expected \"public-key\")",
        ));
    }

    let resp_id = params
        .response
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("Missing or empty credential id in registration response"))?;
    let resp_raw_id = params
        .response
        .get("rawId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("Missing or empty rawId in registration response"))?;
    if resp_raw_id != resp_id {
        return Err(Error::msg(
            "Credential rawId does not match id in registration response",
        ));
    }

    let resp_obj = params
        .response
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::msg("Missing response object in registration payload"))?;

    let client_data_b64 = resp_obj
        .get("clientDataJSON")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("Missing clientDataJSON"))?;
    let attestation_obj_b64 = resp_obj
        .get("attestationObject")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("Missing attestationObject"))?;

    let (_raw_client_data, client_data) = verify_client_data(
        client_data_b64,
        "webauthn.create",
        params.expected_challenge,
        params.expected_origins,
    )?;

    let att_bytes = decode_base64url(attestation_obj_b64)?;
    let att_cbor: CborValue = ciborium::de::from_reader(att_bytes.as_slice())
        .map_err(|e| Error::msg(format!("Invalid attestationObject CBOR: {e}")))?;
    let CborValue::Map(att_entries) = att_cbor else {
        return Err(Error::msg("attestationObject is not a CBOR map"));
    };

    let fmt = cbor_map_get_text(&att_entries, "fmt")
        .and_then(|v| match v {
            CborValue::Text(s) => Some(s.clone()),
            _ => None,
        })
        .ok_or_else(|| Error::msg("attestationObject missing fmt"))?;

    let att_stmt = cbor_map_get_text(&att_entries, "attStmt")
        .and_then(|v| match v {
            CborValue::Map(m) => Some(m),
            _ => None,
        })
        .ok_or_else(|| Error::msg("attestationObject missing attStmt map"))?;

    match fmt.as_str() {
        "none" => {
            if !att_stmt.is_empty() {
                return Err(Error::msg(
                    "Attestation statement must be empty for fmt \"none\"",
                ));
            }
        }
        other => {
            return Err(Error::msg(format!(
                "Unsupported or unverified attestation format: {other}"
            )));
        }
    }

    let auth_data = cbor_map_get_text(&att_entries, "authData")
        .and_then(cbor_as_bytes)
        .ok_or_else(|| Error::msg("attestationObject missing authData"))?;

    if auth_data.len() < 37 {
        return Err(Error::msg("authenticatorData too short"));
    }

    let rp_id_hash = &auth_data[0..32];
    let expected_rp_hash = Sha256::digest(params.expected_rp_id.as_bytes());
    if !bool::from(rp_id_hash.ct_eq(expected_rp_hash.as_slice())) {
        return Err(Error::msg("RP ID hash mismatch"));
    }

    let flags = auth_data[32];
    let user_present = (flags & 0x01) != 0;
    let user_verified = (flags & 0x04) != 0;
    let backup_eligible = (flags & 0x08) != 0;
    let backup_state = (flags & 0x10) != 0;
    let attested_data = (flags & 0x40) != 0;
    let has_extensions = (flags & 0x80) != 0;

    if !user_present {
        return Err(Error::msg("User Present (UP) flag not set"));
    }
    if params.require_user_verification && !user_verified {
        return Err(Error::msg(
            "User Verification (UV) required but UV flag not set",
        ));
    }
    if backup_state && !backup_eligible {
        return Err(Error::msg(
            "Invalid authenticator flags: backup state (BS) set without backup eligibility (BE)",
        ));
    }
    if !attested_data {
        return Err(Error::msg("Attested Credential Data (AT) flag not set"));
    }

    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Attested credential data starts at offset 37:
    // 16 bytes AAGUID + 2 bytes credIdLen + credIdLen bytes credentialId + CBOR COSE key
    if auth_data.len() < 55 {
        return Err(Error::msg("Attested credential data truncated"));
    }
    let aaguid = format_aaguid(&auth_data[37..53]);
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if cred_id_len == 0 || cred_id_len > 1023 {
        return Err(Error::msg(format!(
            "Invalid credential ID length: {cred_id_len} (must be 1..=1023 bytes)"
        )));
    }
    let cred_id_end = 55 + cred_id_len;
    if auth_data.len() <= cred_id_end {
        return Err(Error::msg("Credential ID / public key truncated"));
    }
    let credential_id_bytes = &auth_data[55..cred_id_end];
    let credential_id = encode_base64url(credential_id_bytes);

    if resp_id != credential_id {
        return Err(Error::msg(
            "Credential ID in response does not match attested credential ID",
        ));
    }

    // Read the COSE public key CBOR object and validate any extension data / trailing bytes.
    let remaining = &auth_data[cred_id_end..];
    let mut cursor = std::io::Cursor::new(remaining);
    let cose_val: CborValue = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| Error::msg(format!("Failed to decode credentialPublicKey CBOR: {e}")))?;
    let cose_len = cursor.position() as usize;
    let cose_public_key_bytes = remaining[..cose_len].to_vec();
    let _ = cose_val;

    if has_extensions {
        let ext_val: CborValue = ciborium::de::from_reader(&mut cursor).map_err(|e| {
            Error::msg(format!(
                "Failed to decode authenticator extensions CBOR: {e}"
            ))
        })?;
        if !matches!(ext_val, CborValue::Map(_)) {
            return Err(Error::msg(
                "Authenticator extension data must be a CBOR map",
            ));
        }
    }
    if cursor.position() as usize != remaining.len() {
        return Err(Error::msg(
            "Unexpected trailing bytes in authenticatorData after credentialPublicKey",
        ));
    }

    let (alg, _parsed_key) = parse_cose_public_key(&cose_public_key_bytes)?;

    let allowed = params
        .supported_algorithm_ids
        .unwrap_or(DEFAULT_SUPPORTED_COSE_ALGORITHM_IDS);
    if !allowed.contains(&alg) {
        return Err(Error::msg(format!(
            "Unsupported registration COSE algorithm: {alg}"
        )));
    }

    let credential_device_type = if backup_eligible {
        "multiDevice".to_owned()
    } else {
        "singleDevice".to_owned()
    };

    Ok(VerifiedRegistrationResponse {
        verified: true,
        registration_info: Some(RegistrationInfo {
            fmt,
            aaguid,
            credential_device_type,
            credential_backed_up: backup_state,
            credential: VerifiedCredential {
                id: credential_id,
                public_key: cose_public_key_bytes,
                counter,
            },
            user_verified,
            origin: client_data.origin,
            rp_id: params.expected_rp_id.to_owned(),
        }),
    })
}

/// Verifies a WebAuthn authentication assertion response (`webauthn.get`).
pub fn verify_authentication_response(
    params: VerifyAuthenticationParams<'_>,
) -> Result<VerifiedAuthenticationResponse> {
    let resp_obj = params
        .response
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::msg("Missing response object in authentication payload"))?;

    let client_data_b64 = resp_obj
        .get("clientDataJSON")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("Missing clientDataJSON"))?;
    let auth_data_b64 = resp_obj
        .get("authenticatorData")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("Missing authenticatorData"))?;
    let sig_b64 = resp_obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("Missing signature"))?;

    let (raw_client_data, client_data) = verify_client_data(
        client_data_b64,
        "webauthn.get",
        params.expected_challenge,
        params.expected_origins,
    )?;

    let auth_data = decode_base64url(auth_data_b64)?;
    if auth_data.len() < 37 {
        return Err(Error::msg("authenticatorData too short"));
    }

    let rp_id_hash = &auth_data[0..32];
    let expected_rp_hash = Sha256::digest(params.expected_rp_id.as_bytes());
    if !bool::from(rp_id_hash.ct_eq(expected_rp_hash.as_slice())) {
        return Err(Error::msg("RP ID hash mismatch"));
    }

    let flags = auth_data[32];
    let user_present = (flags & 0x01) != 0;
    let user_verified = (flags & 0x04) != 0;
    let backup_eligible = (flags & 0x08) != 0;
    let backup_state = (flags & 0x10) != 0;

    if !user_present {
        return Err(Error::msg("User Present (UP) flag not set"));
    }
    if params.require_user_verification && !user_verified {
        return Err(Error::msg(
            "User Verification (UV) required but UV flag not set",
        ));
    }
    if backup_state && !backup_eligible {
        return Err(Error::msg(
            "Invalid authenticator flags: backup state (BS) set without backup eligibility (BE)",
        ));
    }

    let new_counter =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (new_counter > 0 || params.credential_counter > 0)
        && new_counter <= params.credential_counter
    {
        return Err(Error::msg(format!(
            "Response counter value {new_counter} was lower than expected {}",
            params.credential_counter
        )));
    }

    let client_data_hash = Sha256::digest(&raw_client_data);
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let signature_bytes = decode_base64url(sig_b64)?;
    let (_alg, parsed_key) = parse_cose_public_key(params.credential_public_key)?;

    verify_cose_signature(&parsed_key, &signed_data, &signature_bytes)?;

    let credential_device_type = if backup_eligible {
        "multiDevice".to_owned()
    } else {
        "singleDevice".to_owned()
    };

    Ok(VerifiedAuthenticationResponse {
        verified: true,
        authentication_info: AuthenticationInfo {
            credential_id: params.credential_id.to_owned(),
            new_counter,
            user_verified,
            credential_device_type,
            credential_backed_up: backup_state,
            origin: client_data.origin,
            rp_id: params.expected_rp_id.to_owned(),
        },
    })
}

fn verify_cose_signature(key: &ParsedCoseKey, data: &[u8], sig: &[u8]) -> Result<()> {
    use p256::ecdsa::signature::Verifier as _;
    match key {
        ParsedCoseKey::Es256(vk) => {
            let parsed_sig = p256::ecdsa::Signature::from_der(sig)
                .or_else(|_| p256::ecdsa::Signature::from_slice(sig))
                .map_err(|e| Error::msg(format!("Invalid ES256 signature encoding: {e}")))?;
            vk.verify(data, &parsed_sig)
                .map_err(|e| Error::msg(format!("ES256 signature verification failed: {e}")))
        }
        ParsedCoseKey::Es384(vk) => {
            let parsed_sig = p384::ecdsa::Signature::from_der(sig)
                .or_else(|_| p384::ecdsa::Signature::from_slice(sig))
                .map_err(|e| Error::msg(format!("Invalid ES384 signature encoding: {e}")))?;
            vk.verify(data, &parsed_sig)
                .map_err(|e| Error::msg(format!("ES384 signature verification failed: {e}")))
        }
        ParsedCoseKey::Es512(vk) => {
            let parsed_sig = p521::ecdsa::Signature::from_der(sig)
                .or_else(|_| p521::ecdsa::Signature::from_slice(sig))
                .map_err(|e| Error::msg(format!("Invalid ES512 signature encoding: {e}")))?;
            vk.verify(data, &parsed_sig)
                .map_err(|e| Error::msg(format!("ES512 signature verification failed: {e}")))
        }
        ParsedCoseKey::Ed25519(vk) => {
            if vk.is_weak() {
                return Err(Error::msg("Ed25519 public key is weak (small-order point)"));
            }
            let parsed_sig = Ed25519Signature::from_slice(sig)
                .map_err(|e| Error::msg(format!("Invalid Ed25519 signature encoding: {e}")))?;
            vk.verify_strict(data, &parsed_sig)
                .map_err(|e| Error::msg(format!("Ed25519 signature verification failed: {e}")))
        }
        ParsedCoseKey::Rsa { alg, key } => match alg {
            -257 => {
                let vk = Pkcs1v15Key::<Sha256>::new(key.clone());
                let parsed = Pkcs1v15Sig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid RS256 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("RS256 signature verification failed: {e}")))
            }
            -258 => {
                let vk = Pkcs1v15Key::<Sha384>::new(key.clone());
                let parsed = Pkcs1v15Sig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid RS384 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("RS384 signature verification failed: {e}")))
            }
            -259 => {
                let vk = Pkcs1v15Key::<Sha512>::new(key.clone());
                let parsed = Pkcs1v15Sig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid RS512 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("RS512 signature verification failed: {e}")))
            }
            -37 => {
                let vk = PssKey::<Sha256>::new(key.clone());
                let parsed = PssSig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid PS256 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("PS256 signature verification failed: {e}")))
            }
            -38 => {
                let vk = PssKey::<Sha384>::new(key.clone());
                let parsed = PssSig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid PS384 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("PS384 signature verification failed: {e}")))
            }
            -39 => {
                let vk = PssKey::<Sha512>::new(key.clone());
                let parsed = PssSig::try_from(sig)
                    .map_err(|e| Error::msg(format!("Invalid PS512 signature: {e}")))?;
                vk.verify(data, &parsed)
                    .map_err(|e| Error::msg(format!("PS512 signature verification failed: {e}")))
            }
            other => Err(Error::msg(format!(
                "Unsupported RSA COSE algorithm: {other}"
            ))),
        },
    }
}

/// Generates a 32-byte cryptographically random challenge encoded as base64url.
pub fn generate_challenge() -> Result<String> {
    let mut buf = [0u8; 32];
    better_auth_crypto::random::generate_random_string(32, better_auth_crypto::Alphabet::UrlSafe)
        .map_err(|e| Error::msg(e.to_string()))
        .map(|s| {
            buf.copy_from_slice(&s.as_bytes()[..32]);
            encode_base64url(&buf)
        })
}

/// Credential descriptor serialized in `excludeCredentials` / `allowCredentials`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialDescriptor {
    pub id: String,
    #[serde(rename = "type")]
    pub cred_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// Generates `PublicKeyCredentialCreationOptionsJSON` matching `@simplewebauthn/server`.
#[allow(clippy::too_many_arguments)]
pub fn generate_registration_options(
    rp_name: &str,
    rp_id: &str,
    user_id: &[u8],
    user_name: &str,
    user_display_name: &str,
    exclude_credentials: Vec<CredentialDescriptor>,
    supported_algorithm_ids: Option<&[CoseAlgorithmIdentifier]>,
    authenticator_selection: Value,
    extensions: Option<Value>,
) -> Result<(String, Value)> {
    let challenge = generate_challenge()?;
    let alg_ids = supported_algorithm_ids.unwrap_or(DEFAULT_OFFERED_ALGORITHM_IDS);
    let pub_key_cred_params: Vec<Value> = alg_ids
        .iter()
        .map(|alg| json!({ "alg": alg, "type": "public-key" }))
        .collect();

    let mut obj = serde_json::Map::new();
    obj.insert("challenge".to_owned(), json!(challenge));
    obj.insert("rp".to_owned(), json!({ "name": rp_name, "id": rp_id }));
    obj.insert(
        "user".to_owned(),
        json!({
            "id": encode_base64url(user_id),
            "name": user_name,
            "displayName": user_display_name,
        }),
    );
    obj.insert(
        "pubKeyCredParams".to_owned(),
        Value::Array(pub_key_cred_params),
    );
    obj.insert("timeout".to_owned(), json!(60_000));
    obj.insert("attestation".to_owned(), json!("none"));
    obj.insert(
        "excludeCredentials".to_owned(),
        serde_json::to_value(exclude_credentials)?,
    );
    obj.insert("authenticatorSelection".to_owned(), authenticator_selection);
    if let Some(ext) = extensions {
        obj.insert("extensions".to_owned(), ext);
    }

    Ok((challenge, Value::Object(obj)))
}

/// Generates `PublicKeyCredentialRequestOptionsJSON` matching `@simplewebauthn/server`.
pub fn generate_authentication_options(
    rp_id: &str,
    allow_credentials: Vec<CredentialDescriptor>,
    user_verification: &str,
    extensions: Option<Value>,
) -> Result<(String, Value)> {
    let challenge = generate_challenge()?;
    let mut obj = serde_json::Map::new();
    obj.insert("rpId".to_owned(), json!(rp_id));
    obj.insert("challenge".to_owned(), json!(challenge));
    obj.insert(
        "allowCredentials".to_owned(),
        serde_json::to_value(allow_credentials)?,
    );
    obj.insert("timeout".to_owned(), json!(60_000));
    obj.insert("userVerification".to_owned(), json!(user_verification));
    if let Some(ext) = extensions {
        obj.insert("extensions".to_owned(), ext);
    }
    Ok((challenge, Value::Object(obj)))
}
