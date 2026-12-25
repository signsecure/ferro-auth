//! Sign-In With Ethereum (EIP-4361 + EIP-191 + EIP-55 + secp256k1 `ecrecover`) plugin.
//!
//! Ported from `packages/better-auth/src/plugins/siwe/`.

use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use better_auth::cookies::set_session_cookie;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::{current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, Where};
use better_auth_core::db::schema::{
    BetterAuthPluginDBSchema, DBFieldAttribute, DBTableIndex, OnDelete, PluginTableSchema,
};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Result, is_api_error};
use better_auth_core::types::{
    AsyncCallback, CreateSessionOptions, EndpointDef, EndpointMetadata, HttpMethod, Plugin,
    SessionWithUser, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_utils::email::{PlaceholderEmailOptions, create_placeholder_email, is_valid_email};
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use url::Url;

use crate::common::{PluginSchemaOverrides, fail, fail_with, merge_plugin_schema};

const SIWE_VERIFICATION_IDENTIFIER_PREFIX: &str = "siwe:";
const VERIFICATION_IDENTIFIER_MAX_LENGTH: usize = 255;
const SIWE_NONCE_MAX_LENGTH: usize =
    VERIFICATION_IDENTIFIER_MAX_LENGTH - SIWE_VERIFICATION_IDENTIFIER_PREFIX.len();

static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:([a-zA-Z][a-zA-Z0-9+.-]*)://)?(\S+) wants you to sign in with your Ethereum account:$")
        .unwrap()
});
static ADDRESS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^0x[a-fA-F0-9]{40}$").unwrap());
static FIELD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z ]+): (.*)$").unwrap());
static SCHEME_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9+.-]*://").unwrap());

/// Parsed fields from an ERC-4361 Sign-In With Ethereum message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSiweMessage {
    /// Optional URI scheme prefix before domain.
    pub scheme: Option<String>,
    /// RFC 3986 authority domain.
    pub domain: Option<String>,
    /// Ethereum address (`0x` + 40 hex chars).
    pub address: Option<String>,
    /// `URI:` field.
    pub uri: Option<String>,
    /// `Version:` field.
    pub version: Option<String>,
    /// `Chain ID:` integer value.
    pub chain_id: Option<i64>,
    /// `Nonce:` field.
    pub nonce: Option<String>,
    /// `Issued At:` RFC 3339 timestamp string.
    pub issued_at: Option<String>,
    /// `Expiration Time:` RFC 3339 timestamp string.
    pub expiration_time: Option<String>,
    /// `Not Before:` RFC 3339 timestamp string.
    pub not_before: Option<String>,
    /// `Request ID:` field.
    pub request_id: Option<String>,
}

/// Strictly parses and validates an ERC-4361 Sign-In With Ethereum message.
///
/// Enforces required fields and exact EIP-4361 ordering, rejects duplicate/unknown fields,
/// validates `Version: 1`, strict positive integer `Chain ID`, RFC 3339 `Issued At`,
/// optional RFC 3339 `Expiration Time` / `Not Before`, valid `URI`, and EIP-55 checksum
/// for any mixed-case Ethereum address.
fn parse_siwe_message_strict(message: &str) -> Option<ParsedSiweMessage> {
    let lines: Vec<&str> = message
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    if lines.len() < 8 {
        return None;
    }

    // Line 0: [ scheme "://" ] domain " wants you to sign in with your Ethereum account:"
    let header_caps = HEADER_RE.captures(lines[0])?;
    let scheme = header_caps.get(1).map(|m| m.as_str().to_owned());
    let domain = header_caps.get(2).map(|m| m.as_str().to_owned())?;

    // Line 1: Ethereum address (strictly exact line, no leading/trailing spaces)
    let raw_addr = lines[1];
    if !ADDRESS_RE.is_match(raw_addr) {
        return None;
    }
    // Enforce EIP-55 checksum whenever mixed-case hex letters are present.
    let hex_part = &raw_addr[2..];
    let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
    let checksummed = to_checksum_address(raw_addr)?;
    if has_upper && has_lower && raw_addr != checksummed {
        return None;
    }

    // Line 2: mandatory empty line
    if !lines[2].is_empty() {
        return None;
    }

    // Optional single-line statement followed by mandatory empty line
    let mut idx = 3usize;
    if idx < lines.len() && !lines[idx].is_empty() {
        // Statement line must not look like the start of URI field without preceding blank line.
        if lines[idx].starts_with("URI: ") {
            return None;
        }
        idx += 1;
        if idx >= lines.len() || !lines[idx].is_empty() {
            return None;
        }
        idx += 1;
    } else if idx < lines.len() && lines[idx].is_empty() {
        idx += 1;
    } else {
        return None;
    }

    // Required fields in exact EIP-4361 order: URI, Version, Chain ID, Nonce, Issued At
    let uri = lines.get(idx)?.strip_prefix("URI: ")?.to_owned();
    if uri.is_empty() || Url::parse(&uri).is_err() {
        return None;
    }
    idx += 1;

    let version = lines.get(idx)?.strip_prefix("Version: ")?.to_owned();
    if version != "1" {
        return None;
    }
    idx += 1;

    let chain_id_str = lines.get(idx)?.strip_prefix("Chain ID: ")?;
    if chain_id_str.is_empty() || !chain_id_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let chain_id: i64 = chain_id_str.parse().ok()?;
    if chain_id <= 0 {
        return None;
    }
    idx += 1;

    let nonce = lines.get(idx)?.strip_prefix("Nonce: ")?.to_owned();
    if !is_valid_siwe_nonce(&nonce) {
        return None;
    }
    idx += 1;

    let issued_at = lines.get(idx)?.strip_prefix("Issued At: ")?.to_owned();
    DateTime::parse_from_rfc3339(&issued_at).ok()?;
    idx += 1;

    // Optional fields in exact EIP-4361 order (no duplicates allowed)
    let mut expiration_time = None;
    let mut not_before = None;
    let mut request_id = None;

    if let Some(line) = lines.get(idx)
        && let Some(val) = line.strip_prefix("Expiration Time: ")
    {
        DateTime::parse_from_rfc3339(val).ok()?;
        expiration_time = Some(val.to_owned());
        idx += 1;
    }

    if let Some(line) = lines.get(idx)
        && let Some(val) = line.strip_prefix("Not Before: ")
    {
        DateTime::parse_from_rfc3339(val).ok()?;
        not_before = Some(val.to_owned());
        idx += 1;
    }

    if let Some(line) = lines.get(idx)
        && let Some(val) = line.strip_prefix("Request ID: ")
    {
        request_id = Some(val.to_owned());
        idx += 1;
    }

    if let Some(&"Resources:") = lines.get(idx) {
        idx += 1;
        while idx < lines.len() {
            let res_uri = lines[idx].strip_prefix("- ")?;
            if res_uri.is_empty() || Url::parse(res_uri).is_err() {
                return None;
            }
            idx += 1;
        }
    }

    // Reject any trailing / duplicate / out-of-order lines.
    if idx != lines.len() {
        return None;
    }

    Some(ParsedSiweMessage {
        scheme,
        domain: Some(domain),
        address: Some(checksummed),
        uri: Some(uri),
        version: Some(version),
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        issued_at: Some(issued_at),
        expiration_time,
        not_before,
        request_id,
    })
}

/// Validates that the SIWE `URI` field's host/authority matches the configured expected `domain`.
fn uri_matches_domain(uri_str: &str, expected_domain: &str) -> bool {
    let Ok(parsed) = Url::parse(uri_str) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let expected_norm = normalize_siwe_domain(expected_domain);
    let uri_authority = match parsed.port() {
        Some(port) => format!("{host}:{port}").to_ascii_lowercase(),
        None => host.to_ascii_lowercase(),
    };
    if expected_norm.contains(':') {
        uri_authority == expected_norm
    } else {
        host.to_ascii_lowercase() == expected_norm
    }
}

/// Parses an ERC-4361 SIWE message (supports LF and CRLF; never panics).
pub fn parse_siwe_message(message: &str) -> ParsedSiweMessage {
    let mut result = ParsedSiweMessage::default();
    let lines: Vec<&str> = message
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();

    if let Some(first) = lines.first()
        && let Some(caps) = HEADER_RE.captures(first)
    {
        result.scheme = caps.get(1).map(|m| m.as_str().to_owned());
        result.domain = caps.get(2).map(|m| m.as_str().to_owned());
    }

    if let Some(second) = lines.get(1) {
        let trimmed = second.trim();
        if ADDRESS_RE.is_match(trimmed) {
            result.address = Some(trimmed.to_owned());
        }
    }

    for line in &lines {
        let Some(caps) = FIELD_RE.captures(line) else {
            continue;
        };
        let key = &caps[1];
        let val = &caps[2];
        match key {
            "URI" => result.uri = Some(val.to_owned()),
            "Version" => result.version = Some(val.to_owned()),
            "Chain ID" => {
                if let Ok(parsed) = val.parse::<i64>() {
                    result.chain_id = Some(parsed);
                }
            }
            "Nonce" => result.nonce = Some(val.to_owned()),
            "Issued At" => result.issued_at = Some(val.to_owned()),
            "Expiration Time" => result.expiration_time = Some(val.to_owned()),
            "Not Before" => result.not_before = Some(val.to_owned()),
            "Request ID" => result.request_id = Some(val.to_owned()),
            _ => {}
        }
    }

    result
}

/// Normalizes a SIWE domain (strips scheme and path, lowercases) for comparison.
pub fn normalize_siwe_domain(domain: &str) -> String {
    let lower = domain.trim().to_ascii_lowercase();
    let without_scheme = SCHEME_PREFIX_RE.replace(&lower, "");
    match without_scheme.find('/') {
        Some(idx) => without_scheme[..idx].to_owned(),
        None => without_scheme.into_owned(),
    }
}

/// Converts a valid 20-byte Ethereum address (`0x` + 40 hex chars) to EIP-55 mixed-case checksum format.
pub fn to_checksum_address(address: &str) -> Option<String> {
    if !ADDRESS_RE.is_match(address) {
        return None;
    }
    let lower = address[2..].to_ascii_lowercase();
    let hash = hex::encode(Keccak256::digest(lower.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, hash_byte) in lower.chars().zip(hash.bytes()) {
        if ch.is_ascii_alphabetic() && hash_byte >= b'8' {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// Computes the EIP-191 personal_sign message hash:
/// `keccak256("\x19Ethereum Signed Message:\n" + len(message) + message)`.
pub fn eip191_hash(message: &str) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Recovers the EIP-55 checksum Ethereum address from an EIP-191 signature (`0x` + 130 hex chars).
pub fn recover_eip191_address(message: &str, signature_hex: &str) -> Option<String> {
    let stripped = signature_hex
        .strip_prefix("0x")
        .or_else(|| signature_hex.strip_prefix("0X"))
        .unwrap_or(signature_hex);
    let bytes = hex::decode(stripped).ok()?;
    if bytes.len() != 65 {
        return None;
    }
    let rec_id_byte = match bytes[64] {
        27 | 0 => 0u8,
        28 | 1 => 1u8,
        _ => return None,
    };
    let rec_id = RecoveryId::from_byte(rec_id_byte)?;
    let sig = Signature::from_slice(&bytes[..64]).ok()?;
    // Enforce EIP-2 canonical low-S signatures (reject malleable high-S signatures).
    if sig.normalize_s().is_some() {
        return None;
    }
    let hash = eip191_hash(message);
    let vk = VerifyingKey::recover_from_prehash(&hash, &sig, rec_id).ok()?;
    let encoded = vk.to_encoded_point(false);
    let pubkey_bytes = encoded.as_bytes();
    if pubkey_bytes.len() != 65 || pubkey_bytes[0] != 0x04 {
        return None;
    }
    let addr_hash = Keccak256::digest(&pubkey_bytes[1..]);
    let raw_addr = format!("0x{}", hex::encode(&addr_hash[12..32]));
    to_checksum_address(&raw_addr)
}

/// Verifies an EIP-191 signature against `expected_address` using pure-Rust `k256` `ecrecover`.
pub fn verify_eip191_signature(message: &str, signature_hex: &str, expected_address: &str) -> bool {
    let Some(expected) = to_checksum_address(expected_address) else {
        return false;
    };
    let Some(recovered) = recover_eip191_address(message, signature_hex) else {
        return false;
    };
    recovered == expected
}

/// Checks whether a nonce satisfies ERC-4361 (8..=250 ASCII alphanumeric characters).
pub fn is_valid_siwe_nonce(nonce: &str) -> bool {
    nonce.len() >= 8
        && nonce.len() <= SIWE_NONCE_MAX_LENGTH
        && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// CAIP-122 CACAO payload passed to [`SIWEPluginOptions::verify_message`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacaoObject {
    /// Header `{ t: "caip122" }`.
    pub h: Value,
    /// Payload `{ domain, aud, nonce, iss, version }`.
    pub p: Value,
    /// Signature `{ t: "eip191", s: signature }`.
    pub s: Value,
}

/// Arguments passed to [`SIWEPluginOptions::verify_message`].
#[derive(Debug, Clone)]
pub struct SiweVerifyMessageArgs {
    /// Full ERC-4361 message text.
    pub message: String,
    /// Hex signature string.
    pub signature: String,
    /// Checksummed Ethereum address (`0x...`).
    pub address: String,
    /// EVM chain ID.
    pub chain_id: i64,
    /// CAIP-122 CACAO envelope.
    pub cacao: CacaoObject,
}

/// Arguments passed to [`SIWEPluginOptions::ens_lookup`].
#[derive(Debug, Clone)]
pub struct EnsLookupArgs {
    /// Checksummed Ethereum wallet address.
    pub wallet_address: String,
}

/// Result returned by [`SIWEPluginOptions::ens_lookup`].
#[derive(Debug, Clone, Default)]
pub struct EnsLookupResult {
    /// ENS name, if resolved.
    pub name: Option<String>,
    /// ENS avatar URL, if resolved.
    pub avatar: Option<String>,
}

/// Options for the [`siwe`] plugin.
#[derive(Clone)]
pub struct SiwePluginOptions {
    /// Expected SIWE domain (RFC 3986 authority).
    pub domain: String,
    /// Custom email domain for generated wallet emails (defaults to `siwe.placeholder.invalid`).
    pub email_domain_name: Option<String>,
    /// Whether users may sign in without supplying an email. Defaults to `true`.
    pub anonymous: bool,
    /// Nonce generator callback (defaults to 17-character alphanumeric random string).
    pub get_nonce: Option<AsyncCallback<(), String>>,
    /// Signature verifier callback (defaults to pure-Rust EIP-191 `k256` `ecrecover`).
    pub verify_message: Option<AsyncCallback<SiweVerifyMessageArgs, bool>>,
    /// Optional ENS reverse-lookup callback.
    pub ens_lookup: Option<AsyncCallback<EnsLookupArgs, EnsLookupResult>>,
    /// Optional schema table/column name overrides.
    pub schema: Option<PluginSchemaOverrides>,
}

impl SiwePluginOptions {
    /// Creates options for the given domain with defaults (anonymous=true, pure-Rust ecrecover).
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            email_domain_name: None,
            anonymous: true,
            get_nonce: None,
            verify_message: None,
            ens_lookup: None,
            schema: None,
        }
    }
}

impl std::fmt::Debug for SiwePluginOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiwePluginOptions")
            .field("domain", &self.domain)
            .field("email_domain_name", &self.email_domain_name)
            .field("anonymous", &self.anonymous)
            .field("has_get_nonce", &self.get_nonce.is_some())
            .field("has_verify_message", &self.verify_message.is_some())
            .field("has_ens_lookup", &self.ens_lookup.is_some())
            .finish()
    }
}

/// Default database schema for the SIWE plugin (`walletAddress` table).
pub fn siwe_schema() -> BetterAuthPluginDBSchema {
    let mut table = PluginTableSchema::new([
        (
            "userId",
            DBFieldAttribute::string()
                .references("user", "id", OnDelete::Cascade)
                .required(true)
                .index(),
        ),
        ("address", DBFieldAttribute::string().required(true)),
        ("chainId", DBFieldAttribute::number().required(true)),
        (
            "isPrimary",
            DBFieldAttribute::boolean()
                .required(false)
                .default_value(false),
        ),
        ("createdAt", DBFieldAttribute::date().required(true)),
    ]);
    table.indexes = Some(vec![DBTableIndex::new(["address", "chainId"]).unique()]);
    IndexMap::from([("walletAddress".to_owned(), table)])
}

/// The Sign-In With Ethereum plugin.
#[derive(Debug, Clone)]
pub struct SiwePlugin {
    options: Arc<SiwePluginOptions>,
}

/// Creates a new [`SiwePlugin`].
pub fn siwe(options: SiwePluginOptions) -> SiwePlugin {
    SiwePlugin {
        options: Arc::new(options),
    }
}

fn make_nonce_endpoint(
    path: &'static str,
    operation_id: &'static str,
    opts: Arc<SiwePluginOptions>,
) -> EndpointDef {
    create_auth_endpoint(
        path,
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            operation_id: Some(operation_id.to_owned()),
            metadata: EndpointMetadata {
                openapi: Some(json!({
                    "description": "Generate a single-use ERC-4361 SIWE nonce",
                    "requestBody": {
                        "required": false,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "additionalProperties": false
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Generated SIWE nonce",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "nonce": { "type": "string" }
                                        },
                                        "required": ["nonce"]
                                    }
                                }
                            }
                        }
                    }
                })),
                ..Default::default()
            },
            middlewares: Vec::new(),
        },
        move |ctx| {
            let opts = opts.clone();
            Box::pin(async move {
                // Reject obsolete wallet-bound nonce inputs (body must be absent/null or empty `{}`).
                match &ctx.body {
                    Value::Null => {}
                    Value::Object(map) if map.is_empty() => {}
                    _ => {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "Unexpected body fields for SIWE nonce request",
                        )
                        .into());
                    }
                }

                let nonce = match &opts.get_nonce {
                    Some(gen_fn) => gen_fn(()).await?,
                    None => generate_random_string(17, Alphabet::Alphanumeric)
                        .map_err(better_auth_core::Error::other)?,
                };
                if !is_valid_siwe_nonce(&nonce) {
                    return Err(fail_with(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "SIWE_INVALID_NONCE",
                        &format!(
                            "SIWE getNonce must return an ERC-4361 nonce: 8-{SIWE_NONCE_MAX_LENGTH} alphanumeric characters."
                        ),
                    ));
                }

                let adapter = ctx.context.require_internal_adapter()?;
                let mut record = DbRecord::new();
                record.insert(
                    "identifier".to_owned(),
                    DbValue::String(format!("{SIWE_VERIFICATION_IDENTIFIER_PREFIX}{nonce}")),
                );
                record.insert("value".to_owned(), DbValue::String(nonce.clone()));
                record.insert(
                    "expiresAt".to_owned(),
                    DbValue::Date(Utc::now() + Duration::minutes(15)),
                );
                let created = adapter.create_verification_value(record).await?;
                if created.is_none() {
                    return Err(fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION,
                    ));
                }

                Ok(json!({ "nonce": nonce }))
            })
        },
    )
}

#[async_trait]
impl Plugin for SiwePlugin {
    fn id(&self) -> &str {
        "siwe"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(merge_plugin_schema(
            siwe_schema(),
            self.options.schema.as_ref(),
        ))
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();
        endpoints.insert(
            "getSiweNonce".to_owned(),
            make_nonce_endpoint("/siwe/nonce", "getSiweNonce", self.options.clone()),
        );
        endpoints.insert(
            "getNonce".to_owned(),
            make_nonce_endpoint("/siwe/get-nonce", "getNonce", self.options.clone()),
        );

        let opts = self.options.clone();
        let verify = create_auth_endpoint(
            "/siwe/verify",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("verifySiweMessage".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Verify an ERC-4361 Sign-In With Ethereum message and signature",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "message": { "type": "string" },
                                            "signature": { "type": "string" },
                                            "email": { "type": "string", "format": "email" }
                                        },
                                        "required": ["message", "signature"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "SIWE verification succeeded",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "token": { "type": "string" },
                                                "success": { "type": "boolean" },
                                                "user": {
                                                    "type": "object",
                                                    "properties": {
                                                        "id": { "type": "string" },
                                                        "walletAddress": { "type": "string" },
                                                        "chainId": { "type": "integer" }
                                                    },
                                                    "required": ["id", "walletAddress", "chainId"]
                                                }
                                            },
                                            "required": ["token", "success", "user"]
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    let Some(obj) = ctx.body.as_object() else {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "Invalid request body",
                        )
                        .into());
                    };
                    // Strict body validation: reject unknown keys (e.g. obsolete walletAddress/chainId).
                    for key in obj.keys() {
                        if !matches!(key.as_str(), "message" | "signature" | "email") {
                            return Err(ApiError::with_message(
                                StatusCode::BAD_REQUEST,
                                format!("Unrecognized key in body: {key}"),
                            )
                            .into());
                        }
                    }

                    let message = obj
                        .get("message")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ApiError::with_message(StatusCode::BAD_REQUEST, "message is required")
                        })?
                        .to_owned();
                    let signature = obj
                        .get("signature")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ApiError::with_message(StatusCode::BAD_REQUEST, "signature is required")
                        })?
                        .to_owned();

                    let email_raw = match obj.get("email") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(s)) => Some(s.as_str()),
                        Some(_) => {
                            return Err(ApiError::with_message(
                                StatusCode::BAD_REQUEST,
                                "[body.email] Invalid email address",
                            )
                            .into());
                        }
                    };

                    let mut email_errors: Vec<&str> = Vec::new();
                    if let Some(e) = email_raw
                        && !is_valid_email(e)
                    {
                        email_errors.push("[body.email] Invalid email address");
                    }
                    if !opts.anonymous && email_raw.is_none_or(str::is_empty) {
                        email_errors.push(
                            "[body.email] Email is required when the anonymous plugin option is disabled.",
                        );
                    }
                    if !email_errors.is_empty() {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            email_errors.join("; "),
                        )
                        .into());
                    }
                    let email = email_raw.filter(|s| !s.is_empty()).map(str::to_owned);

                    let outcome: Result<Value> = async {
                        // Extract nonce first and consume it immediately (matching upstream
                        // `siwe/index.ts:152-160`) so failed or tampered verification attempts
                        // burn the nonce and cannot keep retrying against the same nonce.
                        let loose = parse_siwe_message(&message);
                        let Some(nonce) = loose
                            .nonce
                            .as_deref()
                            .filter(|n| is_valid_siwe_nonce(n))
                            .map(str::to_owned)
                        else {
                            return Err(fail_with(
                                StatusCode::UNAUTHORIZED,
                                "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                "Unauthorized: SIWE message does not match the expected nonce, domain, address, or chain ID",
                            ));
                        };

                        let internal = ctx.context.require_internal_adapter()?;
                        let verification = internal
                            .consume_verification_value(&format!(
                                "{SIWE_VERIFICATION_IDENTIFIER_PREFIX}{nonce}"
                            ))
                            .await?;
                        if verification.is_none() {
                            return Err(fail_with(
                                StatusCode::UNAUTHORIZED,
                                "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
                                "Unauthorized: Invalid or expired nonce",
                            ));
                        }

                        // Enforce strict EIP-4361 message grammar, ordering, uniqueness,
                        // EIP-55 checksum (for mixed-case addresses), Version: 1, RFC 3339
                        // timestamps, domain binding, and URI audience validation.
                        let Some(parsed) = parse_siwe_message_strict(&message) else {
                            return Err(fail_with(
                                StatusCode::UNAUTHORIZED,
                                "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                "Unauthorized: SIWE message does not match the expected nonce, domain, address, or chain ID",
                            ));
                        };

                        let (Some(wallet_address), Some(chain_id), Some(uri)) =
                            (parsed.address, parsed.chain_id, parsed.uri)
                        else {
                            return Err(fail_with(
                                StatusCode::UNAUTHORIZED,
                                "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                "Unauthorized: SIWE message does not match the expected nonce, domain, address, or chain ID",
                            ));
                        };
                        let domain_matches = parsed.domain.as_deref().is_some_and(|d| {
                            normalize_siwe_domain(d) == normalize_siwe_domain(&opts.domain)
                        });
                        if chain_id <= 0
                            || !domain_matches
                            || !uri_matches_domain(&uri, &opts.domain)
                        {
                            return Err(fail_with(
                                StatusCode::UNAUTHORIZED,
                                "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                "Unauthorized: SIWE message does not match the expected nonce, domain, address, or chain ID",
                            ));
                        }

                        let now = Utc::now();
                        if let Some(ref exp_str) = parsed.expiration_time {
                            let exp = DateTime::parse_from_rfc3339(exp_str).map_err(|_| {
                                fail_with(
                                    StatusCode::UNAUTHORIZED,
                                    "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                    "Unauthorized: Invalid SIWE expiration time",
                                )
                            })?;
                            if now >= exp.with_timezone(&Utc) {
                                return Err(fail_with(
                                    StatusCode::UNAUTHORIZED,
                                    "UNAUTHORIZED_SIWE_MESSAGE_EXPIRED",
                                    "Unauthorized: SIWE message has expired",
                                ));
                            }
                        }
                        if let Some(ref nb_str) = parsed.not_before {
                            let nb = DateTime::parse_from_rfc3339(nb_str).map_err(|_| {
                                fail_with(
                                    StatusCode::UNAUTHORIZED,
                                    "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
                                    "Unauthorized: Invalid SIWE notBefore timestamp",
                                )
                            })?;
                            if now < nb.with_timezone(&Utc) {
                                return Err(fail_with(
                                    StatusCode::UNAUTHORIZED,
                                    "UNAUTHORIZED_SIWE_MESSAGE_NOT_YET_VALID",
                                    "Unauthorized: SIWE message is not yet valid",
                                ));
                            }
                        }

                        let verify_args = SiweVerifyMessageArgs {
                            message: message.clone(),
                            signature: signature.clone(),
                            address: wallet_address.clone(),
                            chain_id,
                            cacao: CacaoObject {
                                h: json!({ "t": "caip122" }),
                                p: json!({
                                    "domain": opts.domain,
                                    "aud": opts.domain,
                                    "nonce": nonce,
                                    "iss": opts.domain,
                                    "version": "1",
                                }),
                                s: json!({ "t": "eip191", "s": signature }),
                            },
                        };

                        let verified = match &opts.verify_message {
                            Some(verifier) => verifier(verify_args).await?,
                            None => verify_eip191_signature(
                                &verify_args.message,
                                &verify_args.signature,
                                &verify_args.address,
                            ),
                        };
                        if !verified {
                            return Err(ApiError::with_message(
                                StatusCode::UNAUTHORIZED,
                                "Unauthorized: Invalid SIWE signature",
                            )
                            .into());
                        }

                        // Find existing wallet address (exact address + chainId, or same address on another chain).
                        let existing_exact = ctx
                            .context
                            .adapter
                            .find_one(FindOneArgs::new(
                                "walletAddress",
                                vec![
                                    Where::eq("address", wallet_address.clone()),
                                    Where::eq("chainId", chain_id),
                                ],
                            ))
                            .await?;

                        let mut user = if let Some(ref wa) = existing_exact {
                            let uid = wa.get("userId").and_then(DbValue::as_str).unwrap_or_default();
                            internal.find_user_by_id(uid).await?
                        } else {
                            let any_wa = ctx
                                .context
                                .adapter
                                .find_one(FindOneArgs::new(
                                    "walletAddress",
                                    vec![Where::eq("address", wallet_address.clone())],
                                ))
                                .await?;
                            if let Some(wa) = any_wa {
                                let uid =
                                    wa.get("userId").and_then(DbValue::as_str).unwrap_or_default();
                                internal.find_user_by_id(uid).await?
                            } else {
                                None
                            }
                        };

                        if user.is_none() {
                            let normalized_email = email.as_deref().map(|e| e.to_ascii_lowercase());
                            let wallet_email = match opts.email_domain_name.as_deref() {
                                Some(domain) if !domain.is_empty() => {
                                    format!("{wallet_address}@{domain}")
                                }
                                _ => create_placeholder_email(&PlaceholderEmailOptions {
                                    identifier: &wallet_address,
                                    namespace: "siwe",
                                })
                                .map_err(better_auth_core::Error::other)?,
                            };

                            let mut user_email = wallet_email.clone();
                            let mut email_claim_id: Option<String> = None;

                            if !opts.anonymous
                                && let Some(ref norm_email) = normalized_email
                            {
                                let claim_id = format!("siwe-email-claim-{norm_email}");
                                let reserved = internal
                                    .reserve_verification_value(
                                        &claim_id,
                                        &wallet_address,
                                        Utc::now() + Duration::seconds(60),
                                    )
                                    .await
                                    .unwrap_or(false);
                                if reserved {
                                    email_claim_id = Some(claim_id);
                                    if internal.find_user_by_email(norm_email, false).await?.is_none()
                                    {
                                        user_email = norm_email.clone();
                                    }
                                }
                            }

                            let ens = match &opts.ens_lookup {
                                Some(lookup) => {
                                    lookup(EnsLookupArgs {
                                        wallet_address: wallet_address.clone(),
                                    })
                                    .await?
                                }
                                None => EnsLookupResult::default(),
                            };

                            let create_siwe_user = |email_to_use: String| {
                                let ctx = ctx.clone();
                                let wallet_address = wallet_address.clone();
                                let ens_name = ens.name.clone().filter(|s| !s.is_empty());
                                let ens_avatar = ens.avatar.clone().unwrap_or_default();
                                async move {
                                    let adapter = ctx.context.adapter.clone();
                                    run_with_transaction(&adapter, move || {
                                        let ctx = ctx.clone();
                                        let wallet_address = wallet_address.clone();
                                        let email_to_use = email_to_use.clone();
                                        let ens_name = ens_name.clone();
                                        let ens_avatar = ens_avatar.clone();
                                        async move {
                                            let internal = ctx.context.require_internal_adapter()?;
                                            let mut u = DbRecord::new();
                                            u.insert(
                                                "name".to_owned(),
                                                DbValue::String(
                                                    ens_name.unwrap_or_else(|| wallet_address.clone()),
                                                ),
                                            );
                                            u.insert(
                                                "email".to_owned(),
                                                DbValue::String(email_to_use),
                                            );
                                            u.insert(
                                                "image".to_owned(),
                                                DbValue::String(ens_avatar),
                                            );
                                            let created_user = internal
                                                .create_user(
                                                    u,
                                                    UserProvisioningSource {
                                                        method: ValidateUserInfoMethod::Siwe,
                                                        oauth: None,
                                                        sso: None,
                                                    },
                                                )
                                                .await?;

                                            let tx_adapter = current_adapter(&ctx.context.adapter);
                                            let now = Utc::now();
                                            let mut wa = DbRecord::new();
                                            wa.insert(
                                                "userId".to_owned(),
                                                DbValue::String(created_user.id.clone()),
                                            );
                                            wa.insert(
                                                "address".to_owned(),
                                                DbValue::String(wallet_address.clone()),
                                            );
                                            wa.insert(
                                                "chainId".to_owned(),
                                                DbValue::Integer(chain_id),
                                            );
                                            wa.insert("isPrimary".to_owned(), DbValue::Bool(true));
                                            wa.insert("createdAt".to_owned(), DbValue::Date(now));
                                            tx_adapter
                                                .create(CreateArgs::new("walletAddress", wa))
                                                .await?;

                                            let mut acc = DbRecord::new();
                                            acc.insert(
                                                "userId".to_owned(),
                                                DbValue::String(created_user.id.clone()),
                                            );
                                            acc.insert(
                                                "providerId".to_owned(),
                                                DbValue::String("siwe".to_owned()),
                                            );
                                            acc.insert(
                                                "accountId".to_owned(),
                                                DbValue::String(format!(
                                                    "{wallet_address}:{chain_id}"
                                                )),
                                            );
                                            acc.insert("createdAt".to_owned(), DbValue::Date(now));
                                            acc.insert("updatedAt".to_owned(), DbValue::Date(now));
                                            internal.create_account(acc).await?;

                                            Ok(created_user)
                                        }
                                    })
                                    .await
                                }
                            };

                            let creation = create_siwe_user(user_email.clone()).await;
                            let created = match creation {
                                Ok(u) => Ok(u),
                                Err(err) => {
                                    if normalized_email.as_deref() != Some(user_email.as_str()) {
                                        Err(err)
                                    } else {
                                        let norm = normalized_email.as_deref().unwrap();
                                        let claimed_user =
                                            internal.find_user_by_email(norm, false).await?;
                                        let registered_wallet = ctx
                                            .context
                                            .adapter
                                            .find_one(FindOneArgs::new(
                                                "walletAddress",
                                                vec![
                                                    Where::eq("address", wallet_address.clone()),
                                                    Where::eq("chainId", chain_id),
                                                ],
                                            ))
                                            .await?;
                                        if claimed_user.is_none() || registered_wallet.is_some() {
                                            Err(err)
                                        } else {
                                            create_siwe_user(wallet_email).await
                                        }
                                    }
                                }
                            };

                            if let Some(claim_id) = email_claim_id {
                                let _ = internal.consume_verification_value(&claim_id).await;
                            }

                            user = Some(created?);
                        } else if existing_exact.is_none()
                            && let Some(existing_user) = user.as_ref()
                        {
                            // Atomically create the additional-chain wallet and account rows
                            // inside a transaction so a failure leaves no orphan wallet row.
                            let adapter = ctx.context.adapter.clone();
                            let ctx_tx = ctx.clone();
                            let existing_user_id = existing_user.id.clone();
                            let wallet_addr_tx = wallet_address.clone();
                            run_with_transaction(&adapter, move || {
                                let ctx_tx = ctx_tx.clone();
                                let existing_user_id = existing_user_id.clone();
                                let wallet_addr_tx = wallet_addr_tx.clone();
                                async move {
                                    let internal = ctx_tx.context.require_internal_adapter()?;
                                    let tx_adapter = current_adapter(&ctx_tx.context.adapter);
                                    let now = Utc::now();
                                    let mut wa = DbRecord::new();
                                    wa.insert(
                                        "userId".to_owned(),
                                        DbValue::String(existing_user_id.clone()),
                                    );
                                    wa.insert(
                                        "address".to_owned(),
                                        DbValue::String(wallet_addr_tx.clone()),
                                    );
                                    wa.insert("chainId".to_owned(), DbValue::Integer(chain_id));
                                    wa.insert("isPrimary".to_owned(), DbValue::Bool(false));
                                    wa.insert("createdAt".to_owned(), DbValue::Date(now));
                                    tx_adapter
                                        .create(CreateArgs::new("walletAddress", wa))
                                        .await?;

                                    let mut acc = DbRecord::new();
                                    acc.insert(
                                        "userId".to_owned(),
                                        DbValue::String(existing_user_id),
                                    );
                                    acc.insert(
                                        "providerId".to_owned(),
                                        DbValue::String("siwe".to_owned()),
                                    );
                                    acc.insert(
                                        "accountId".to_owned(),
                                        DbValue::String(format!("{wallet_addr_tx}:{chain_id}")),
                                    );
                                    acc.insert("createdAt".to_owned(), DbValue::Date(now));
                                    acc.insert("updatedAt".to_owned(), DbValue::Date(now));
                                    internal.create_account(acc).await?;
                                    Ok(())
                                }
                            })
                            .await?;
                        }

                        let user = user.unwrap();
                        let session = internal
                            .create_session(&user.id, CreateSessionOptions::default())
                            .await?;
                        let token = session.token.clone();
                        let user_id = user.id.clone();

                        set_session_cookie(&ctx, SessionWithUser { session, user }, None).await?;

                        Ok(json!({
                            "token": token,
                            "success": true,
                            "user": {
                                "id": user_id,
                                "walletAddress": wallet_address,
                                "chainId": chain_id,
                            }
                        }))
                    }
                    .await;

                    match outcome {
                        Ok(val) => Ok(val),
                        Err(err) if is_api_error(&err) => Err(err),
                        Err(err) => {
                            ctx.context
                                .logger
                                .error("Failed to verify SIWE message", &[err.into()]);
                            Err(ApiError::with_message(
                                StatusCode::UNAUTHORIZED,
                                "Something went wrong. Please try again later.",
                            )
                            .into())
                        }
                    }
                })
            },
        );
        endpoints.insert("verifySiweMessage".to_owned(), verify);
        endpoints
    }
}
