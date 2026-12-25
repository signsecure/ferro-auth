//! Pure-Rust JWK, JWKS, JWS, and JWT primitives supporting RS256/384/512,
//! PS256/384/512, ES256, ES384, EdDSA (Ed25519), and HS256/384/512.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_utils::string::constant_time_eq;
use better_auth_utils::time::sec as parse_time_sec;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rsa::BigUint;
use rsa::pkcs8::DecodePrivateKey as RsaDecodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::error::{JoseError, OAuth2Error};

const JWK_PRIVATE_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];
const MIN_RSA_MODULUS_BITS: usize = 2048;
/// JavaScript `Number.MAX_SAFE_INTEGER` (2^53 - 1).
const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

/// Parses a JWT/DPoP numeric date value (`iat`, `exp`, `nbf`), rejecting non-numbers,
/// non-finite floats, floats outside JS safe integer range, and integers outside `i64`.
pub(crate) fn parse_numeric_date(val: &Value) -> Option<i64> {
    let num = val.as_number()?;
    if let Some(i) = num.as_i64() {
        return Some(i);
    }
    if let Some(f) = num.as_f64()
        && f.is_finite()
        && (-MAX_SAFE_INTEGER_F64..=MAX_SAFE_INTEGER_F64).contains(&f)
    {
        return Some(f.trunc() as i64);
    }
    None
}

/// JSON Web Key (RFC 7517).
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub d: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dq: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oth: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k: Option<String>,
    #[serde(rename = "priv", skip_serializing_if = "Option::is_none")]
    pub priv_: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |opt: &Option<String>| opt.as_ref().map(|_| "[REDACTED]");
        let redacted_extra: BTreeMap<&str, Value> = self
            .extra
            .iter()
            .map(|(k, v)| {
                if JWK_PRIVATE_FIELDS.contains(&k.as_str()) {
                    (k.as_str(), Value::String("[REDACTED]".to_string()))
                } else {
                    (k.as_str(), v.clone())
                }
            })
            .collect();
        f.debug_struct("Jwk")
            .field("kty", &self.kty)
            .field("alg", &self.alg)
            .field("use_", &self.use_)
            .field("kid", &self.kid)
            .field("crv", &self.crv)
            .field("x", &self.x)
            .field("y", &self.y)
            .field("n", &self.n)
            .field("e", &self.e)
            .field("d", &redact(&self.d))
            .field("p", &redact(&self.p))
            .field("q", &redact(&self.q))
            .field("dp", &redact(&self.dp))
            .field("dq", &redact(&self.dq))
            .field("qi", &redact(&self.qi))
            .field("oth", &self.oth.as_ref().map(|_| "[REDACTED]"))
            .field("k", &redact(&self.k))
            .field("priv_", &redact(&self.priv_))
            .field("extra", &redacted_extra)
            .finish()
    }
}

impl Jwk {
    /// Returns `true` if this JWK contains any private/symmetric key material field.
    pub fn has_private_fields(&self) -> bool {
        self.d.is_some()
            || self.p.is_some()
            || self.q.is_some()
            || self.dp.is_some()
            || self.dq.is_some()
            || self.qi.is_some()
            || self.oth.is_some()
            || self.k.is_some()
            || self.priv_.is_some()
            || JWK_PRIVATE_FIELDS
                .iter()
                .any(|f| self.extra.contains_key(*f))
    }

    /// Returns a public-only copy of this JWK with all private fields stripped.
    ///
    /// Also strips private-key-only `key_ops` entries (e.g. `"sign"`, `"decrypt"`,
    /// `"unwrapKey"`, `"deriveKey"`, `"deriveBits"`) so exported public keys do not
    /// carry `"sign"`-only restrictions that would reject signature verification.
    pub fn to_public(&self) -> Self {
        const PRIVATE_KEY_OPS: &[&str] =
            &["sign", "decrypt", "unwrapKey", "deriveKey", "deriveBits"];
        let mut out = self.clone();
        out.d = None;
        out.p = None;
        out.q = None;
        out.dp = None;
        out.dq = None;
        out.qi = None;
        out.oth = None;
        out.k = None;
        out.priv_ = None;
        if let Some(Value::Array(ops)) = out.extra.remove("key_ops") {
            let public_ops: Vec<Value> = ops
                .into_iter()
                .filter(|v| v.as_str().is_none_or(|op| !PRIVATE_KEY_OPS.contains(&op)))
                .collect();
            if !public_ops.is_empty() {
                out.extra
                    .insert("key_ops".to_string(), Value::Array(public_ops));
            }
        }
        for f in JWK_PRIVATE_FIELDS {
            out.extra.remove(*f);
        }
        out
    }
}

/// JSON Web Key Set (RFC 7517 §5).
///
/// Uses `Vec<Value>` internally or validates strictly via [`Jwks::parse_keys`] so malformed
/// key sets (e.g. `{"keys": {}}` or `{"keys": [null, 42]}`) are detected and reported as
/// [`JoseError::JwksInvalid`] rather than silently accepted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// Raw JSON value representation of a JWKS, allowing malformed upstream payloads
/// (like `{"keys": {}}` or `{"keys": [null, 42]}`) to be cached and validated accurately.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawJwks(pub Value);

impl From<Jwks> for RawJwks {
    fn from(jwks: Jwks) -> Self {
        Self(serde_json::to_value(jwks).unwrap_or(Value::Null))
    }
}

impl RawJwks {
    /// Parses and validates the key set, returning [`JoseError::JwksInvalid`] if `keys`
    /// is not an array or contains any entry that is not a JSON object.
    ///
    /// Individual JSON objects with missing or unparsable `kty` are skipped so an
    /// unfamiliar/future key entry in a provider's JWKS does not break verification
    /// for valid keys in the same set (RFC 7517 §5).
    pub fn to_valid_jwks(&self) -> Result<Jwks, JoseError> {
        let arr = self
            .0
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                JoseError::JwksInvalid("JSON Web Key Set must have a keys array".into())
            })?;
        let mut keys = Vec::with_capacity(arr.len());
        for item in arr {
            if !item.is_object() {
                return Err(JoseError::JwksInvalid(
                    "JWK entry in keys array must be an object".into(),
                ));
            }
            let Ok(jwk) = serde_json::from_value::<Jwk>(item.clone()) else {
                continue;
            };
            if jwk.kty.is_empty() {
                continue;
            }
            keys.push(jwk);
        }
        Ok(Jwks { keys })
    }

    /// Checks whether the raw JWKS has a valid `keys` array containing an object with `kid`.
    pub fn has_kid(&self, kid: &str) -> bool {
        let Some(arr) = self.0.get("keys").and_then(Value::as_array) else {
            return false;
        };
        arr.iter().any(|v| {
            v.as_object()
                .and_then(|o| o.get("kid"))
                .and_then(Value::as_str)
                == Some(kid)
        })
    }

    /// Returns `true` if `keys` is a JSON array.
    pub fn has_keys_array(&self) -> bool {
        self.0.get("keys").and_then(Value::as_array).is_some()
    }
}

/// Protected JWS header.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Decoded JWT payload represented as a JSON object map.
pub type JwtPayload = Map<String, Value>;

/// Maximum token age specification (either integer seconds or a duration string like `"1h"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaxTokenAge {
    Seconds(i64),
    Duration(String),
}

impl MaxTokenAge {
    pub fn to_seconds(&self) -> Result<i64, OAuth2Error> {
        match self {
            Self::Seconds(s) => Ok(*s),
            Self::Duration(d) => {
                parse_time_sec(d).map_err(|e| OAuth2Error::InvalidConfig(e.to_string()))
            }
        }
    }
}

/// Options for JWT claim and signature verification.
#[derive(Debug, Clone, Default)]
pub struct JwtVerifyOptions {
    pub issuer: Option<Vec<String>>,
    pub audience: Option<Vec<String>>,
    pub algorithms: Option<Vec<String>>,
    pub required_claims: Option<Vec<String>>,
    pub clock_tolerance: Option<i64>,
    pub max_token_age: Option<MaxTokenAge>,
    pub typ: Option<String>,
    /// Override current UNIX timestamp (seconds) for deterministic testing.
    pub current_time_seconds: Option<i64>,
    /// When `true`, skips `exp`, `nbf`, and `max_token_age` checks (e.g. OIDC `id_token_hint`).
    pub ignore_time_claims: bool,
}

/// Result of a successful JWS/JWT verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedJwt {
    pub protected_header: JwtHeader,
    pub payload: JwtPayload,
}

/// Decodes the protected header of a compact JWS without verifying its signature.
pub fn decode_protected_header(token: &str) -> Result<JwtHeader, JoseError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(JoseError::JwsInvalid("Invalid Compact JWS".to_string()));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| JoseError::JwsInvalid("Invalid JWS Protected Header encoding".to_string()))?;
    serde_json::from_slice::<JwtHeader>(&header_bytes)
        .map_err(|_| JoseError::JwsInvalid("Invalid JWS Protected Header JSON".to_string()))
}

/// Decodes the payload of a compact JWS without verifying its signature.
pub fn decode_jwt_payload(token: &str) -> Result<JwtPayload, JoseError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(JoseError::JwsInvalid("Invalid Compact JWS".to_string()));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| JoseError::JwsInvalid("Invalid JWT Payload encoding".to_string()))?;
    serde_json::from_slice::<JwtPayload>(&payload_bytes)
        .map_err(|_| JoseError::JwsInvalid("Invalid JWT Payload JSON".to_string()))
}

/// Calculates the RFC 7638 SHA-256 JWK thumbprint (base64url without padding).
pub fn calculate_jwk_thumbprint(jwk: &Jwk) -> Result<String, OAuth2Error> {
    let canonical = match jwk.kty.as_str() {
        "EC" => {
            let crv = jwk
                .crv
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("EC JWK missing crv".into()))?;
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("EC JWK missing x".into()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("EC JWK missing y".into()))?;
            let mut map = BTreeMap::new();
            map.insert("crv", crv);
            map.insert("kty", "EC");
            map.insert("x", x);
            map.insert("y", y);
            serde_json::to_string(&map).map_err(|e| OAuth2Error::Crypto(e.to_string()))?
        }
        "OKP" => {
            let crv = jwk
                .crv
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("OKP JWK missing crv".into()))?;
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("OKP JWK missing x".into()))?;
            let mut map = BTreeMap::new();
            map.insert("crv", crv);
            map.insert("kty", "OKP");
            map.insert("x", x);
            serde_json::to_string(&map).map_err(|e| OAuth2Error::Crypto(e.to_string()))?
        }
        "RSA" => {
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("RSA JWK missing e".into()))?;
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("RSA JWK missing n".into()))?;
            let mut map = BTreeMap::new();
            map.insert("e", e);
            map.insert("kty", "RSA");
            map.insert("n", n);
            serde_json::to_string(&map).map_err(|e| OAuth2Error::Crypto(e.to_string()))?
        }
        "oct" => {
            let k = jwk
                .k
                .as_deref()
                .ok_or_else(|| OAuth2Error::Crypto("oct JWK missing k".into()))?;
            let mut map = BTreeMap::new();
            map.insert("k", k);
            map.insert("kty", "oct");
            serde_json::to_string(&map).map_err(|e| OAuth2Error::Crypto(e.to_string()))?
        }
        other => {
            return Err(OAuth2Error::Crypto(format!(
                "Unsupported JWK kty for thumbprint: {other}"
            )));
        }
    };
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

/// Generates an asymmetric `(private_jwk, public_jwk)` key pair for `alg`.
///
/// Supported algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`,
/// `ES256`, `ES384`, `EdDSA`.
pub fn generate_jwk_keypair(alg: &str) -> Result<(Jwk, Jwk), OAuth2Error> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            let priv_key = RsaPrivateKey::new(&mut OsRng, 2048)
                .map_err(|e| OAuth2Error::Crypto(format!("RSA keygen failed: {e}")))?;
            let pub_key = priv_key.to_public_key();
            let primes = priv_key.primes();
            let n = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
            let e = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
            let d = URL_SAFE_NO_PAD.encode(priv_key.d().to_bytes_be());
            let p = URL_SAFE_NO_PAD.encode(primes[0].to_bytes_be());
            let q = URL_SAFE_NO_PAD.encode(primes[1].to_bytes_be());

            let private_jwk = Jwk {
                kty: "RSA".to_string(),
                n: Some(n.clone()),
                e: Some(e.clone()),
                d: Some(d),
                p: Some(p),
                q: Some(q),
                ..Default::default()
            };
            let public_jwk = Jwk {
                kty: "RSA".to_string(),
                n: Some(n),
                e: Some(e),
                ..Default::default()
            };
            Ok((private_jwk, public_jwk))
        }
        "ES256" => {
            let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let point = verifying_key.to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(
                point
                    .x()
                    .ok_or_else(|| OAuth2Error::Crypto("missing x".into()))?,
            );
            let y = URL_SAFE_NO_PAD.encode(
                point
                    .y()
                    .ok_or_else(|| OAuth2Error::Crypto("missing y".into()))?,
            );
            let d = URL_SAFE_NO_PAD.encode(signing_key.to_bytes());
            let private_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-256".to_string()),
                x: Some(x.clone()),
                y: Some(y.clone()),
                d: Some(d),
                ..Default::default()
            };
            let public_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-256".to_string()),
                x: Some(x),
                y: Some(y),
                ..Default::default()
            };
            Ok((private_jwk, public_jwk))
        }
        "ES384" => {
            let signing_key = p384::ecdsa::SigningKey::random(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let point = verifying_key.to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(
                point
                    .x()
                    .ok_or_else(|| OAuth2Error::Crypto("missing x".into()))?,
            );
            let y = URL_SAFE_NO_PAD.encode(
                point
                    .y()
                    .ok_or_else(|| OAuth2Error::Crypto("missing y".into()))?,
            );
            let d = URL_SAFE_NO_PAD.encode(signing_key.to_bytes());
            let private_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-384".to_string()),
                x: Some(x.clone()),
                y: Some(y.clone()),
                d: Some(d),
                ..Default::default()
            };
            let public_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-384".to_string()),
                x: Some(x),
                y: Some(y),
                ..Default::default()
            };
            Ok((private_jwk, public_jwk))
        }
        "EdDSA" => {
            let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let x = URL_SAFE_NO_PAD.encode(verifying_key.as_bytes());
            let d = URL_SAFE_NO_PAD.encode(signing_key.to_bytes());
            let private_jwk = Jwk {
                kty: "OKP".to_string(),
                crv: Some("Ed25519".to_string()),
                x: Some(x.clone()),
                d: Some(d),
                ..Default::default()
            };
            let public_jwk = Jwk {
                kty: "OKP".to_string(),
                crv: Some("Ed25519".to_string()),
                x: Some(x),
                ..Default::default()
            };
            Ok((private_jwk, public_jwk))
        }
        "ES512" => {
            let signing_key = p521::ecdsa::SigningKey::random(&mut OsRng);
            let verifying_key = p521::ecdsa::VerifyingKey::from(&signing_key);
            let point = verifying_key.to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(
                point
                    .x()
                    .ok_or_else(|| OAuth2Error::Crypto("missing x".into()))?,
            );
            let y = URL_SAFE_NO_PAD.encode(
                point
                    .y()
                    .ok_or_else(|| OAuth2Error::Crypto("missing y".into()))?,
            );
            let d = URL_SAFE_NO_PAD.encode(signing_key.to_bytes());
            let private_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-521".to_string()),
                x: Some(x.clone()),
                y: Some(y.clone()),
                d: Some(d),
                ..Default::default()
            };
            let public_jwk = Jwk {
                kty: "EC".to_string(),
                crv: Some("P-521".to_string()),
                x: Some(x),
                y: Some(y),
                ..Default::default()
            };
            Ok((private_jwk, public_jwk))
        }
        other => Err(OAuth2Error::Crypto(format!(
            "Unsupported keygen algorithm: {other}"
        ))),
    }
}

fn decode_b64_field(val: Option<&str>, name: &str) -> Result<Vec<u8>, OAuth2Error> {
    let s = val.ok_or_else(|| OAuth2Error::Crypto(format!("JWK missing {name}")))?;
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid base64url in JWK {name}: {e}")))
}

fn check_rsa_modulus_bits(n: &BigUint) -> Result<(), OAuth2Error> {
    if n.bits() < MIN_RSA_MODULUS_BITS {
        return Err(OAuth2Error::Crypto(format!(
            "RSA key modulus must be at least {MIN_RSA_MODULUS_BITS} bits (got {} bits)",
            n.bits()
        )));
    }
    Ok(())
}

fn rsa_private_from_jwk(jwk: &Jwk) -> Result<RsaPrivateKey, OAuth2Error> {
    if jwk.kty != "RSA" {
        return Err(OAuth2Error::Crypto("Expected RSA key type".into()));
    }
    let n = BigUint::from_bytes_be(&decode_b64_field(jwk.n.as_deref(), "n")?);
    check_rsa_modulus_bits(&n)?;
    let e = BigUint::from_bytes_be(&decode_b64_field(jwk.e.as_deref(), "e")?);
    let d = BigUint::from_bytes_be(&decode_b64_field(jwk.d.as_deref(), "d")?);
    let p = BigUint::from_bytes_be(&decode_b64_field(jwk.p.as_deref(), "p")?);
    let q = BigUint::from_bytes_be(&decode_b64_field(jwk.q.as_deref(), "q")?);
    RsaPrivateKey::from_components(n, e, d, vec![p, q])
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid RSA private JWK: {e}")))
}

fn rsa_public_from_jwk(jwk: &Jwk) -> Result<RsaPublicKey, OAuth2Error> {
    if jwk.kty != "RSA" {
        return Err(OAuth2Error::Crypto("Expected RSA key type".into()));
    }
    let n = BigUint::from_bytes_be(&decode_b64_field(jwk.n.as_deref(), "n")?);
    check_rsa_modulus_bits(&n)?;
    let e = BigUint::from_bytes_be(&decode_b64_field(jwk.e.as_deref(), "e")?);
    RsaPublicKey::new(n, e).map_err(|e| OAuth2Error::Crypto(format!("Invalid RSA public JWK: {e}")))
}

fn p256_signing_from_jwk(jwk: &Jwk) -> Result<p256::ecdsa::SigningKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
        return Err(OAuth2Error::Crypto("Expected EC P-256 key".into()));
    }
    let d = decode_b64_field(jwk.d.as_deref(), "d")?;
    p256::ecdsa::SigningKey::from_slice(&d)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-256 private JWK: {e}")))
}

fn p256_verifying_from_jwk(jwk: &Jwk) -> Result<p256::ecdsa::VerifyingKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
        return Err(OAuth2Error::Crypto("Expected EC P-256 key".into()));
    }
    let x = decode_b64_field(jwk.x.as_deref(), "x")?;
    let y = decode_b64_field(jwk.y.as_deref(), "y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err(OAuth2Error::Crypto(
            "Invalid P-256 coordinate length".into(),
        ));
    }
    let mut uncompressed = Vec::with_capacity(65);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    let point = p256::EncodedPoint::from_bytes(&uncompressed)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-256 point: {e}")))?;
    p256::ecdsa::VerifyingKey::from_encoded_point(&point)
        .map_err(|e| OAuth2Error::Crypto(format!("Point not on P-256 curve: {e}")))
}

fn p384_signing_from_jwk(jwk: &Jwk) -> Result<p384::ecdsa::SigningKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-384") {
        return Err(OAuth2Error::Crypto("Expected EC P-384 key".into()));
    }
    let d = decode_b64_field(jwk.d.as_deref(), "d")?;
    p384::ecdsa::SigningKey::from_slice(&d)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-384 private JWK: {e}")))
}

fn p384_verifying_from_jwk(jwk: &Jwk) -> Result<p384::ecdsa::VerifyingKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-384") {
        return Err(OAuth2Error::Crypto("Expected EC P-384 key".into()));
    }
    let x = decode_b64_field(jwk.x.as_deref(), "x")?;
    let y = decode_b64_field(jwk.y.as_deref(), "y")?;
    if x.len() != 48 || y.len() != 48 {
        return Err(OAuth2Error::Crypto(
            "Invalid P-384 coordinate length".into(),
        ));
    }
    let mut uncompressed = Vec::with_capacity(97);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    let point = p384::EncodedPoint::from_bytes(&uncompressed)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-384 point: {e}")))?;
    p384::ecdsa::VerifyingKey::from_encoded_point(&point)
        .map_err(|e| OAuth2Error::Crypto(format!("Point not on P-384 curve: {e}")))
}

fn p521_signing_from_jwk(jwk: &Jwk) -> Result<p521::ecdsa::SigningKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-521") {
        return Err(OAuth2Error::Crypto("Expected EC P-521 key".into()));
    }
    let d = decode_b64_field(jwk.d.as_deref(), "d")?;
    p521::ecdsa::SigningKey::from_slice(&d)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-521 private JWK: {e}")))
}

fn p521_verifying_from_jwk(jwk: &Jwk) -> Result<p521::ecdsa::VerifyingKey, OAuth2Error> {
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-521") {
        return Err(OAuth2Error::Crypto("Expected EC P-521 key".into()));
    }
    let x = decode_b64_field(jwk.x.as_deref(), "x")?;
    let y = decode_b64_field(jwk.y.as_deref(), "y")?;
    if x.len() != 66 || y.len() != 66 {
        return Err(OAuth2Error::Crypto(
            "Invalid P-521 coordinate length".into(),
        ));
    }
    let mut uncompressed = Vec::with_capacity(133);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    p521::ecdsa::VerifyingKey::from_sec1_bytes(&uncompressed)
        .map_err(|e| OAuth2Error::Crypto(format!("Point not on P-521 curve: {e}")))
}

fn ed25519_signing_from_jwk(jwk: &Jwk) -> Result<ed25519_dalek::SigningKey, OAuth2Error> {
    if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
        return Err(OAuth2Error::Crypto("Expected OKP Ed25519 key".into()));
    }
    let d = decode_b64_field(jwk.d.as_deref(), "d")?;
    let bytes: [u8; 32] = d
        .try_into()
        .map_err(|_| OAuth2Error::Crypto("Invalid Ed25519 private key length".into()))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

fn ed25519_verifying_from_jwk(jwk: &Jwk) -> Result<ed25519_dalek::VerifyingKey, OAuth2Error> {
    if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
        return Err(OAuth2Error::Crypto("Expected OKP Ed25519 key".into()));
    }
    let x = decode_b64_field(jwk.x.as_deref(), "x")?;
    let bytes: [u8; 32] = x
        .try_into()
        .map_err(|_| OAuth2Error::Crypto("Invalid Ed25519 public key length".into()))?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|e| OAuth2Error::Crypto(format!("Invalid Ed25519 public key: {e}")))
}

fn oct_secret_from_jwk(jwk: &Jwk) -> Result<Vec<u8>, OAuth2Error> {
    if jwk.kty != "oct" {
        return Err(OAuth2Error::Crypto("Expected oct key type".into()));
    }
    decode_b64_field(jwk.k.as_deref(), "k")
}

/// Signing key material accepted by [`sign_jws`].
#[derive(Clone)]
pub enum SigningKeyMaterial<'a> {
    Jwk(&'a Jwk),
    Pkcs8Pem(&'a str),
}

impl fmt::Debug for SigningKeyMaterial<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jwk(jwk) => f.debug_tuple("Jwk").field(jwk).finish(),
            Self::Pkcs8Pem(_) => f.debug_tuple("Pkcs8Pem").field(&"[REDACTED]").finish(),
        }
    }
}

fn load_rsa_private_key(key: SigningKeyMaterial<'_>) -> Result<RsaPrivateKey, OAuth2Error> {
    let priv_key = match key {
        SigningKeyMaterial::Jwk(jwk) => rsa_private_from_jwk(jwk)?,
        SigningKeyMaterial::Pkcs8Pem(pem) => {
            let k = RsaPrivateKey::from_pkcs8_pem(pem)
                .map_err(|e| OAuth2Error::Crypto(format!("Invalid RSA PKCS8 PEM: {e}")))?;
            check_rsa_modulus_bits(k.n())?;
            k
        }
    };
    Ok(priv_key)
}

fn sign_bytes(
    alg: &str,
    signing_input: &[u8],
    key: SigningKeyMaterial<'_>,
) -> Result<Vec<u8>, OAuth2Error> {
    match alg {
        "RS256" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "RS384" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pkcs1v15::SigningKey::<Sha384>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "RS512" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pkcs1v15::SigningKey::<Sha512>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "PS256" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pss::BlindedSigningKey::<Sha256>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "PS384" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pss::BlindedSigningKey::<Sha384>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "PS512" => {
            let priv_key = load_rsa_private_key(key)?;
            let sk = rsa::pss::BlindedSigningKey::<Sha512>::new(priv_key);
            Ok(sk.sign_with_rng(&mut OsRng, signing_input).to_vec())
        }
        "ES256" => {
            use p256::pkcs8::DecodePrivateKey;
            let sk = match key {
                SigningKeyMaterial::Jwk(jwk) => p256_signing_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(pem) => {
                    let secret = p256::SecretKey::from_pkcs8_pem(pem).map_err(|e| {
                        OAuth2Error::Crypto(format!("Invalid P-256 PKCS8 PEM: {e}"))
                    })?;
                    p256::ecdsa::SigningKey::from(secret)
                }
            };
            let sig: p256::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec())
        }
        "ES384" => {
            use p384::pkcs8::DecodePrivateKey;
            let sk = match key {
                SigningKeyMaterial::Jwk(jwk) => p384_signing_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(pem) => {
                    let secret = p384::SecretKey::from_pkcs8_pem(pem).map_err(|e| {
                        OAuth2Error::Crypto(format!("Invalid P-384 PKCS8 PEM: {e}"))
                    })?;
                    p384::ecdsa::SigningKey::from(secret)
                }
            };
            let sig: p384::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec())
        }
        "ES512" => {
            use p521::pkcs8::DecodePrivateKey;
            let sk = match key {
                SigningKeyMaterial::Jwk(jwk) => p521_signing_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(pem) => {
                    let secret = p521::SecretKey::from_pkcs8_pem(pem).map_err(|e| {
                        OAuth2Error::Crypto(format!("Invalid P-521 PKCS8 PEM: {e}"))
                    })?;
                    p521::ecdsa::SigningKey::from_slice(&secret.to_bytes())
                        .map_err(|e| OAuth2Error::Crypto(format!("Invalid P-521 key: {e}")))?
                }
            };
            let sig: p521::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec())
        }
        "EdDSA" => {
            use ed25519_dalek::pkcs8::DecodePrivateKey;
            let sk = match key {
                SigningKeyMaterial::Jwk(jwk) => ed25519_signing_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(pem) => ed25519_dalek::SigningKey::from_pkcs8_pem(pem)
                    .map_err(|e| OAuth2Error::Crypto(format!("Invalid Ed25519 PKCS8 PEM: {e}")))?,
            };
            let sig = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec())
        }
        "HS256" => {
            let secret = match key {
                SigningKeyMaterial::Jwk(jwk) => oct_secret_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(s) => s.as_bytes().to_vec(),
            };
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "HS384" => {
            let secret = match key {
                SigningKeyMaterial::Jwk(jwk) => oct_secret_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(s) => s.as_bytes().to_vec(),
            };
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "HS512" => {
            let secret = match key {
                SigningKeyMaterial::Jwk(jwk) => oct_secret_from_jwk(jwk)?,
                SigningKeyMaterial::Pkcs8Pem(s) => s.as_bytes().to_vec(),
            };
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        other => Err(OAuth2Error::Crypto(format!(
            "Unsupported JWS signing algorithm: {other}"
        ))),
    }
}

/// Signs a compact JWS (`header.payload.signature`).
pub fn sign_jws(
    header: &JwtHeader,
    payload: &JwtPayload,
    key: SigningKeyMaterial<'_>,
) -> Result<String, OAuth2Error> {
    let alg = header
        .alg
        .as_deref()
        .ok_or_else(|| OAuth2Error::Crypto("JWS header missing alg".into()))?;
    let header_json = serde_json::to_vec(header).map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
    let payload_json =
        serde_json::to_vec(payload).map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(payload_json)
    );
    let sig = sign_bytes(alg, signing_input.as_bytes(), key)?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Checks if a JWK's key type / curve / usage / `key_ops` are compatible with `alg`
/// for signature verification.
pub fn jwk_compatible_with_alg(jwk: &Jwk, alg: &str) -> bool {
    if let Some(ref use_) = jwk.use_
        && use_ != "sig"
    {
        return false;
    }
    if let Some(key_ops) = jwk.extra.get("key_ops") {
        let Some(arr) = key_ops.as_array() else {
            return false;
        };
        if !arr.iter().any(|v| v.as_str() == Some("verify")) {
            return false;
        }
    }
    if let Some(ref key_alg) = jwk.alg
        && key_alg != alg
    {
        return false;
    }
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => jwk.kty == "RSA",
        "ES256" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-256"),
        "ES384" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-384"),
        "ES512" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-521"),
        "EdDSA" => jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"),
        "HS256" | "HS384" | "HS512" => jwk.kty == "oct",
        _ => false,
    }
}

/// Verifies a raw JWS signature against a single public/symmetric [`Jwk`].
/// Returns `Err(OAuth2Error::Crypto)` if the key material itself cannot be imported,
/// or `Err(OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))` if the signature fails.
pub fn verify_signature_with_jwk(
    alg: &str,
    signing_input: &[u8],
    signature: &[u8],
    jwk: &Jwk,
) -> Result<(), OAuth2Error> {
    if !jwk_compatible_with_alg(jwk, alg) {
        return Err(OAuth2Error::Jose(JoseError::JwsInvalid(format!(
            "JWK is not compatible with algorithm \"{alg}\""
        ))));
    }
    match alg {
        "RS256" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key);
            let sig = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "RS384" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(pub_key);
            let sig = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "RS512" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pub_key);
            let sig = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "PS256" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pss::VerifyingKey::<Sha256>::new(pub_key);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "PS384" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pss::VerifyingKey::<Sha384>::new(pub_key);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "PS512" => {
            let pub_key = rsa_public_from_jwk(jwk)?;
            let vk = rsa::pss::VerifyingKey::<Sha512>::new(pub_key);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "ES256" => {
            let vk = p256_verifying_from_jwk(jwk)?;
            let sig = p256::ecdsa::Signature::from_slice(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "ES384" => {
            let vk = p384_verifying_from_jwk(jwk)?;
            let sig = p384::ecdsa::Signature::from_slice(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "ES512" => {
            let vk = p521_verifying_from_jwk(jwk)?;
            let sig = p521::ecdsa::Signature::from_slice(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "EdDSA" => {
            let vk = ed25519_verifying_from_jwk(jwk)?;
            let sig = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))?;
            vk.verify_strict(signing_input, &sig)
                .map_err(|_| OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
        }
        "HS256" => {
            let secret = oct_secret_from_jwk(jwk)?;
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            let expected = mac.finalize().into_bytes();
            if constant_time_eq(&expected, signature) {
                Ok(())
            } else {
                Err(OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
            }
        }
        "HS384" => {
            let secret = oct_secret_from_jwk(jwk)?;
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            let expected = mac.finalize().into_bytes();
            if constant_time_eq(&expected, signature) {
                Ok(())
            } else {
                Err(OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
            }
        }
        "HS512" => {
            let secret = oct_secret_from_jwk(jwk)?;
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&secret)
                .map_err(|e| OAuth2Error::Crypto(e.to_string()))?;
            mac.update(signing_input);
            let expected = mac.finalize().into_bytes();
            if constant_time_eq(&expected, signature) {
                Ok(())
            } else {
                Err(OAuth2Error::Jose(JoseError::JwsSignatureVerificationFailed))
            }
        }
        other => Err(OAuth2Error::Jose(JoseError::AlgNotAllowed(
            other.to_string(),
        ))),
    }
}

fn normalize_typ(typ: &str) -> String {
    let lower = typ.to_ascii_lowercase();
    lower
        .strip_prefix("application/")
        .unwrap_or(&lower)
        .to_string()
}

/// Validates JWT claims (`typ`, `required_claims`, `iss`, `aud`, `exp`, `nbf`, `iat`/`max_token_age`).
pub fn verify_jwt_claims(
    header: Option<&JwtHeader>,
    payload: &JwtPayload,
    options: &JwtVerifyOptions,
) -> Result<(), OAuth2Error> {
    let now = options
        .current_time_seconds
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let tolerance = options.clock_tolerance.unwrap_or(0);

    // Check header `typ` when both header and expected typ are present
    if let (Some(expected_typ), Some(hdr)) = (&options.typ, header) {
        let actual = hdr.typ.as_deref().unwrap_or("");
        if normalize_typ(actual) != normalize_typ(expected_typ) {
            return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "typ".to_string(),
                message: format!("unexpected \"typ\" header value: {actual}"),
            }));
        }
    }

    // Required claims check
    if let Some(ref req_claims) = options.required_claims {
        for claim in req_claims {
            if !payload.contains_key(claim) || payload.get(claim).is_some_and(Value::is_null) {
                return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                    claim: claim.clone(),
                    message: format!("missing required \"{claim}\" claim"),
                }));
            }
        }
    }

    // Issuer check
    if let Some(ref expected_issuers) = options.issuer {
        let iss = payload.get("iss").and_then(Value::as_str);
        if !iss.is_some_and(|v| expected_issuers.iter().any(|e| e == v)) {
            return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iss".to_string(),
                message: "unexpected \"iss\" claim value".to_string(),
            }));
        }
    }

    // Audience check
    if let Some(ref expected_audiences) = options.audience {
        let matched = match payload.get("aud") {
            Some(Value::String(s)) => expected_audiences.iter().any(|a| a == s),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| expected_audiences.iter().any(|a| a == s)),
            _ => false,
        };
        if !matched {
            return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "aud".to_string(),
                message: "unexpected \"aud\" claim value".to_string(),
            }));
        }
    }

    // Expiration (`exp`) check
    if !options.ignore_time_claims
        && let Some(exp_val) = payload.get("exp")
    {
        let exp = parse_numeric_date(exp_val).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "exp".to_string(),
                message: "\"exp\" claim must be a number".to_string(),
            })
        })?;
        let min_exp = now.checked_sub(tolerance).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "exp".to_string(),
                message: "\"exp\" claim timestamp check overflow".to_string(),
            })
        })?;
        if exp <= min_exp {
            return Err(OAuth2Error::Jose(JoseError::JwtExpired));
        }
    }

    // Not-before (`nbf`) check
    if !options.ignore_time_claims
        && let Some(nbf_val) = payload.get("nbf")
    {
        let nbf = parse_numeric_date(nbf_val).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "nbf".to_string(),
                message: "\"nbf\" claim must be a number".to_string(),
            })
        })?;
        let max_nbf = now.checked_add(tolerance).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "nbf".to_string(),
                message: "\"nbf\" claim timestamp check overflow".to_string(),
            })
        })?;
        if nbf > max_nbf {
            return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "nbf".to_string(),
                message: "\"nbf\" claim timestamp check failed".to_string(),
            }));
        }
    }

    // Validate `iat` type even when `max_token_age` is unset (RFC 7519 §4.1.6)
    let parsed_iat = match payload.get("iat") {
        Some(iat_val) => Some(parse_numeric_date(iat_val).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "\"iat\" claim must be a number".to_string(),
            })
        })?),
        None => None,
    };

    // `max_token_age` + `iat` check (matching jose behavior)
    if !options.ignore_time_claims
        && let Some(ref max_age) = options.max_token_age
    {
        let max_age_secs = max_age.to_seconds()?;
        let iat = parsed_iat.ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "missing required \"iat\" claim".to_string(),
            })
        })?;
        let max_iat = now.checked_add(tolerance).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "\"iat\" claim timestamp check overflow".to_string(),
            })
        })?;
        if iat > max_iat {
            return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "\"iat\" claim timestamp check failed (in the future)".to_string(),
            }));
        }
        let age = now.checked_sub(iat).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "\"iat\" claim timestamp check overflow".to_string(),
            })
        })?;
        let allowed_age = max_age_secs.checked_add(tolerance).ok_or_else(|| {
            OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
                claim: "iat".to_string(),
                message: "\"iat\" claim timestamp check overflow".to_string(),
            })
        })?;
        if age > allowed_age {
            return Err(OAuth2Error::Jose(JoseError::JwtExpired));
        }
    }

    Ok(())
}

/// Verifies a compact JWS against a single [`Jwk`].
pub fn verify_jws_with_jwk(
    token: &str,
    jwk: &Jwk,
    options: &JwtVerifyOptions,
) -> Result<VerifiedJwt, OAuth2Error> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(OAuth2Error::Jose(JoseError::JwsInvalid(
            "Invalid Compact JWS".to_string(),
        )));
    }
    let header = decode_protected_header(token)?;
    if header.extra.contains_key("crit") {
        return Err(OAuth2Error::Jose(JoseError::JoseNotSupported(
            "Unsupported JWS \"crit\" header parameter".to_string(),
        )));
    }
    let alg = header.alg.as_deref().ok_or_else(|| {
        OAuth2Error::Jose(JoseError::JwsInvalid(
            "JWS Protected Header missing alg".to_string(),
        ))
    })?;
    if alg == "none" {
        return Err(OAuth2Error::Jose(JoseError::AlgNotAllowed(
            "none".to_string(),
        )));
    }
    if let Some(ref allowed) = options.algorithms
        && !allowed.iter().any(|a| a == alg)
    {
        return Err(OAuth2Error::Jose(JoseError::AlgNotAllowed(alg.to_string())));
    }
    if !jwk_compatible_with_alg(jwk, alg) {
        return Err(OAuth2Error::Jose(JoseError::JwsInvalid(format!(
            "JWK is not compatible with algorithm \"{alg}\""
        ))));
    }

    let signature = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| {
        OAuth2Error::Jose(JoseError::JwsInvalid(
            "Invalid JWS signature encoding".into(),
        ))
    })?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    verify_signature_with_jwk(alg, signing_input.as_bytes(), &signature, jwk)?;

    let payload = decode_jwt_payload(token)?;
    verify_jwt_claims(Some(&header), &payload, options)?;

    Ok(VerifiedJwt {
        protected_header: header,
        payload,
    })
}

/// Verifies a compact JWS against a [`RawJwks`] (equivalent to `jose`'s `createLocalJWKSet`).
pub fn verify_jws_with_raw_jwks(
    token: &str,
    raw_jwks: &RawJwks,
    options: &JwtVerifyOptions,
) -> Result<VerifiedJwt, OAuth2Error> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(OAuth2Error::Jose(JoseError::JwsInvalid(
            "Invalid Compact JWS".to_string(),
        )));
    }
    let header = decode_protected_header(token)?;
    if header.extra.contains_key("crit") {
        return Err(OAuth2Error::Jose(JoseError::JoseNotSupported(
            "Unsupported JWS \"crit\" header parameter".to_string(),
        )));
    }
    let alg = header.alg.as_deref().ok_or_else(|| {
        OAuth2Error::Jose(JoseError::JwsInvalid(
            "JWS Protected Header missing alg".to_string(),
        ))
    })?;
    if alg == "none" || alg.starts_with("HS") {
        return Err(OAuth2Error::Jose(JoseError::AlgNotAllowed(alg.to_string())));
    }
    if let Some(ref allowed) = options.algorithms
        && !allowed.iter().any(|a| a == alg)
    {
        return Err(OAuth2Error::Jose(JoseError::AlgNotAllowed(alg.to_string())));
    }

    let jwks = raw_jwks.to_valid_jwks()?;
    let header_kid = header.kid.as_deref().filter(|k| !k.is_empty());
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| {
            if k.kty == "oct" {
                return false;
            }
            if let Some(kid) = header_kid
                && k.kid.as_deref() != Some(kid)
            {
                return false;
            }
            jwk_compatible_with_alg(k, alg)
        })
        .collect();

    if candidates.is_empty() {
        return Err(OAuth2Error::Jose(JoseError::JwksNoMatchingKey));
    }
    if candidates.len() > 1 {
        return Err(OAuth2Error::Jose(JoseError::JwksMultipleMatchingKeys));
    }

    let signature = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| {
        OAuth2Error::Jose(JoseError::JwsInvalid(
            "Invalid JWS signature encoding".into(),
        ))
    })?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    verify_signature_with_jwk(alg, signing_input.as_bytes(), &signature, candidates[0])?;

    let payload = decode_jwt_payload(token)?;
    verify_jwt_claims(Some(&header), &payload, options)?;

    Ok(VerifiedJwt {
        protected_header: header,
        payload,
    })
}

/// Verifies a compact JWS against a [`Jwks`].
pub fn verify_jws_with_jwks(
    token: &str,
    jwks: &Jwks,
    options: &JwtVerifyOptions,
) -> Result<VerifiedJwt, OAuth2Error> {
    verify_jws_with_raw_jwks(token, &RawJwks::from(jwks.clone()), options)
}
