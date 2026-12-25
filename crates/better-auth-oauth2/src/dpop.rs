//! RFC 9449 Demonstrating Proof-of-Possession (DPoP) proof creation, verification,
//! thumbprint calculation, replay protection, and sender-constraint enforcement.
//!
//! Ported from `packages/core/src/oauth2/dpop.ts`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::error::{DpopBindingErrorCode, OAuth2Error};
use crate::jws::{
    Jwk, JwtHeader, JwtPayload, JwtVerifyOptions, SigningKeyMaterial, calculate_jwk_thumbprint,
    decode_protected_header, parse_numeric_date, sign_jws, verify_jws_with_jwk,
};

pub const DPOP_AUTHORIZATION_SCHEME: &str = "DPoP";
pub const BEARER_AUTHORIZATION_SCHEME: &str = "Bearer";
pub const DPOP_PROOF_TYPE: &str = "dpop+jwt";

pub const DPOP_SIGNING_ALGORITHMS: &[&str] = &["EdDSA", "ES256", "ES512", "PS256", "RS256"];

const DEFAULT_DPOP_PROOF_MAX_AGE_SECONDS: i64 = 300;
const MAX_DPOP_JTI_LENGTH: usize = 512;
const DPOP_REPLAY_SWEEP_INTERVAL_MS: i64 = 60_000;

const JWK_PRIVATE_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// Parsed HTTP `Authorization` header scheme for access tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessTokenAuthorizationScheme {
    Bearer,
    DPoP,
    Unknown,
}

/// Parsed `Authorization` header value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenAuthorization {
    pub scheme: AccessTokenAuthorizationScheme,
    pub token: String,
}

/// Replay reservation passed to [`DpopReplayStore::reserve`].
#[derive(Debug, Clone)]
pub struct DpopReplayReservation {
    pub key: String,
    pub expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

/// Store for rejecting replayed DPoP proof `jti` values within their lifetime.
#[async_trait]
pub trait DpopReplayStore: Send + Sync {
    async fn reserve(&self, reservation: DpopReplayReservation) -> Result<bool, OAuth2Error>;
}

/// Process-local in-memory DPoP replay store.
pub struct InMemoryDpopReplayStore {
    inner: Mutex<InMemoryReplayState>,
}

struct InMemoryReplayState {
    reservations: HashMap<String, i64>,
    next_sweep_ms: i64,
}

impl InMemoryDpopReplayStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InMemoryReplayState {
                reservations: HashMap::new(),
                next_sweep_ms: 0,
            }),
        }
    }

    pub fn reserve_sync(&self, reservation: &DpopReplayReservation) -> bool {
        let mut state = self.inner.lock().expect("replay store lock poisoned");
        let now_ms = reservation.now.timestamp_millis();
        if now_ms >= state.next_sweep_ms {
            state.reservations.retain(|_, &mut exp| exp > now_ms);
            state.next_sweep_ms = now_ms.saturating_add(DPOP_REPLAY_SWEEP_INTERVAL_MS);
        }
        if let Some(&stored_exp) = state.reservations.get(&reservation.key)
            && stored_exp > now_ms
        {
            return false;
        }
        state.reservations.insert(
            reservation.key.clone(),
            reservation.expires_at.timestamp_millis(),
        );
        true
    }
}

impl Default for InMemoryDpopReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DpopReplayStore for InMemoryDpopReplayStore {
    async fn reserve(&self, reservation: DpopReplayReservation) -> Result<bool, OAuth2Error> {
        Ok(self.reserve_sync(&reservation))
    }
}

/// Creates a process-local in-memory [`DpopReplayStore`].
pub fn create_in_memory_dpop_replay_store() -> Arc<InMemoryDpopReplayStore> {
    Arc::new(InMemoryDpopReplayStore::new())
}

/// Verification-value reservation capability (mirrors `internalAdapter.reserveVerificationValue`).
#[async_trait]
pub trait DpopReplayReservations: Send + Sync {
    async fn reserve_verification_value(
        &self,
        identifier: String,
        value: String,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, OAuth2Error>;
}

/// Secondary storage atomic counter capability (mirrors `secondaryStorage.increment`).
#[async_trait]
pub trait SecondaryStorageIncrement: Send + Sync {
    async fn increment(&self, key: String, ttl_seconds: i64) -> Result<i64, OAuth2Error>;
}

/// Auth-context slice used by [`create_dpop_replay_store_from_context`].
pub struct DpopReplayAuthContext {
    pub internal_adapter: Arc<dyn DpopReplayReservations>,
    pub secondary_storage: Option<Arc<dyn SecondaryStorageIncrement>>,
    pub store_in_database: bool,
}

struct DbBackedReplayStore {
    adapter: Arc<dyn DpopReplayReservations>,
}

#[async_trait]
impl DpopReplayStore for DbBackedReplayStore {
    async fn reserve(&self, reservation: DpopReplayReservation) -> Result<bool, OAuth2Error> {
        let identifier = format!("dpop-proof:{}", reservation.key);
        self.adapter
            .reserve_verification_value(identifier, reservation.key, reservation.expires_at)
            .await
    }
}

struct SecondaryStorageReplayStore {
    storage: Arc<dyn SecondaryStorageIncrement>,
}

#[async_trait]
impl DpopReplayStore for SecondaryStorageReplayStore {
    async fn reserve(&self, reservation: DpopReplayReservation) -> Result<bool, OAuth2Error> {
        let key = format!("dpop-proof:{}", reservation.key);
        let diff_ms = reservation
            .expires_at
            .timestamp_millis()
            .saturating_sub(reservation.now.timestamp_millis());
        let ttl = ((diff_ms as f64) / 1000.0).ceil().max(1.0) as i64;
        let count = self.storage.increment(key, ttl).await?;
        Ok(count == 1)
    }
}

/// Creates a shared [`DpopReplayStore`] backed by a database verification adapter.
pub fn create_dpop_replay_store(
    adapter: Arc<dyn DpopReplayReservations>,
) -> Arc<dyn DpopReplayStore> {
    Arc::new(DbBackedReplayStore { adapter })
}

/// Creates a shared [`DpopReplayStore`] from auth context, preferring secondary storage
/// unless `store_in_database` is enabled.
pub fn create_dpop_replay_store_from_context(
    ctx: DpopReplayAuthContext,
) -> Arc<dyn DpopReplayStore> {
    if let Some(storage) = ctx.secondary_storage
        && !ctx.store_in_database
    {
        return Arc::new(SecondaryStorageReplayStore { storage });
    }
    create_dpop_replay_store(ctx.internal_adapter)
}

/// Parses an HTTP `Authorization` header into scheme (`Bearer`, `DPoP`, `Unknown`) and token.
pub fn parse_access_token_authorization(
    authorization: Option<&str>,
) -> Option<AccessTokenAuthorization> {
    let raw = authorization?.trim();
    if raw.is_empty() {
        return None;
    }

    let ws_idx = raw.find(char::is_whitespace);
    let Some(idx) = ws_idx else {
        return Some(AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Unknown,
            token: raw.to_string(),
        });
    };

    let scheme_part = &raw[..idx];
    let token_part = raw[idx..].trim();
    if token_part.is_empty() || !is_valid_token_scheme(scheme_part) {
        return Some(AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Unknown,
            token: raw.to_string(),
        });
    }

    if scheme_part.eq_ignore_ascii_case("bearer") {
        Some(AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Bearer,
            token: token_part.to_string(),
        })
    } else if scheme_part.eq_ignore_ascii_case("dpop") {
        Some(AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: token_part.to_string(),
        })
    } else {
        Some(AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Unknown,
            token: raw.to_string(),
        })
    }
}

fn is_valid_token_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '.'
                    | '^'
                    | '_'
                    | '`'
                    | '|'
                    | '~'
                    | '-'
            )
    })
}

/// Strips the `Bearer` / `DPoP` authorization scheme prefix when present.
pub fn strip_access_token_authorization_scheme(token: &str) -> String {
    parse_access_token_authorization(Some(token))
        .map(|a| a.token)
        .unwrap_or_else(|| token.to_string())
}

/// Normalizes a DPoP `htu` URL to `${origin}${pathname}` per RFC 9449 §4.2, rejecting fragments.
pub fn normalize_dpop_htu(url_str: &str) -> Result<String, OAuth2Error> {
    let parsed = Url::parse(url_str)
        .map_err(|e| OAuth2Error::InvalidDpopProof(format!("DPoP proof htu is invalid: {e}")))?;
    if parsed.fragment().is_some() && !parsed.fragment().unwrap_or("").is_empty()
        || url_str.contains('#')
    {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof htu must not contain a fragment".to_string(),
        ));
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof htu must have a valid origin".to_string(),
        ));
    }
    Ok(format!("{origin}{}", parsed.path()))
}

/// Derives the RFC 9449 `ath` (base64url SHA-256 hash of the ASCII access token).
pub fn derive_dpop_ath(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Derives the RFC 7638 SHA-256 JWK thumbprint (`jkt`).
pub fn derive_dpop_jkt(jwk: &Jwk) -> Result<String, OAuth2Error> {
    calculate_jwk_thumbprint(jwk)
}

/// Extracts a non-empty string `jkt` from an untrusted RFC 7800 `cnf` confirmation value.
pub fn get_confirmation_jkt(confirmation: Option<&Value>) -> Option<String> {
    let obj = confirmation?.as_object()?;
    let jkt = obj.get("jkt")?.as_str()?;
    if jkt.is_empty() {
        None
    } else {
        Some(jkt.to_string())
    }
}

/// Extracts the DPoP key thumbprint (`cnf.jkt`) from a JWT payload.
pub fn get_dpop_jkt_from_payload(payload: &JwtPayload) -> Option<String> {
    get_confirmation_jkt(payload.get("cnf"))
}

fn assert_supported_dpop_algorithm(
    alg: Option<&str>,
    signing_algorithms: &[String],
) -> Result<String, OAuth2Error> {
    let Some(alg) = alg else {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof must use an asymmetric JWS algorithm".to_string(),
        ));
    };
    if alg == "none" || alg.starts_with("HS") {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof must use an asymmetric JWS algorithm".to_string(),
        ));
    }
    if !signing_algorithms.iter().any(|a| a == alg) {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof uses an unsupported JWS algorithm".to_string(),
        ));
    }
    Ok(alg.to_string())
}

fn assert_public_jwk_value(raw: Option<&Value>) -> Result<Jwk, OAuth2Error> {
    let Some(Value::Object(map)) = raw else {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof header must include a public jwk".to_string(),
        ));
    };
    let kty = map.get("kty").and_then(Value::as_str).unwrap_or("");
    if kty.is_empty() {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof header must include a public jwk".to_string(),
        ));
    }
    if kty == "oct" {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof jwk must be asymmetric".to_string(),
        ));
    }
    for &field in JWK_PRIVATE_FIELDS {
        if map.contains_key(field) {
            return Err(OAuth2Error::InvalidDpopProof(
                "DPoP proof jwk must not contain private key material".to_string(),
            ));
        }
    }
    // Reject cross-key-type members to prevent kty/alg confusion attacks (C1).
    let forbidden_fields: &[&str] = match kty {
        "RSA" => &["crv", "x", "y", "pub"],
        "EC" => &["n", "e", "pub"],
        "OKP" => &["n", "e", "y", "pub"],
        _ => &["n", "e", "crv", "x", "y"],
    };
    for &field in forbidden_fields {
        if map.contains_key(field) {
            return Err(OAuth2Error::InvalidDpopProof(format!(
                "DPoP proof jwk for kty \"{kty}\" must not contain \"{field}\""
            )));
        }
    }
    let jwk: Jwk = serde_json::from_value(Value::Object(map.clone())).map_err(|e| {
        OAuth2Error::InvalidDpopProof(format!("DPoP proof header jwk is invalid: {e}"))
    })?;
    if jwk.kty.is_empty() {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof header must include a public jwk".to_string(),
        ));
    }
    Ok(jwk)
}

fn derive_dpop_replay_key(jkt: &str, htm: &str, htu: &str, jti: &str) -> String {
    let input = format!("{jkt}\n{htm}\n{htu}\n{jti}");
    let digest = Sha256::digest(input.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Parameters for generating a signed DPoP proof JWT (RFC 9449 §4.2).
#[derive(Clone)]
pub struct SignDpopProofParams {
    pub alg: String,
    pub private_jwk: Jwk,
    pub public_jwk: Option<Jwk>,
    pub htm: String,
    pub htu: String,
    pub access_token: Option<String>,
    pub nonce: Option<String>,
    pub jti: Option<String>,
    pub iat: Option<i64>,
}

impl std::fmt::Debug for SignDpopProofParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignDpopProofParams")
            .field("alg", &self.alg)
            .field("private_jwk", &self.private_jwk)
            .field("public_jwk", &self.public_jwk)
            .field("htm", &self.htm)
            .field("htu", &self.htu)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("nonce", &self.nonce)
            .field("jti", &self.jti)
            .field("iat", &self.iat)
            .finish()
    }
}

/// Signs an RFC 9449 DPoP proof JWT (`typ: "dpop+jwt"`).
pub fn sign_dpop_proof(params: &SignDpopProofParams) -> Result<String, OAuth2Error> {
    let public_jwk = params
        .public_jwk
        .clone()
        .unwrap_or_else(|| params.private_jwk.to_public());
    let jwk_val = serde_json::to_value(&public_jwk)
        .map_err(|e| OAuth2Error::Crypto(format!("failed to serialize jwk: {e}")))?;

    let header = JwtHeader {
        typ: Some(DPOP_PROOF_TYPE.to_string()),
        alg: Some(params.alg.clone()),
        jwk: Some(jwk_val),
        ..Default::default()
    };

    let mut payload = Map::new();
    payload.insert(
        "jti".to_string(),
        Value::String(
            params
                .jti
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
        ),
    );
    payload.insert("htm".to_string(), Value::String(params.htm.clone()));
    payload.insert("htu".to_string(), Value::String(params.htu.clone()));
    payload.insert(
        "iat".to_string(),
        Value::Number(params.iat.unwrap_or_else(|| Utc::now().timestamp()).into()),
    );
    if let Some(ref at) = params.access_token {
        payload.insert("ath".to_string(), Value::String(derive_dpop_ath(at)));
    }
    if let Some(ref nonce) = params.nonce {
        payload.insert("nonce".to_string(), Value::String(nonce.clone()));
    }

    sign_jws(
        &header,
        &payload,
        SigningKeyMaterial::Jwk(&params.private_jwk),
    )
}

/// Options for [`verify_dpop_proof`].
#[derive(Clone)]
pub struct VerifyDpopProofOptions {
    pub proof_jwt: String,
    pub method: String,
    pub url: String,
    pub access_token: Option<String>,
    pub expected_jkt: Option<String>,
    pub require_ath: bool,
    pub now_seconds: Option<i64>,
    pub proof_max_age_seconds: Option<i64>,
    pub signing_algorithms: Option<Vec<String>>,
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
}

/// Verified DPoP proof details returned by [`verify_dpop_proof`].
#[derive(Debug, Clone)]
pub struct VerifiedDpopProof {
    pub jwk: Jwk,
    pub jkt: String,
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub ath: Option<String>,
    pub replay_key: String,
    pub expires_at: DateTime<Utc>,
}

/// Verifies an RFC 9449 DPoP proof JWT (header, asymmetric public JWK, signature,
/// `htm`, `htu`, `iat` window, `ath`, `jkt`, and single-use `jti` replay protection).
pub async fn verify_dpop_proof(
    opts: VerifyDpopProofOptions,
) -> Result<VerifiedDpopProof, OAuth2Error> {
    if opts.proof_jwt.contains(',') {
        return Err(OAuth2Error::InvalidDpopProof(
            "Multiple DPoP proof headers are not allowed".to_string(),
        ));
    }
    if opts.proof_jwt.is_empty() || opts.proof_jwt.split('.').count() != 3 {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof must be a compact JWT".to_string(),
        ));
    }

    let protected_header = decode_protected_header(&opts.proof_jwt)
        .map_err(|e| OAuth2Error::InvalidDpopProof(e.to_string()))?;

    if protected_header.typ.as_deref() != Some(DPOP_PROOF_TYPE) {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof typ must be \"dpop+jwt\"".to_string(),
        ));
    }

    let allowed_algs = opts.signing_algorithms.unwrap_or_else(|| {
        DPOP_SIGNING_ALGORITHMS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    });
    let alg = assert_supported_dpop_algorithm(protected_header.alg.as_deref(), &allowed_algs)?;
    let jwk = assert_public_jwk_value(protected_header.jwk.as_ref())?;

    let verified = verify_jws_with_jwk(
        &opts.proof_jwt,
        &jwk,
        &JwtVerifyOptions {
            algorithms: Some(vec![alg]),
            typ: Some(DPOP_PROOF_TYPE.to_string()),
            ..Default::default()
        },
    )
    .map_err(|e| OAuth2Error::InvalidDpopProof(e.to_string()))?;

    let payload = verified.payload;
    let get_str = |k: &str| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let htm = get_str("htm");
    let htu = get_str("htu");
    let jti = get_str("jti");
    let iat = payload.get("iat").and_then(parse_numeric_date);

    let (Some(htm), Some(htu), Some(jti), Some(iat)) = (htm, htu, jti, iat) else {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof must include htm, htu, jti, and iat claims".to_string(),
        ));
    };

    if jti.len() > MAX_DPOP_JTI_LENGTH {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof jti is too large".to_string(),
        ));
    }

    if !htm.eq_ignore_ascii_case(&opts.method) {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof htm does not match the request method".to_string(),
        ));
    }

    let normalized_htu = normalize_dpop_htu(&opts.url)?;
    let proof_htu = normalize_dpop_htu(&htu)?;
    if proof_htu != normalized_htu {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof htu does not match the request URL".to_string(),
        ));
    }

    let now_seconds = opts.now_seconds.unwrap_or_else(|| Utc::now().timestamp());
    let proof_max_age_seconds = opts
        .proof_max_age_seconds
        .unwrap_or(DEFAULT_DPOP_PROOF_MAX_AGE_SECONDS);
    let max_future_iat = now_seconds.checked_add(5).ok_or_else(|| {
        OAuth2Error::InvalidDpopProof("DPoP proof iat is outside the accepted window".to_string())
    })?;
    let age = now_seconds.checked_sub(iat).ok_or_else(|| {
        OAuth2Error::InvalidDpopProof("DPoP proof iat is outside the accepted window".to_string())
    })?;
    if iat > max_future_iat || age > proof_max_age_seconds {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof iat is outside the accepted window".to_string(),
        ));
    }

    let ath = get_str("ath");
    if opts.require_ath && ath.is_none() {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof must include an ath claim".to_string(),
        ));
    }
    if let Some(ref at) = opts.access_token {
        let expected_ath = derive_dpop_ath(at);
        if ath.as_deref() != Some(expected_ath.as_str()) {
            return Err(OAuth2Error::InvalidDpopProof(
                "DPoP proof ath does not match the access token".to_string(),
            ));
        }
    }

    let jkt = derive_dpop_jkt(&jwk).map_err(|e| OAuth2Error::InvalidDpopProof(e.to_string()))?;
    if let Some(ref expected) = opts.expected_jkt
        && &jkt != expected
    {
        return Err(OAuth2Error::InvalidDpopProof(
            "DPoP proof key does not match the bound token".to_string(),
        ));
    }

    let replay_key = derive_dpop_replay_key(&jkt, &htm.to_ascii_uppercase(), &normalized_htu, &jti);
    let expires_at_secs = iat
        .checked_add(proof_max_age_seconds)
        .and_then(|s| s.checked_add(1))
        .ok_or_else(|| {
            OAuth2Error::InvalidDpopProof(
                "DPoP proof iat is outside the accepted window".to_string(),
            )
        })?;
    let expires_at = DateTime::from_timestamp(expires_at_secs, 0).ok_or_else(|| {
        OAuth2Error::InvalidDpopProof(
            "DPoP proof iat is outside the valid timestamp range".to_string(),
        )
    })?;
    let now_dt = DateTime::from_timestamp(now_seconds, 0).ok_or_else(|| {
        OAuth2Error::InvalidDpopProof(
            "DPoP verification timestamp is outside the valid range".to_string(),
        )
    })?;

    if let Some(ref store) = opts.replay_store {
        let reserved = store
            .reserve(DpopReplayReservation {
                key: replay_key.clone(),
                expires_at,
                now: now_dt,
            })
            .await?;
        if !reserved {
            return Err(OAuth2Error::InvalidDpopProof(
                "DPoP proof jti has already been used".to_string(),
            ));
        }
    }

    Ok(VerifiedDpopProof {
        jwk,
        jkt,
        jti,
        htm,
        htu: normalized_htu,
        iat,
        ath,
        replay_key,
        expires_at,
    })
}

/// Parameters for [`enforce_dpop_binding`].
pub struct EnforceDpopBindingParams<'a> {
    pub payload: &'a JwtPayload,
    pub authorization: &'a AccessTokenAuthorization,
    pub proof_jwt: Option<&'a str>,
    pub method: &'a str,
    pub url: &'a str,
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
    pub proof_max_age_seconds: Option<i64>,
    pub signing_algorithms: Option<Vec<String>>,
    pub now_seconds: Option<i64>,
}

/// Enforces the RFC 9449 §7.1 sender-constraint check for a resource request.
pub async fn enforce_dpop_binding(params: EnforceDpopBindingParams<'_>) -> Result<(), OAuth2Error> {
    if params.proof_jwt.is_some_and(|s| s.contains(',')) {
        return Err(OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            message: "Multiple DPoP proof headers are not allowed".to_string(),
        });
    }

    let dpop_jkt = get_dpop_jkt_from_payload(params.payload);

    let Some(dpop_jkt) = dpop_jkt else {
        if params.authorization.scheme == AccessTokenAuthorizationScheme::DPoP {
            return Err(OAuth2Error::DpopBinding {
                code: DpopBindingErrorCode::InvalidToken,
                message: "DPoP authorization requires a DPoP-bound access token".to_string(),
            });
        }
        return Ok(());
    };

    if params.authorization.scheme != AccessTokenAuthorizationScheme::DPoP {
        return Err(OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidToken,
            message: "DPoP-bound access token requires the DPoP authorization scheme".to_string(),
        });
    }

    let Some(proof_jwt) = params.proof_jwt.filter(|s| !s.is_empty()) else {
        return Err(OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            message: "DPoP proof header is required".to_string(),
        });
    };

    verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: proof_jwt.to_string(),
        method: params.method.to_string(),
        url: params.url.to_string(),
        access_token: Some(params.authorization.token.clone()),
        expected_jkt: Some(dpop_jkt),
        require_ath: true,
        now_seconds: params.now_seconds,
        proof_max_age_seconds: params.proof_max_age_seconds,
        signing_algorithms: params.signing_algorithms,
        replay_store: params.replay_store,
    })
    .await
    .map(|_| ())
    .map_err(|e| match e {
        OAuth2Error::InvalidDpopProof(msg) => OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            message: msg,
        },
        other => other,
    })
}
