//! SHA-256 hashing utilities for anonymized identifiers.
//!
//! Ported from `packages/telemetry/src/utils/hash.ts`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

/// Hashes `data` with SHA-256 and encodes the digest as standard Base64.
///
/// Matches upstream `hashToBase64(data)` using `@better-auth/utils/hash` and
/// `@better-auth/utils/base64`.
pub fn hash_to_base64(data: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(data.as_ref());
    STANDARD.encode(digest)
}

/// Hashes `data` with SHA-256 and encodes the digest as lowercase hex.
pub fn hash_to_hex(data: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(data.as_ref());
    hex::encode(digest)
}
