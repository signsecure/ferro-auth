//! Random identifier generation for telemetry fallback project IDs.
//!
//! Ported from `packages/telemetry/src/utils/id.ts`.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::TelemetryError;
use crate::utils::hash::hash_to_hex;

const ALPHABET: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Largest multiple of 62 that fits in a `u8` (`62 * 4 = 248`) for unbiased
/// rejection sampling.
const REJECTION_LIMIT: u8 = 248;

/// Fallibly generates a cryptographically random alphanumeric identifier
/// (`[a-zA-Z0-9]`) using `getrandom`, returning an error instead of panicking
/// if OS entropy is unavailable.
///
/// Defaults to 32 characters when `size` is `None` or `Some(0)`.
pub fn try_generate_id(size: Option<usize>) -> Result<String, TelemetryError> {
    let len = match size {
        Some(0) | None => 32,
        Some(n) => n,
    };

    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];

    while out.len() < len {
        getrandom::getrandom(&mut buf)
            .map_err(|_| TelemetryError::ProjectId("csprng_unavailable".to_owned()))?;
        for &byte in &buf {
            if byte < REJECTION_LIMIT {
                out.push(ALPHABET[(byte % 62) as usize] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }

    Ok(out)
}

/// Generates a cryptographically random alphanumeric identifier (`[a-zA-Z0-9]`).
///
/// Defaults to 32 characters when `size` is `None` or `Some(0)`. Never panics
/// even if OS entropy is unavailable.
pub fn generate_id(size: Option<usize>) -> String {
    try_generate_id(size).unwrap_or_else(|_| {
        let len = match size {
            Some(0) | None => 32,
            Some(n) => n,
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut acc = String::with_capacity(len);
        let mut counter: u64 = 0;
        while acc.len() < len {
            let digest = hash_to_hex(format!("{nanos}:{counter}"));
            acc.push_str(&digest);
            counter += 1;
        }
        acc.truncate(len);
        acc
    })
}
