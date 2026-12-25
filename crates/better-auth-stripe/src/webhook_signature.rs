//! Stripe webhook `Stripe-Signature` HMAC-SHA256 verification and signing.

use better_auth_core::error::{Error, Result};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Default Stripe webhook timestamp tolerance in seconds (5 minutes).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Signs a Stripe webhook payload and returns a `Stripe-Signature` header value (`t=...,v1=...`).
#[must_use]
pub fn sign_stripe_webhook_payload(payload: &[u8], secret: &str, timestamp: i64) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload);
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("t={timestamp},v1={sig_hex}")
}

/// Verifies a `Stripe-Signature` header (`t=<ts>,v1=<hex>,...`) against `payload` and `secret`
/// using constant-time HMAC-SHA256 comparison and a timestamp tolerance window.
pub fn verify_stripe_signature(
    payload: &[u8],
    sig_header: &str,
    secret: &str,
    tolerance_secs: Option<i64>,
    now_unix: Option<i64>,
) -> Result<()> {
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<&str> = Vec::new();

    for part in sig_header.split(',') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim() {
            "t" => {
                if let Ok(ts) = v.trim().parse::<i64>() {
                    timestamp = Some(ts);
                }
            }
            "v1" => {
                let sig = v.trim();
                if !sig.is_empty() {
                    signatures.push(sig);
                }
            }
            _ => {}
        }
    }

    let ts = timestamp
        .ok_or_else(|| Error::msg("Unable to extract timestamp from Stripe-Signature header"))?;
    if signatures.is_empty() {
        return Err(Error::msg(
            "No v1 signatures found in Stripe-Signature header",
        ));
    }

    let tolerance = tolerance_secs.unwrap_or(DEFAULT_WEBHOOK_TOLERANCE_SECS);
    if tolerance > 0 {
        let now = now_unix.unwrap_or_else(|| Utc::now().timestamp());
        if now.abs_diff(ts) > tolerance as u64 {
            return Err(Error::msg(
                "Timestamp outside the tolerance zone for Stripe webhook",
            ));
        }
    }

    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload);
    let expected = mac.finalize().into_bytes();

    let mut matched = false;
    for candidate_hex in signatures {
        if let Ok(candidate_bytes) = hex::decode(candidate_hex)
            && candidate_bytes.len() == expected.len()
            && bool::from(candidate_bytes.as_slice().ct_eq(expected.as_slice()))
        {
            matched = true;
            break;
        }
    }

    if !matched {
        return Err(Error::msg(
            "No signatures found matching the expected signature for payload",
        ));
    }

    Ok(())
}
