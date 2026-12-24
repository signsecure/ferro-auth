//! Cryptographically secure random ID generation.
//!
//! Ported from `packages/core/src/utils/id.ts`.

use rand::Rng;

const ALPHANUMERIC: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Generates a cryptographically random alphanumeric string (`[a-zA-Z0-9]`).
/// Defaults to 32 characters when `size` is `None` or `Some(0)`.
pub fn generate_id(size: Option<usize>) -> String {
    let len = size.filter(|&n| n > 0).unwrap_or(32);
    generate_random_string(len, ALPHANUMERIC)
}

/// Generates a cryptographically random string of length `len` from `alphabet`.
pub fn generate_random_string(len: usize, alphabet: &[u8]) -> String {
    assert!(!alphabet.is_empty(), "alphabet must not be empty");
    let mut rng = rand::rngs::OsRng;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.gen_range(0..alphabet.len());
        out.push(alphabet[idx] as char);
    }
    out
}
