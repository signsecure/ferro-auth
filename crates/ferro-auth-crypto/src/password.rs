use crate::{CryptoError, Result, constant_time_equal};
use rand::{RngCore, rngs::OsRng};
use scrypt::{Params, scrypt};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

fn derive(password: &str, salt: &str) -> Result<String> {
    let mut key = [0; 64];
    let params = Params::new(14, 16, 1, 64).map_err(|_| CryptoError::Password)?;
    // Both the Node and noble implementations feed the hex text to scrypt.
    scrypt(
        password.nfkc().collect::<String>().as_bytes(),
        salt.as_bytes(),
        &params,
        &mut key,
    )
    .map_err(|_| CryptoError::Password)?;
    Ok(hex::encode(key))
}

/// CPU and memory intensive. Use a blocking worker when called from an async runtime.
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0; 16];
    OsRng.fill_bytes(&mut salt);
    let salt = hex::encode(salt);
    Ok(format!("{salt}:{}", derive(password, &salt)?))
}
pub fn verify_password(hash: &str, password: &str) -> Result<bool> {
    let (salt, expected) = hash
        .split_once(':')
        .ok_or(CryptoError::InvalidPasswordHash)?;
    if salt.is_empty() || expected.is_empty() {
        return Err(CryptoError::InvalidPasswordHash);
    }
    if expected.len() != 128 {
        return Ok(false);
    }
    Ok(constant_time_equal(
        derive(password, salt)?.as_bytes(),
        expected.as_bytes(),
    ))
}

/// Only for test instances. Never store these hashes in production.
pub fn hash_test_password(password: &str) -> String {
    format!(
        "$test$sha256${:x}",
        Sha256::digest(password.nfkc().collect::<String>())
    )
}
pub fn verify_test_password(hash: &str, password: &str) -> bool {
    constant_time_equal(hash.as_bytes(), hash_test_password(password).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_non_hex_legacy_salt() {
        let salt = "legacy-salt!";
        let hash = format!("{salt}:{}", derive("password", salt).unwrap());
        assert!(verify_password(&hash, "password").unwrap());
    }
}
