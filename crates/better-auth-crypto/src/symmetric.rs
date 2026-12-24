use crate::{
    CryptoError::{Config, Decryption, Encryption},
    Result, SecretKey,
    secret::parse_version,
};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

pub const ENVELOPE_PREFIX: &str = "$ba$";

#[derive(Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub version: u64,
    pub ciphertext: &'a str,
}

pub fn parse_envelope(data: &str) -> Option<Envelope<'_>> {
    let (version, ciphertext) = data.strip_prefix(ENVELOPE_PREFIX)?.split_once('$')?;
    Some(Envelope {
        version: parse_version(version)?,
        ciphertext,
    })
}
pub fn format_envelope(version: u64, ciphertext: &str) -> String {
    format!("{ENVELOPE_PREFIX}{version}${ciphertext}")
}

fn cipher(secret: &str) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Sha256::digest(secret.as_bytes()))
}

pub fn symmetric_encrypt(key: &SecretKey, data: &str) -> Result<String> {
    let cipher = cipher(key.current()?);
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(XNonce::from_slice(&nonce), data.as_bytes())
        .map_err(|_| Encryption)?;
    let text = hex::encode([nonce.as_slice(), &encrypted].concat());
    Ok(match key {
        SecretKey::Single(_) => text,
        SecretKey::Rotated(c) => format_envelope(c.current_version, &text),
    })
}

pub fn symmetric_decrypt(key: &SecretKey, data: &str) -> Result<String> {
    let (secret, payload) = match key {
        SecretKey::Single(s) => (s.as_str(), data),
        SecretKey::Rotated(c) => {
            match parse_envelope(data) {
                Some(Envelope {
                    version,
                    ciphertext,
                }) => {
                    let secret = c.keys.get(&version).filter(|s| !s.is_empty()).ok_or_else(|| {
                    Config(format!("Secret version {version} not found in keys (key may have been retired)"))
                })?;
                    (secret.as_str(), ciphertext)
                }
                None => {
                    let legacy = c.legacy_secret.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                    Config("Cannot decrypt legacy bare-hex payload: no legacy secret available. Set BETTER_AUTH_SECRET for backwards compatibility.".into())
                })?;
                    (legacy, data)
                }
            }
        }
    };
    let bytes = hex::decode(payload).map_err(|_| Decryption)?;
    let (nonce, encrypted) = bytes.split_at_checked(24).ok_or(Decryption)?;
    let plaintext = cipher(secret)
        .decrypt(XNonce::from_slice(nonce), encrypted)
        .map_err(|_| Decryption)?;
    Ok(String::from_utf8_lossy(
        plaintext
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(&plaintext),
    )
    .into_owned())
}
