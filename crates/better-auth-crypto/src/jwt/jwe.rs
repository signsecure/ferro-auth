use super::{B64, decode_protected_header, parse_claims, timed_payload};
use crate::{CryptoError::Encryption, Result, SecretKey, constant_time_equal};
use aes::Aes256;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::Engine;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};
use sha2::{Sha256, Sha512};
use uuid::Uuid;

fn derive(secret: &str, salt: &str) -> [u8; 64] {
    let mut key = [0; 64];
    Hkdf::<Sha256>::new(Some(salt.as_bytes()), secret.as_bytes())
        .expand(b"BetterAuth.js Generated Encryption Key", &mut key)
        .expect("valid HKDF output size");
    key
}

fn thumbprint(key: &[u8]) -> String {
    super::jwk_thumbprint(&json!({"kty":"oct","k":B64.encode(key)})).expect("valid oct key")
}

fn tag(key: &[u8; 64], aad: &[u8], iv: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key[..32]).expect("fixed size HMAC key");
    mac.update(aad);
    mac.update(iv);
    mac.update(ciphertext);
    mac.update(&((aad.len() as u64) * 8).to_be_bytes());
    mac.finalize().into_bytes()[..32]
        .try_into()
        .expect("32-byte tag")
}

fn encrypt_cbc(key: &[u8; 64], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0; plaintext.len() + 16];
    let encrypted = cbc::Encryptor::<Aes256>::new_from_slices(&key[32..], iv)
        .map_err(|_| Encryption)?
        .encrypt_padded_b2b_mut::<Pkcs7>(plaintext, &mut buf)
        .map_err(|_| Encryption)?;
    let len = encrypted.len();
    buf.truncate(len);
    Ok(buf)
}

pub fn symmetric_encode_jwt(
    payload: &Value,
    secret: &SecretKey,
    salt: &str,
    expires_in: i64,
) -> Result<String> {
    let key = derive(secret.current()?, salt);
    let header = json!({"alg":"dir","enc":"A256CBC-HS512","kid":thumbprint(&key)});
    let protected = B64.encode(serde_json::to_vec(&header)?);
    let mut claims = timed_payload(payload, expires_in)?;
    claims["jti"] = json!(Uuid::new_v4());
    let mut iv = [0; 16];
    OsRng.fill_bytes(&mut iv);
    let ciphertext = encrypt_cbc(&key, &iv, &serde_json::to_vec(&claims)?)?;
    let tag = tag(&key, protected.as_bytes(), &iv, &ciphertext);
    Ok(format!(
        "{protected}..{}.{}.{}",
        B64.encode(iv),
        B64.encode(ciphertext),
        B64.encode(tag)
    ))
}

pub fn symmetric_decode_jwt(token: &str, secret: &SecretKey, salt: &str) -> Option<Value> {
    let header = decode_protected_header(token)?;
    if header["alg"] != "dir" || header.get("zip").is_some() {
        return None;
    }
    let mut parts = token.split('.');
    let aad = parts.next()?.as_bytes();
    if !parts.next()?.is_empty() {
        return None;
    }
    let iv = B64.decode(parts.next()?).ok()?;
    let ciphertext = B64.decode(parts.next()?).ok()?;
    let supplied = B64.decode(parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    let gcm = match header["enc"].as_str()? {
        "A256CBC-HS512" if iv.len() == 16 && supplied.len() == 32 => false,
        "A256GCM" if iv.len() == 12 && supplied.len() == 16 => true,
        _ => return None,
    };
    for s in secret.all() {
        let key = derive(s, salt);
        let cek = if gcm { &key[..32] } else { &key[..] };
        if header.get("kid").is_some_and(|kid| *kid != thumbprint(cek)) {
            continue;
        }
        let plaintext = if gcm {
            let cipher = Aes256Gcm::new_from_slice(cek).ok()?;
            let msg = [ciphertext.as_slice(), &supplied].concat();
            let Ok(bytes) = cipher.decrypt(Nonce::from_slice(&iv), Payload { msg: &msg, aad })
            else {
                continue;
            };
            bytes
        } else {
            // Authenticate the protected header and ciphertext before attempting unpadding.
            if !constant_time_equal(&tag(&key, aad, &iv, &ciphertext), &supplied) {
                continue;
            }
            let mut bytes = ciphertext.clone();
            let len = cbc::Decryptor::<Aes256>::new_from_slices(&key[32..], &iv)
                .ok()?
                .decrypt_padded_mut::<Pkcs7>(&mut bytes)
                .ok()?
                .len();
            bytes.truncate(len);
            bytes
        };
        return parse_claims(&plaintext, 15);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc7518_appendix_b3() {
        let key = std::array::from_fn(|i| i as u8);
        let iv = hex::decode("1af38c2dc2b96ffdd86694092341bc04")
            .unwrap()
            .try_into()
            .unwrap();
        let plaintext=b"A cipher system must not be required to be secret, and it must be able to fall into the hands of the enemy without inconvenience";
        let aad = b"The second principle of Auguste Kerckhoffs";
        let encrypted = encrypt_cbc(&key, &iv, plaintext).unwrap();
        assert_eq!(
            hex::encode(&encrypted),
            concat!(
                "4affaaadb78c31c5da4b1b590d10ffbd3dd8d5d302423526912da037ecbcc7bd",
                "822c301dd67c373bccb584ad3e9279c2e6d12a1374b77f077553df829410446b",
                "36ebd97066296ae6427ea75c2e0846a11a09ccf5370dc80bfecbad28c73f09b3",
                "a3b75e662a2594410ae496b2e2e6609e31e6e02cc837f053d21f37ff4f51950b",
                "be2638d09dd7a4930930806d0703b1f6"
            )
        );
        assert_eq!(
            hex::encode(tag(&key, aad, &iv, &encrypted)),
            "4dd3b4c088a7f45c216839645b2012bf2e6269a8c56a816dbc1b267761955bc5"
        );
    }
}
