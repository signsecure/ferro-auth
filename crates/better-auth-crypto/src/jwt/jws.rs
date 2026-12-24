use super::{B64, decode_protected_header, parse_claims};
use crate::{
    CryptoError::{InvalidKey, InvalidToken},
    Result, constant_time_equal,
};
use base64::Engine;
use ed25519_dalek as ed;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use rand::{RngCore, rngs::OsRng};
use rsa::{
    BigUint, RsaPrivateKey, RsaPublicKey, pkcs1v15, pss,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::BTreeMap;

pub type Jwk = Value;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwsAlgorithm {
    EdDSA,
    ES256,
    ES384,
    RS256,
    PS256,
    HS256,
    HS384,
    HS512,
}

impl JwsAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::RS256 => "RS256",
            Self::PS256 => "PS256",
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
        }
    }
}

fn members(key: &Jwk) -> Result<BTreeMap<&'static str, &str>> {
    let fields: &[&'static str] = match key["kty"].as_str() {
        Some("OKP") => &["crv", "kty", "x"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("RSA") => &["e", "kty", "n"],
        Some("oct") => &["k", "kty"],
        _ => return Err(InvalidKey),
    };
    fields
        .iter()
        .map(|&name| Ok((name, key[name].as_str().ok_or(InvalidKey)?)))
        .collect()
}

pub fn jwk_thumbprint(key: &Jwk) -> Result<String> {
    Ok(B64.encode(Sha256::digest(serde_json::to_vec(&members(key)?)?)))
}

/// Export only public parameters. Symmetric keys must never be published in a JWKS.
pub fn public_jwk(key: &Jwk) -> Result<Jwk> {
    if key["kty"] == "oct" {
        return Err(InvalidKey);
    }
    let mut public = serde_json::to_value(members(key)?)?;
    for name in ["kid", "alg", "use"] {
        if let Some(v) = key.get(name) {
            public[name] = v.clone()
        }
    }
    Ok(public)
}

pub fn generate_jwks(keys: &[Jwk]) -> Result<Jwks> {
    Ok(Jwks {
        keys: keys.iter().map(public_jwk).collect::<Result<_>>()?,
    })
}

pub fn generate_jwk(alg: JwsAlgorithm) -> Result<Jwk> {
    generate_jwk_with_rsa_bits(alg, 3072)
}

pub fn generate_jwk_with_rsa_bits(alg: JwsAlgorithm, bits: usize) -> Result<Jwk> {
    use JwsAlgorithm::*;
    macro_rules! ec_key {
        ($curve:ident, $name:literal) => {{
            let key = $curve::ecdsa::SigningKey::random(&mut OsRng);
            let point = key.verifying_key().to_encoded_point(false);
            json!({
                "kty": "EC", "crv": $name,
                "x": B64.encode(point.x().ok_or(InvalidKey)?),
                "y": B64.encode(point.y().ok_or(InvalidKey)?),
                "d": B64.encode(key.to_bytes())
            })
        }};
    }
    let mut key = match alg {
        EdDSA => {
            let key = ed::SigningKey::generate(&mut OsRng);
            json!({"kty":"OKP","crv":"Ed25519","x":B64.encode(key.verifying_key().to_bytes()),"d":B64.encode(key.to_bytes())})
        }
        ES256 => ec_key!(p256, "P-256"),
        ES384 => ec_key!(p384, "P-384"),
        RS256 | PS256 => {
            if !(2048..=4096).contains(&bits) {
                return Err(InvalidKey);
            }
            let mut k = RsaPrivateKey::new(&mut OsRng, bits).map_err(|_| InvalidKey)?;
            k.precompute().map_err(|_| InvalidKey)?;
            let enc = |n: &BigUint| B64.encode(n.to_bytes_be());
            json!({
                "kty": "RSA", "n": enc(k.n()), "e": enc(k.e()), "d": enc(k.d()),
                "p": enc(&k.primes()[0]), "q": enc(&k.primes()[1]),
                "dp": enc(k.dp().ok_or(InvalidKey)?), "dq": enc(k.dq().ok_or(InvalidKey)?),
                "qi": B64.encode(k.qinv().ok_or(InvalidKey)?.to_bytes_be().1)
            })
        }
        HS256 | HS384 | HS512 => {
            let mut k = vec![
                0;
                match alg {
                    HS256 => 32,
                    HS384 => 48,
                    _ => 64,
                }
            ];
            OsRng.fill_bytes(&mut k);
            json!({"kty":"oct","k":B64.encode(k)})
        }
    };
    key["alg"] = json!(alg);
    key["kid"] = json!(jwk_thumbprint(&key)?);
    Ok(key)
}

fn bytes(key: &Jwk, name: &str) -> Result<Vec<u8>> {
    B64.decode(key[name].as_str().ok_or(InvalidKey)?)
        .map_err(|_| InvalidKey)
}
fn integer(key: &Jwk, name: &str) -> Result<BigUint> {
    Ok(BigUint::from_bytes_be(&bytes(key, name)?))
}

fn check_key(key: &Jwk, alg: JwsAlgorithm, op: &str) -> Result<()> {
    use JwsAlgorithm::*;
    let valid = match alg {
        EdDSA => key["kty"] == "OKP" && key["crv"] == "Ed25519",
        ES256 => key["kty"] == "EC" && key["crv"] == "P-256",
        ES384 => key["kty"] == "EC" && key["crv"] == "P-384",
        RS256 | PS256 => key["kty"] == "RSA" && (2048..=4096).contains(&integer(key, "n")?.bits()),
        HS256 | HS384 | HS512 => key["kty"] == "oct" && !bytes(key, "k")?.is_empty(),
    };
    if !valid
        || key.get("alg").is_some_and(|a| a != alg.as_str())
        || key.get("use").is_some_and(|u| u != "sig")
        || key.get("key_ops").is_some_and(|ops| {
            ops.as_array()
                .is_none_or(|ops| !ops.iter().any(|o| o == op))
        })
    {
        return Err(InvalidKey);
    }
    Ok(())
}

fn hmac_bytes(input: &[u8], key: &Jwk, alg: JwsAlgorithm) -> Result<Vec<u8>> {
    use JwsAlgorithm::*;
    macro_rules! hmac_sign {
        ($hash:ty) => {{
            let mut mac =
                Hmac::<$hash>::new_from_slice(&bytes(key, "k")?).map_err(|_| InvalidKey)?;
            mac.update(input);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    Ok(match alg {
        HS256 => hmac_sign!(Sha256),
        HS384 => hmac_sign!(Sha384),
        HS512 => hmac_sign!(Sha512),
        _ => return Err(InvalidKey),
    })
}

fn sign_bytes(input: &[u8], key: &Jwk, alg: JwsAlgorithm) -> Result<Vec<u8>> {
    use JwsAlgorithm::*;
    check_key(key, alg, "sign")?;
    macro_rules! ec_sign {
        ($curve:ident) => {{
            let sk =
                $curve::ecdsa::SigningKey::from_slice(&bytes(key, "d")?).map_err(|_| InvalidKey)?;
            let sig: $curve::ecdsa::Signature = sk.try_sign(input).map_err(|_| InvalidKey)?;
            sig.to_vec()
        }};
    }
    Ok(match alg {
        EdDSA => ed::SigningKey::from_bytes(&bytes(key, "d")?.try_into().map_err(|_| InvalidKey)?)
            .sign(input)
            .to_vec(),
        ES256 => ec_sign!(p256),
        ES384 => ec_sign!(p384),
        RS256 | PS256 => {
            let sk = RsaPrivateKey::from_components(
                integer(key, "n")?,
                integer(key, "e")?,
                integer(key, "d")?,
                vec![integer(key, "p")?, integer(key, "q")?],
            )
            .map_err(|_| InvalidKey)?;
            if alg == RS256 {
                pkcs1v15::SigningKey::<Sha256>::new(sk)
                    .try_sign_with_rng(&mut OsRng, input)
                    .map_err(|_| InvalidKey)?
                    .to_vec()
            } else {
                pss::BlindedSigningKey::<Sha256>::new(sk)
                    .try_sign_with_rng(&mut OsRng, input)
                    .map_err(|_| InvalidKey)?
                    .to_vec()
            }
        }
        HS256 | HS384 | HS512 => hmac_bytes(input, key, alg)?,
    })
}

fn verify_bytes(input: &[u8], sig: &[u8], key: &Jwk, alg: JwsAlgorithm) -> Result<()> {
    use JwsAlgorithm::*;
    check_key(key, alg, "verify")?;
    macro_rules! ec_verify {
        ($curve:ident,$len:literal) => {{
            let x = bytes(key, "x")?;
            let y = bytes(key, "y")?;
            if x.len() != $len || y.len() != $len {
                return Err(InvalidKey);
            }
            let point = [&[4u8][..], &x, &y].concat();
            let vk =
                $curve::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(|_| InvalidKey)?;
            vk.verify(
                input,
                &$curve::ecdsa::Signature::from_slice(sig).map_err(|_| InvalidToken)?,
            )
            .is_ok()
        }};
    }
    let valid = match alg {
        EdDSA => {
            ed::VerifyingKey::from_bytes(&bytes(key, "x")?.try_into().map_err(|_| InvalidKey)?)
                .map_err(|_| InvalidKey)?
                .verify_strict(
                    input,
                    &ed::Signature::from_slice(sig).map_err(|_| InvalidToken)?,
                )
                .is_ok()
        }
        ES256 => ec_verify!(p256, 32),
        ES384 => ec_verify!(p384, 48),
        RS256 | PS256 => {
            let vk = RsaPublicKey::new(integer(key, "n")?, integer(key, "e")?)
                .map_err(|_| InvalidKey)?;
            if alg == RS256 {
                pkcs1v15::VerifyingKey::<Sha256>::new(vk)
                    .verify(input, &sig.try_into().map_err(|_| InvalidToken)?)
                    .is_ok()
            } else {
                pss::VerifyingKey::<Sha256>::new(vk)
                    .verify(input, &sig.try_into().map_err(|_| InvalidToken)?)
                    .is_ok()
            }
        }
        HS256 | HS384 | HS512 => constant_time_equal(&hmac_bytes(input, key, alg)?, sig),
    };
    if valid { Ok(()) } else { Err(InvalidToken) }
}

pub fn sign_jws(
    payload: &Value,
    key: &Jwk,
    alg: JwsAlgorithm,
    typ: Option<&str>,
) -> Result<String> {
    let mut header = json!({"alg":alg});
    if let Some(kid) = key["kid"].as_str() {
        header["kid"] = json!(kid)
    }
    if let Some(typ) = typ {
        header["typ"] = json!(typ)
    }
    let input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header)?),
        B64.encode(serde_json::to_vec(payload)?)
    );
    Ok(format!(
        "{input}.{}",
        B64.encode(sign_bytes(input.as_bytes(), key, alg)?)
    ))
}

pub fn verify_jws(token: &str, key: &Jwk, alg: JwsAlgorithm) -> Option<Value> {
    verify_with_tolerance(token, key, alg, 0)
}

pub(crate) fn verify_with_tolerance(
    token: &str,
    key: &Jwk,
    alg: JwsAlgorithm,
    tolerance: i64,
) -> Option<Value> {
    let header = decode_protected_header(token)?;
    if header["alg"] != alg.as_str()
        || (key.get("kid").is_some() && header.get("kid").is_some() && header["kid"] != key["kid"])
    {
        return None;
    }
    let (input, sig) = token.rsplit_once('.')?;
    verify_bytes(input.as_bytes(), &B64.decode(sig).ok()?, key, alg).ok()?;
    parse_claims(&B64.decode(input.split_once('.')?.1).ok()?, tolerance)
}

pub fn verify_jws_with_jwks(token: &str, jwks: &Jwks, allowed: &[JwsAlgorithm]) -> Option<Value> {
    let header = decode_protected_header(token)?;
    let alg = serde_json::from_value(header["alg"].clone()).ok()?;
    if !allowed.contains(&alg) {
        return None;
    }
    jwks.keys
        .iter()
        .filter(|key| {
            header
                .get("kid")
                .is_none_or(|kid| kid.is_string() && key["kid"] == *kid)
        })
        .find_map(|key| verify_jws(token, key, alg))
}
