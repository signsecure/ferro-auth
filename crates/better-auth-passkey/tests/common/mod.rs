//! Pure-Rust software WebAuthn authenticator for passkey integration tests.
//! Ported from `.upstream/better-auth/packages/passkey/test/webauthn.ts`.

#![allow(dead_code)]

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use better_auth_passkey::webauthn::encode_base64url;
use ciborium::value::Value as CborValue;
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use rand::RngCore;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pss::SigningKey as RsaPssSigningKey;
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};

static SHARED_TEST_RSA_KEY: LazyLock<RsaPrivateKey> = LazyLock::new(|| {
    let mut rng = rand::rngs::OsRng;
    RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestAlg {
    Es256,
    Es384,
    Es512,
    EdDsa,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
}

enum KeyPair {
    Es256(p256::ecdsa::SigningKey),
    Es384(p384::ecdsa::SigningKey),
    Es512(p521::ecdsa::SigningKey),
    EdDsa(Ed25519SigningKey),
    Rsa { alg: TestAlg, key: RsaPrivateKey },
}

pub struct SoftwareAuthenticator {
    rp_id_hash: [u8; 32],
    credential_id_raw: Vec<u8>,
    pub credential_id: String,
    cose_public_key: Vec<u8>,
    key_pair: KeyPair,
    counter: AtomicU32,
    aaguid: [u8; 16],
}

fn cbor_encode(val: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(val, &mut buf).expect("cbor encode");
    buf
}

impl SoftwareAuthenticator {
    pub fn new(rp_id: &str, alg: TestAlg) -> Self {
        Self::with_aaguid(rp_id, alg, [0u8; 16])
    }

    pub fn with_aaguid(rp_id: &str, alg: TestAlg, aaguid: [u8; 16]) -> Self {
        let mut rng = rand::rngs::OsRng;
        let mut cred_raw = vec![0u8; 16];
        rng.fill_bytes(&mut cred_raw);
        let credential_id = encode_base64url(&cred_raw);
        let rp_id_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();

        let (key_pair, cose_map) = match alg {
            TestAlg::Es256 => {
                let sk = p256::ecdsa::SigningKey::random(&mut rng);
                let vk = *sk.verifying_key();
                let pt = vk.to_encoded_point(false);
                let map = vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer((-7).into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(1.into()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(pt.x().unwrap().to_vec()),
                    ),
                    (
                        CborValue::Integer((-3).into()),
                        CborValue::Bytes(pt.y().unwrap().to_vec()),
                    ),
                ];
                (KeyPair::Es256(sk), map)
            }
            TestAlg::Es384 => {
                let sk = p384::ecdsa::SigningKey::random(&mut rng);
                let vk = *sk.verifying_key();
                let pt = vk.to_encoded_point(false);
                let map = vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer((-35).into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(2.into()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(pt.x().unwrap().to_vec()),
                    ),
                    (
                        CborValue::Integer((-3).into()),
                        CborValue::Bytes(pt.y().unwrap().to_vec()),
                    ),
                ];
                (KeyPair::Es384(sk), map)
            }
            TestAlg::Es512 => {
                let sk = p521::ecdsa::SigningKey::random(&mut rng);
                let vk = p521::ecdsa::VerifyingKey::from(&sk);
                let pt = vk.to_encoded_point(false);
                let map = vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer((-36).into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(3.into()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(pt.x().unwrap().to_vec()),
                    ),
                    (
                        CborValue::Integer((-3).into()),
                        CborValue::Bytes(pt.y().unwrap().to_vec()),
                    ),
                ];
                (KeyPair::Es512(sk), map)
            }
            TestAlg::EdDsa => {
                let sk = Ed25519SigningKey::generate(&mut rng);
                let vk = sk.verifying_key();
                let map = vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer((-8).into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(6.into()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(vk.to_bytes().to_vec()),
                    ),
                ];
                (KeyPair::EdDsa(sk), map)
            }
            TestAlg::Rs256
            | TestAlg::Rs384
            | TestAlg::Rs512
            | TestAlg::Ps256
            | TestAlg::Ps384
            | TestAlg::Ps512 => {
                let sk = SHARED_TEST_RSA_KEY.clone();
                let pk = sk.to_public_key();
                let cose_alg: i32 = match alg {
                    TestAlg::Rs256 => -257,
                    TestAlg::Rs384 => -258,
                    TestAlg::Rs512 => -259,
                    TestAlg::Ps256 => -37,
                    TestAlg::Ps384 => -38,
                    TestAlg::Ps512 => -39,
                    _ => unreachable!(),
                };
                let map = vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer(cose_alg.into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Bytes(pk.n().to_bytes_be()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(pk.e().to_bytes_be()),
                    ),
                ];
                (KeyPair::Rsa { alg, key: sk }, map)
            }
        };

        let cose_public_key = cbor_encode(&CborValue::Map(cose_map));
        Self {
            rp_id_hash,
            credential_id_raw: cred_raw,
            credential_id,
            cose_public_key,
            key_pair,
            counter: AtomicU32::new(0),
            aaguid,
        }
    }

    pub fn register(&self, challenge: &str, origin: &str, user_verified: bool) -> Value {
        let flags: u8 = 0x01 | 0x40 | if user_verified { 0x04 } else { 0x00 };
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&self.rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&self.aaguid);
        auth_data.extend_from_slice(&(self.credential_id_raw.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id_raw);
        auth_data.extend_from_slice(&self.cose_public_key);

        let att_obj = cbor_encode(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".to_owned()),
                CborValue::Text("none".to_owned()),
            ),
            (
                CborValue::Text("attStmt".to_owned()),
                CborValue::Map(vec![]),
            ),
            (
                CborValue::Text("authData".to_owned()),
                CborValue::Bytes(auth_data),
            ),
        ]));

        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();

        json!({
            "id": self.credential_id,
            "rawId": self.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": encode_base64url(client_data.as_bytes()),
                "attestationObject": encode_base64url(&att_obj),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }

    pub fn assert_with_counter(
        &self,
        challenge: &str,
        origin: &str,
        user_verified: bool,
        counter: u32,
    ) -> Value {
        let flags: u8 = 0x01 | if user_verified { 0x04 } else { 0x00 };
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&self.rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();

        let client_data_hash = Sha256::digest(client_data.as_bytes());
        let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_data_hash);

        let signature: Vec<u8> = match &self.key_pair {
            KeyPair::Es256(sk) => {
                use p256::ecdsa::signature::Signer as _;
                let sig: p256::ecdsa::DerSignature = sk.sign(&signed);
                sig.as_bytes().to_vec()
            }
            KeyPair::Es384(sk) => {
                use p384::ecdsa::signature::Signer as _;
                let sig: p384::ecdsa::DerSignature = sk.sign(&signed);
                sig.as_bytes().to_vec()
            }
            KeyPair::Es512(sk) => {
                use p521::ecdsa::signature::Signer as _;
                let sig: p521::ecdsa::DerSignature = sk.sign(&signed).into();
                sig.as_bytes().to_vec()
            }
            KeyPair::EdDsa(sk) => sk.sign(&signed).to_bytes().to_vec(),
            KeyPair::Rsa { alg, key: sk } => match alg {
                TestAlg::Rs256 => {
                    let signer = RsaSigningKey::<Sha256>::new(sk.clone());
                    signer.sign(&signed).to_bytes().to_vec()
                }
                TestAlg::Rs384 => {
                    let signer = RsaSigningKey::<Sha384>::new(sk.clone());
                    signer.sign(&signed).to_bytes().to_vec()
                }
                TestAlg::Rs512 => {
                    let signer = RsaSigningKey::<Sha512>::new(sk.clone());
                    signer.sign(&signed).to_bytes().to_vec()
                }
                TestAlg::Ps256 => {
                    let mut rng = rand::rngs::OsRng;
                    let signer = RsaPssSigningKey::<Sha256>::new(sk.clone());
                    signer.sign_with_rng(&mut rng, &signed).to_bytes().to_vec()
                }
                TestAlg::Ps384 => {
                    let mut rng = rand::rngs::OsRng;
                    let signer = RsaPssSigningKey::<Sha384>::new(sk.clone());
                    signer.sign_with_rng(&mut rng, &signed).to_bytes().to_vec()
                }
                TestAlg::Ps512 => {
                    let mut rng = rand::rngs::OsRng;
                    let signer = RsaPssSigningKey::<Sha512>::new(sk.clone());
                    signer.sign_with_rng(&mut rng, &signed).to_bytes().to_vec()
                }
                _ => unreachable!(),
            },
        };

        json!({
            "id": self.credential_id,
            "rawId": self.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": encode_base64url(client_data.as_bytes()),
                "authenticatorData": encode_base64url(&auth_data),
                "signature": encode_base64url(&signature),
            },
            "clientExtensionResults": {},
        })
    }

    pub fn assert_next(&self, challenge: &str, origin: &str, user_verified: bool) -> Value {
        let next = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        self.assert_with_counter(challenge, origin, user_verified, next)
    }
}
