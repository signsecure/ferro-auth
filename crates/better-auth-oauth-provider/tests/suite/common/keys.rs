//! Keys and JWTs that did not come from the server.

use std::sync::LazyLock;

use better_auth_oauth2::{
    Jwk, JwtHeader, SignDpopProofParams, SigningKeyMaterial, generate_jwk_keypair, sign_dpop_proof,
    sign_jws,
};
use chrono::Utc;
use serde_json::{Value, json};

use super::random;

/// A key pair.
#[derive(Clone)]
pub struct Key {
    pub alg: String,
    pub kid: String,
    pub public: Jwk,
    pub private: Jwk,
}

/// An RSA key, which all tests share because it takes long to generate.
static RSA: LazyLock<Key> = LazyLock::new(|| Key::generate("RS256", "rsa-key"));

impl Key {
    pub fn new(alg: &str) -> Self {
        Self::with_kid(alg, &random(12))
    }

    pub fn with_kid(alg: &str, kid: &str) -> Self {
        if alg.starts_with("RS") || alg.starts_with("PS") {
            let mut key = RSA.clone();
            for jwk in [&mut key.public, &mut key.private] {
                jwk.alg = Some(alg.into());
                jwk.kid = Some(kid.into());
            }
            key.alg = alg.into();
            key.kid = kid.into();
            return key;
        }
        Self::generate(alg, kid)
    }

    /// Another key, even for RSA.
    pub fn generate(alg: &str, kid: &str) -> Self {
        let (mut private, mut public) = generate_jwk_keypair(alg).unwrap();
        for jwk in [&mut public, &mut private] {
            jwk.kid = Some(kid.into());
            jwk.alg = Some(alg.into());
        }
        Self {
            alg: alg.into(),
            kid: kid.into(),
            public,
            private,
        }
    }

    /// The public key.
    pub fn jwk(&self) -> Value {
        serde_json::to_value(&self.public).unwrap()
    }

    /// A key set with the public key.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.jwk()] })
    }

    /// Signs claims.
    pub fn sign(&self, claims: Value) -> String {
        self.sign_with(json!({ "kid": self.kid }), claims)
    }

    /// Signs claims with extra header members.
    pub fn sign_with(&self, header: Value, claims: Value) -> String {
        let mut header: JwtHeader = serde_json::from_value(header).unwrap();
        header.alg.get_or_insert_with(|| self.alg.clone());
        let Value::Object(claims) = claims else {
            panic!("claims are an object");
        };
        sign_jws(&header, &claims, SigningKeyMaterial::Jwk(&self.private)).unwrap()
    }

    /// A client assertion for an audience.
    pub fn assertion(&self, client_id: &str, audience: &str) -> String {
        self.sign(assertion_claims(client_id, audience))
    }

    /// A DPoP proof.
    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>) -> String {
        sign_dpop_proof(&SignDpopProofParams {
            alg: self.alg.clone(),
            private_jwk: self.private.clone(),
            public_jwk: Some(self.public.clone()),
            htm: method.into(),
            htu: url.into(),
            access_token: access_token.map(str::to_owned),
            nonce: None,
            jti: Some(random(32)),
            iat: Some(Utc::now().timestamp()),
        })
        .unwrap()
    }
}

/// The claims of a client assertion that lives for a minute.
pub fn assertion_claims(client_id: &str, audience: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "iat": now,
        "exp": now + 60,
        "jti": random(32),
    })
}
