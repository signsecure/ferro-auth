//! `client-jwks.test.ts`

use better_auth_oauth_provider::validate_public_client_jwks;
use serde_json::{Value, json};

fn rsa(extra: Value) -> Value {
    with(
        json!({ "kty": "RSA", "n": "public-modulus", "e": "AQAB" }),
        extra,
    )
}

fn ec(curve: &str, extra: Value) -> Value {
    let key = json!({ "kty": "EC", "crv": curve, "x": "public-x", "y": "public-y" });
    with(key, extra)
}

fn okp(curve: &str, extra: Value) -> Value {
    with(
        json!({ "kty": "OKP", "crv": curve, "x": "public-x" }),
        extra,
    )
}

fn with(mut key: Value, extra: Value) -> Value {
    let extra = extra.as_object().unwrap().clone();
    key.as_object_mut().unwrap().extend(extra);
    key
}

fn accepts(key: Value) {
    let jwks = validate_public_client_jwks(&json!({ "keys": [key] }));
    assert_eq!(jwks, Ok(json!({ "keys": [key] })));
}

#[test]
fn accepts_supported_public_keys() {
    let none = || json!({});
    for key in [
        rsa(none()),
        ec("P-256", none()),
        ec("P-384", none()),
        ec("P-521", none()),
        okp("Ed25519", none()),
    ] {
        accepts(key);
    }
}

#[test]
fn accepts_compatible_algorithms() {
    let alg = |alg: &str| json!({ "alg": alg });
    for key in [
        rsa(alg("RS256")),
        rsa(alg("PS512")),
        ec("P-256", alg("ES256")),
        ec("P-384", alg("ES384")),
        ec("P-521", alg("ES512")),
        okp("Ed25519", alg("EdDSA")),
    ] {
        accepts(key);
    }
}

#[test]
fn rejects_unusable_key_sets() {
    let alg = |alg: &str| json!({ "alg": alg });
    let private = || json!({ "d": "private" });
    let none = || json!({});
    let set = |key: Value| json!({ "keys": [key] });
    for (name, jwks) in [
        ("missing set", Value::Null),
        ("bare key array", json!([rsa(none())])),
        ("empty set", json!({ "keys": [] })),
        ("non-object key", set("key".into())),
        ("symmetric key", set(json!({ "kty": "oct", "k": "secret" }))),
        ("private RSA key", set(rsa(private()))),
        ("private EC key", set(ec("P-256", private()))),
        ("private OKP key", set(okp("Ed25519", private()))),
        ("incomplete RSA key", set(json!({ "kty": "RSA", "n": "n" }))),
        (
            "unsupported key type",
            set(json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": "public" })),
        ),
        ("symmetric RSA algorithm", set(rsa(alg("HS256")))),
        ("RSA key with an EC algorithm", set(rsa(alg("ES256")))),
        (
            "EC key with an RSA algorithm",
            set(ec("P-256", alg("RS256"))),
        ),
        (
            "OKP key with an EC algorithm",
            set(okp("Ed25519", alg("ES256"))),
        ),
        (
            "EC key with a mismatched curve",
            set(ec("P-256", alg("ES384"))),
        ),
        (
            "EC key with an unsupported curve",
            set(ec("secp256k1", none())),
        ),
        ("X25519 encryption curve", set(okp("X25519", none()))),
        ("X448 encryption curve", set(okp("X448", none()))),
        ("Ed448 signing curve", set(okp("Ed448", alg("EdDSA")))),
        ("unknown curve", set(okp("unknown", none()))),
    ] {
        assert!(validate_public_client_jwks(&jwks).is_err(), "{name}");
    }
}

#[test]
fn reports_the_seed_of_an_akp_key_as_private_key_material() {
    let key = json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": "public", "priv": "private" });
    assert_eq!(
        validate_public_client_jwks(&json!({ "keys": [key] })),
        Err("jwks must contain only public asymmetric keys")
    );
}
