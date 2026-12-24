use JwsAlgorithm::*;
use better_auth_crypto::*;
use serde_json::json;

fn roundtrip(alg: JwsAlgorithm) {
    let key = generate_jwk_with_rsa_bits(alg, 2048).unwrap();
    let payload = json!({"sub":"user","iat":1000});
    let token = sign_jws(&payload, &key, alg, Some("JWT")).unwrap();
    assert_eq!(
        decode_protected_header(&token).unwrap()["alg"],
        alg.as_str()
    );
    let keys = if key["kty"] == "oct" {
        assert!(public_jwk(&key).is_err());
        Jwks {
            keys: vec![key.clone()],
        }
    } else {
        let keys = generate_jwks(std::slice::from_ref(&key)).unwrap();
        assert!(keys.keys[0].get("d").is_none() && keys.keys[0].get("p").is_none());
        assert_eq!(jwk_thumbprint(&keys.keys[0]).unwrap(), key["kid"]);
        keys
    };
    let keys: Jwks = serde_json::from_str(&serde_json::to_string(&keys).unwrap()).unwrap();
    assert_eq!(verify_jws_with_jwks(&token, &keys, &[alg]), Some(payload));
    assert!(verify_jws_with_jwks(&token, &keys, &[]).is_none());
    let mut tampered = token.clone();
    let pos = token.rfind('.').unwrap() + 1;
    tampered.replace_range(
        pos..pos + 1,
        if token.as_bytes()[pos] == b'A' {
            "B"
        } else {
            "A"
        },
    );
    assert!(verify_jws_with_jwks(&tampered, &keys, &[alg]).is_none());
}
#[test]
fn eddsa() {
    roundtrip(EdDSA)
}
#[test]
fn es256() {
    roundtrip(ES256)
}
#[test]
fn es384() {
    roundtrip(ES384)
}
#[test]
fn rs256() {
    roundtrip(RS256)
}
#[test]
fn ps256() {
    roundtrip(PS256)
}
#[test]
fn hs256() {
    roundtrip(HS256)
}
#[test]
fn hs384() {
    roundtrip(HS384)
}
#[test]
fn hs512() {
    roundtrip(HS512)
}
#[test]
fn algorithm_and_key_binding() {
    let key = generate_jwk(EdDSA).unwrap();
    assert!(sign_jws(&json!({}), &key, HS256, None).is_err());
    let mut other = generate_jwk(EdDSA).unwrap();
    let token = sign_jws(&json!({}), &key, EdDSA, None).unwrap();
    other["kid"] = key["kid"].clone();
    assert!(verify_jws(&token, &other, EdDSA).is_none());
    assert!(generate_jwk_with_rsa_bits(RS256, 1024).is_err());
}
#[test]
fn hs_jwt() {
    let payload = json!({"sub":"123"});
    let token = sign_jwt(&payload, "secret", 3600).unwrap();
    let claims = verify_jwt(&token, "secret").unwrap();
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        3600
    );
    assert_eq!(claims["sub"], "123");
    assert!(verify_jwt(&token, "other").is_none());
    assert!(verify_jwt(&sign_jwt(&payload, "secret", -10).unwrap(), "secret").is_none());
    assert!(
        verify_jwt(
            &sign_jwt(&json!({"nbf":4102444800u64}), "secret", 3600).unwrap(),
            "secret"
        )
        .is_none()
    );
}
#[test]
fn jwe_time_and_tamper() {
    let key = "secret".into();
    let encode = |age| symmetric_encode_jwt(&json!({"test":true}), &key, "salt", age).unwrap();
    let decode = |s: &str| symmetric_decode_jwt(s, &key, "salt");
    assert!(decode(&encode(-30)).is_none());
    assert!(decode(&encode(-2)).is_some());
    let token = encode(3600);
    let payload = decode(&token).unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(payload["jti"].as_str().unwrap())
            .unwrap()
            .get_version_num(),
        4
    );
    let mut parts: Vec<_> = token.split('.').collect();
    assert_eq!(parts.len(), 5);
    for i in 0..5 {
        let old = parts[i];
        parts[i] = "a";
        assert!(decode(&parts.join(".")).is_none());
        parts[i] = old;
    }
}
#[test]
fn random_alphabets() {
    assert_eq!(generate_id(None).len(), 32);
    assert_eq!(generate_id(Some(0)).len(), 32);
    assert_eq!(generate_id(Some(12)).len(), 12);
    for (alphabet, valid) in [
        (
            Alphabet::UrlSafe,
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_",
        ),
        (Alphabet::Custom("λx".into()), "λx"),
        (Alphabet::Digits, "0123456789"),
        (Alphabet::Symbols, "-_"),
    ] {
        let text = generate_random_string(100, alphabet).unwrap();
        assert_eq!(text.chars().count(), 100);
        assert!(text.chars().all(|c| valid.contains(c)));
    }
    assert!(generate_random_string(0, Alphabet::Lowercase).is_err());
    assert!(generate_random_string(1, Alphabet::Custom(String::new())).is_err());
}
#[test]
fn buffers_and_signatures() {
    assert!(constant_time_equal(b"a", b"a"));
    assert!(!constant_time_equal(b"a", b"a\0"));
    assert!(!constant_time_equal(b"a", b"b"));
    assert_eq!(
        make_signature("token", b"secret-a-at-least-32-chars-long!!"),
        "JBvszVsHY7ikSPc7hB+X+Jc0kyMlv7ZpvMyjkgidxeE="
    );
}
