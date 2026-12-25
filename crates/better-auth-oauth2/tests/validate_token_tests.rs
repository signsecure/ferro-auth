//! Complete port of `packages/core/src/oauth2/validate-token.test.ts`
//! running against a real local `axum` JWKS HTTP server.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_oauth2::error::{JoseError, OAuth2Error};
use better_auth_oauth2::jws::{
    Jwk, Jwks, JwtHeader, JwtVerifyOptions, RawJwks, SigningKeyMaterial, generate_jwk_keypair,
    sign_jws, verify_jws_with_jwk, verify_jws_with_jwks, verify_jws_with_raw_jwks,
    verify_jwt_claims,
};
use better_auth_oauth2::validate_authorization_code::{ValidateTokenOptions, validate_token};
use better_auth_oauth2::verify::{
    AccessTokenJwtVerifyOptions, JwksSource, VerifyJwsAccessTokenOptions, clear_jwks_cache,
    verify_jws_access_token,
};
use chrono::Utc;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;

fn rsa_pair_1() -> &'static (Jwk, Jwk) {
    static PAIR: OnceLock<(Jwk, Jwk)> = OnceLock::new();
    PAIR.get_or_init(|| generate_jwk_keypair("RS256").unwrap())
}

fn rsa_pair_2() -> &'static (Jwk, Jwk) {
    static PAIR: OnceLock<(Jwk, Jwk)> = OnceLock::new();
    PAIR.get_or_init(|| generate_jwk_keypair("RS256").unwrap())
}

fn make_token(priv_jwk: &Jwk, alg: &str, kid: &str, extra: Map<String, Value>) -> String {
    let now = Utc::now().timestamp();
    let mut payload = Map::new();
    payload.insert("sub".into(), json!("user-123"));
    payload.insert("email".into(), json!("test@example.com"));
    payload.insert("iss".into(), json!("https://example.com"));
    payload.insert("aud".into(), json!("test-client"));
    payload.insert("iat".into(), json!(now));
    payload.insert("exp".into(), json!(now + 3600));
    for (k, v) in extra {
        payload.insert(k, v);
    }
    sign_jws(
        &JwtHeader {
            alg: Some(alg.to_string()),
            kid: Some(kid.to_string()),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(priv_jwk),
    )
    .unwrap()
}

async fn spawn_jwks_server(keys: Vec<Jwk>) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let body = json!({ "keys": keys });
    let app = Router::new().route(
        "/.well-known/jwks",
        get(move || {
            let h = Arc::clone(&h);
            let b = body.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::Json(b)
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/.well-known/jwks"), hits)
}

#[tokio::test]
async fn verifies_rs256_es256_eddsa_and_multiple_keys() {
    clear_jwks_cache();

    // RS256
    let (priv1, mut pub1) = rsa_pair_1().clone();
    pub1.kid = Some("rsa-1".into());
    pub1.alg = Some("RS256".into());
    let token = make_token(&priv1, "RS256", "rsa-1", Map::new());
    let (ep, _) = spawn_jwks_server(vec![pub1.clone()]).await;
    let res = validate_token(&token, &ep, None).await.unwrap();
    assert_eq!(res.payload["sub"], "user-123");
    assert_eq!(res.payload["email"], "test@example.com");

    // ES256
    let (priv_ec, mut pub_ec) = generate_jwk_keypair("ES256").unwrap();
    pub_ec.kid = Some("ec-1".into());
    pub_ec.alg = Some("ES256".into());
    let token = make_token(&priv_ec, "ES256", "ec-1", Map::new());
    let (ep, _) = spawn_jwks_server(vec![pub_ec.clone()]).await;
    let res = validate_token(&token, &ep, None).await.unwrap();
    assert_eq!(res.payload["sub"], "user-123");

    // EdDSA (Ed25519)
    let (priv_ed, mut pub_ed) = generate_jwk_keypair("EdDSA").unwrap();
    pub_ed.kid = Some("ed-1".into());
    pub_ed.alg = Some("EdDSA".into());
    let token = make_token(&priv_ed, "EdDSA", "ed-1", Map::new());
    let (ep, _) = spawn_jwks_server(vec![pub_ed]).await;
    let res = validate_token(&token, &ep, None).await.unwrap();
    assert_eq!(res.payload["sub"], "user-123");

    // Multiple keys
    let (priv2, mut pub2) = rsa_pair_2().clone();
    pub2.kid = Some("rsa-2".into());
    pub2.alg = Some("RS256".into());
    let token = make_token(&priv2, "RS256", "rsa-2", Map::new());
    let (ep, _) = spawn_jwks_server(vec![pub1, pub2, pub_ec]).await;
    let res = validate_token(&token, &ep, None).await.unwrap();
    assert_eq!(res.payload["sub"], "user-123");
}

#[tokio::test]
async fn rejects_kid_mismatch_empty_keys_http_500_and_redirects() {
    let (priv1, mut pub1) = rsa_pair_1().clone();
    pub1.kid = Some("different-kid".into());
    pub1.alg = Some("RS256".into());
    let token = make_token(&priv1, "RS256", "original-kid", Map::new());

    // kid mismatch
    let (ep, _) = spawn_jwks_server(vec![pub1]).await;
    assert!(validate_token(&token, &ep, None).await.is_err());

    // empty keys
    let (ep, _) = spawn_jwks_server(vec![]).await;
    assert!(validate_token(&token, &ep, None).await.is_err());

    // HTTP 500
    let app500 = Router::new().route(
        "/jwks",
        get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app500).await.unwrap();
    });
    assert!(
        validate_token(&token, &format!("http://{addr}/jwks"), None)
            .await
            .is_err()
    );

    // Redirecting JWKS endpoint
    let app302 = Router::new().route(
        "/jwks",
        get(|| async {
            (
                StatusCode::FOUND,
                [(
                    header::LOCATION,
                    HeaderValue::from_static("http://169.254.169.254/"),
                )],
                "",
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app302).await.unwrap();
    });
    let err = validate_token(&token, &format!("http://{addr}/jwks"), None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("refuse redirects to prevent SSRF"));
}

#[tokio::test]
async fn audience_issuer_and_verification_policy_and_shared_cache() {
    let (priv1, mut pub1) = rsa_pair_1().clone();
    pub1.kid = Some("k1".into());
    pub1.alg = Some("RS256".into());
    let token = make_token(&priv1, "RS256", "k1", Map::new());
    let (ep, hits) = spawn_jwks_server(vec![pub1.clone()]).await;

    // Matching audience & issuer
    let res = validate_token(
        &token,
        &ep,
        Some(ValidateTokenOptions {
            audience: Some(vec!["test-client".into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.payload["aud"], "test-client");

    assert!(
        validate_token(
            &token,
            &ep,
            Some(ValidateTokenOptions {
                audience: Some(vec!["wrong-client".into()]),
                ..Default::default()
            }),
        )
        .await
        .is_err()
    );

    let res = validate_token(
        &token,
        &ep,
        Some(ValidateTokenOptions {
            issuer: Some(vec!["https://example.com".into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.payload["iss"], "https://example.com");

    assert!(
        validate_token(
            &token,
            &ep,
            Some(ValidateTokenOptions {
                issuer: Some(vec!["https://wrong-issuer.com".into()]),
                ..Default::default()
            }),
        )
        .await
        .is_err()
    );

    let res = validate_token(
        &token,
        &ep,
        Some(ValidateTokenOptions {
            audience: Some(vec!["test-client".into()]),
            issuer: Some(vec!["https://example.com".into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.payload["aud"], "test-client");
    assert_eq!(res.payload["iss"], "https://example.com");

    // Shared signing key cache with verify_jws_access_token
    verify_jws_access_token(
        &token,
        VerifyJwsAccessTokenOptions {
            jwks_source: JwksSource::Url(ep.clone()),
            jwks_cache_key: None,
            verify_options: AccessTokenJwtVerifyOptions::new(
                vec!["https://example.com".into()],
                vec!["test-client".into()],
            ),
            cache: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Rejects encrypted (5-part JWE) tokens before fetching keys
    let (ep_jwe, hits_jwe) = spawn_jwks_server(vec![]).await;
    let fake_jwe = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..iv.ciphertext.tag";
    let err = validate_token(fake_jwe, &ep_jwe, None).await.unwrap_err();
    assert_eq!(err.jose_code(), Some("ERR_JWS_INVALID"));
    assert_eq!(hits_jwe.load(Ordering::SeqCst), 0);

    // Clock skew only allowed when requested
    let now = Utc::now().timestamp();
    let mut extra = Map::new();
    extra.insert("nbf".into(), json!(now + 5));
    let nbf_token = make_token(&priv1, "RS256", "k1", extra);
    let res = validate_token(
        &nbf_token,
        &ep,
        Some(ValidateTokenOptions {
            clock_tolerance: Some(30),
            current_time_seconds: Some(now),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.payload["sub"], "user-123");

    let err = validate_token(
        &nbf_token,
        &ep,
        Some(ValidateTokenOptions {
            current_time_seconds: Some(now),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::Jose(JoseError::JwtClaimValidationFailed { ref claim, .. }) if claim == "nbf"
    ));

    // Algorithm allowlist
    let (priv_ec, mut pub_ec) = generate_jwk_keypair("ES256").unwrap();
    pub_ec.kid = Some("ec-alg".into());
    pub_ec.alg = Some("ES256".into());
    let ec_token = make_token(&priv_ec, "ES256", "ec-alg", Map::new());
    let (ep_ec, _) = spawn_jwks_server(vec![pub_ec]).await;
    let err = validate_token(
        &ec_token,
        &ep_ec,
        Some(ValidateTokenOptions {
            algorithms: Some(vec!["RS256".into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.jose_code(), Some("ERR_JOSE_ALG_NOT_ALLOWED"));

    // Missing required claim
    let mut payload_no_exp = Map::new();
    payload_no_exp.insert("sub".into(), json!("user-123"));
    let no_exp_token = sign_jws(
        &JwtHeader {
            alg: Some("RS256".into()),
            kid: Some("k1".into()),
            ..Default::default()
        },
        &payload_no_exp,
        SigningKeyMaterial::Jwk(&priv1),
    )
    .unwrap();
    let err = validate_token(
        &no_exp_token,
        &ep,
        Some(ValidateTokenOptions {
            required_claims: Some(vec!["exp".into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::Jose(JoseError::JwtClaimValidationFailed { ref claim, .. }) if claim == "exp"
    ));
}

#[test]
fn jws_security_regressions_crit_rsa_bits_hmac_jwks_skip_bad_jwk_key_ops_iat_overflow() {
    let (priv_ec, pub_ec) = generate_jwk_keypair("ES256").unwrap();

    // M1: Reject JWS carrying `crit` header parameter (RFC 7515 §4.1.11)
    let mut crit_hdr = JwtHeader {
        alg: Some("ES256".into()),
        ..Default::default()
    };
    crit_hdr.extra.insert("crit".into(), json!(["exp"]));
    let mut payload = Map::new();
    payload.insert("sub".into(), json!("u1"));
    let crit_tok = sign_jws(&crit_hdr, &payload, SigningKeyMaterial::Jwk(&priv_ec)).unwrap();
    assert_eq!(
        verify_jws_with_jwk(&crit_tok, &pub_ec, &JwtVerifyOptions::default())
            .unwrap_err()
            .jose_code(),
        Some("ERR_JOSE_NOT_SUPPORTED")
    );
    assert_eq!(
        verify_jws_with_jwks(
            &crit_tok,
            &Jwks {
                keys: vec![pub_ec.clone()]
            },
            &JwtVerifyOptions::default()
        )
        .unwrap_err()
        .jose_code(),
        Some("ERR_JOSE_NOT_SUPPORTED")
    );

    // M4: Reject weak RSA (< 2048 bits) on BOTH signing and verification
    let small_rsa = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let weak_n = URL_SAFE_NO_PAD.encode(small_rsa.n().to_bytes_be());
    let weak_e = URL_SAFE_NO_PAD.encode(small_rsa.e().to_bytes_be());
    let weak_d = URL_SAFE_NO_PAD.encode(small_rsa.d().to_bytes_be());
    let weak_p = URL_SAFE_NO_PAD.encode(small_rsa.primes()[0].to_bytes_be());
    let weak_q = URL_SAFE_NO_PAD.encode(small_rsa.primes()[1].to_bytes_be());
    let weak_priv = Jwk {
        kty: "RSA".into(),
        n: Some(weak_n.clone()),
        e: Some(weak_e.clone()),
        d: Some(weak_d),
        p: Some(weak_p),
        q: Some(weak_q),
        ..Default::default()
    };
    let weak_pub = Jwk {
        kty: "RSA".into(),
        n: Some(weak_n),
        e: Some(weak_e),
        ..Default::default()
    };
    assert!(
        sign_jws(
            &JwtHeader {
                alg: Some("RS256".into()),
                ..Default::default()
            },
            &payload,
            SigningKeyMaterial::Jwk(&weak_priv),
        )
        .unwrap_err()
        .to_string()
        .contains("at least 2048 bits")
    );
    // Forge a syntactically valid 3-part JWS with RS256 and attempt verification against weak RSA-1024 pub key
    let fake_rs256 = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"sub":"u1"}"#),
        URL_SAFE_NO_PAD.encode([0u8; 128])
    );
    assert!(
        verify_jws_with_jwk(&fake_rs256, &weak_pub, &JwtVerifyOptions::default())
            .unwrap_err()
            .to_string()
            .contains("at least 2048 bits")
    );

    // M5: Reject HMAC (HS256/384/512) and kty: "oct" on JWKS verification paths
    let oct_jwk = Jwk {
        kty: "oct".into(),
        alg: Some("HS256".into()),
        kid: Some("sym-1".into()),
        k: Some(URL_SAFE_NO_PAD.encode(b"super-secret-hmac-key-0123456789")),
        ..Default::default()
    };
    let hs_tok = sign_jws(
        &JwtHeader {
            alg: Some("HS256".into()),
            kid: Some("sym-1".into()),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(&oct_jwk),
    )
    .unwrap();
    let err = verify_jws_with_jwks(
        &hs_tok,
        &Jwks {
            keys: vec![oct_jwk.clone()],
        },
        &JwtVerifyOptions {
            algorithms: Some(vec!["HS256".into()]),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.jose_code(), Some("ERR_JOSE_ALG_NOT_ALLOWED"));

    // M6: Skip individual JSON objects with missing/unparsable kty in JWKS; fail on non-object / non-array
    let good_tok = sign_jws(
        &JwtHeader {
            alg: Some("ES256".into()),
            kid: Some("good-ec".into()),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(&priv_ec),
    )
    .unwrap();
    let mut pub_ec_kid = pub_ec.clone();
    pub_ec_kid.kid = Some("good-ec".into());
    let mixed_raw = RawJwks(json!({
        "keys": [
            { "foo": "bar" },
            { "kty": 123 },
            { "kty": "" },
            pub_ec_kid,
        ]
    }));
    let verified =
        verify_jws_with_raw_jwks(&good_tok, &mixed_raw, &JwtVerifyOptions::default()).unwrap();
    assert_eq!(verified.payload["sub"], "u1");

    // Non-object entry still fails with ERR_JWKS_INVALID
    let bad_entry = RawJwks(json!({ "keys": [null, 42] }));
    assert_eq!(
        verify_jws_with_raw_jwks(&good_tok, &bad_entry, &JwtVerifyOptions::default())
            .unwrap_err()
            .jose_code(),
        Some("ERR_JWKS_INVALID")
    );
    // Non-array keys still fails with ERR_JWKS_INVALID
    let bad_keys = RawJwks(json!({ "keys": {} }));
    assert_eq!(
        verify_jws_with_raw_jwks(&good_tok, &bad_keys, &JwtVerifyOptions::default())
            .unwrap_err()
            .jose_code(),
        Some("ERR_JWKS_INVALID")
    );

    // LOW: key_ops compatibility check
    let mut sign_only = pub_ec.clone();
    sign_only.extra.insert("key_ops".into(), json!(["sign"]));
    let tok_no_kid = sign_jws(
        &JwtHeader {
            alg: Some("ES256".into()),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(&priv_ec),
    )
    .unwrap();
    assert!(verify_jws_with_jwk(&tok_no_kid, &sign_only, &JwtVerifyOptions::default()).is_err());
    let mut verify_ok = pub_ec.clone();
    verify_ok.extra.insert("key_ops".into(), json!(["verify"]));
    assert!(verify_jws_with_jwk(&tok_no_kid, &verify_ok, &JwtVerifyOptions::default()).is_ok());

    // LOW: Validate `iat` type even when `max_token_age` is unset
    let mut bad_iat = Map::new();
    bad_iat.insert("iat".into(), json!("not-a-number"));
    assert!(matches!(
        verify_jwt_claims(None, &bad_iat, &JwtVerifyOptions::default()).unwrap_err(),
        OAuth2Error::Jose(JoseError::JwtClaimValidationFailed { ref claim, .. }) if claim == "iat"
    ));

    // H1: Extreme exp/nbf/iat values and clock_tolerance overflow rejected without panicking
    let mut extreme_exp = Map::new();
    extreme_exp.insert("exp".into(), json!(i64::MIN));
    assert!(verify_jwt_claims(None, &extreme_exp, &JwtVerifyOptions::default()).is_err());

    let mut extreme_nbf = Map::new();
    extreme_nbf.insert("nbf".into(), json!(i64::MAX));
    assert!(
        verify_jwt_claims(
            None,
            &extreme_nbf,
            &JwtVerifyOptions {
                clock_tolerance: Some(i64::MAX),
                current_time_seconds: Some(1_700_000_000),
                ..Default::default()
            }
        )
        .is_err()
    );

    let mut extreme_iat = Map::new();
    extreme_iat.insert("iat".into(), json!(i64::MIN));
    assert!(
        verify_jwt_claims(
            None,
            &extreme_iat,
            &JwtVerifyOptions {
                max_token_age: Some(better_auth_oauth2::jws::MaxTokenAge::Seconds(60)),
                current_time_seconds: Some(1_700_000_000),
                ..Default::default()
            }
        )
        .is_err()
    );

    // LOW: Jwk Debug redacts private components
    let priv_debug = format!("{priv_ec:?}");
    assert!(!priv_debug.contains(priv_ec.d.as_deref().unwrap()));
    assert!(priv_debug.contains("[REDACTED]"));

    // ES512 (P-521) keygen, signing, and verification round-trip
    let (priv_521, pub_521) = generate_jwk_keypair("ES512").unwrap();
    let es512_token = sign_jws(
        &JwtHeader {
            alg: Some("ES512".to_string()),
            ..Default::default()
        },
        json!({ "sub": "p521-user", "exp": 2_000_000_000 })
            .as_object()
            .unwrap(),
        SigningKeyMaterial::Jwk(&priv_521),
    )
    .unwrap();
    let verified_521 = verify_jws_with_jwk(
        &es512_token,
        &pub_521,
        &JwtVerifyOptions {
            algorithms: Some(vec!["ES512".to_string()]),
            current_time_seconds: Some(1_900_000_000),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(verified_521.payload["sub"], "p521-user");
    assert!(
        better_auth_oauth2::client_assertion::PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.contains(&"ES512")
    );
    // Mismatched P-256 key with ES512 algorithm is rejected at signing time
    assert!(
        sign_jws(
            &JwtHeader {
                alg: Some("ES512".to_string()),
                ..Default::default()
            },
            json!({ "sub": "mismatch" }).as_object().unwrap(),
            SigningKeyMaterial::Jwk(&priv_ec),
        )
        .is_err()
    );

    // M1: unsupported `crit` returns terminal JoseNotSupported (NOT JwsInvalid, so never treated as opaque)
    let crit_header = JwtHeader {
        alg: Some("ES256".to_string()),
        extra: {
            let mut m = std::collections::BTreeMap::new();
            m.insert("crit".to_string(), json!(["exp"]));
            m
        },
        ..Default::default()
    };
    let crit_token = sign_jws(
        &crit_header,
        json!({ "sub": "user", "exp": 2_000_000_000 })
            .as_object()
            .unwrap(),
        SigningKeyMaterial::Jwk(&priv_ec),
    )
    .unwrap();
    let crit_err =
        verify_jws_with_jwk(&crit_token, &pub_ec, &JwtVerifyOptions::default()).unwrap_err();
    assert_eq!(crit_err.jose_code(), Some("ERR_JOSE_NOT_SUPPORTED"));

    // LOW: OAuth2Tokens Debug redacts secrets
    let tokens_dbg = format!(
        "{:?}",
        better_auth_oauth2::OAuth2Tokens {
            access_token: Some("super-secret-at".to_string()),
            refresh_token: Some("super-secret-rt".to_string()),
            id_token: Some("super-secret-id".to_string()),
            ..Default::default()
        }
    );
    assert!(!tokens_dbg.contains("super-secret-at"));
    assert!(!tokens_dbg.contains("super-secret-rt"));
    assert!(!tokens_dbg.contains("super-secret-id"));
    assert!(tokens_dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn dpop_to_public_strips_sign_only_key_ops_so_proof_verifies() {
    let (mut priv_with_sign_op, _) = generate_jwk_keypair("ES256").unwrap();
    priv_with_sign_op
        .extra
        .insert("key_ops".to_string(), json!(["sign"]));
    let derived_pub = priv_with_sign_op.to_public();
    assert!(!derived_pub.extra.contains_key("key_ops"));

    let dpop_jwt =
        better_auth_oauth2::dpop::sign_dpop_proof(&better_auth_oauth2::dpop::SignDpopProofParams {
            alg: "ES256".to_string(),
            private_jwk: priv_with_sign_op,
            public_jwk: None,
            htm: "GET".to_string(),
            htu: "https://api.example.com/resource".to_string(),
            access_token: None,
            nonce: None,
            jti: None,
            iat: None,
        })
        .unwrap();
    let verified_dpop = better_auth_oauth2::dpop::verify_dpop_proof(
        better_auth_oauth2::dpop::VerifyDpopProofOptions {
            proof_jwt: dpop_jwt,
            method: "GET".to_string(),
            url: "https://api.example.com/resource".to_string(),
            access_token: None,
            expected_jkt: None,
            require_ath: false,
            now_seconds: None,
            proof_max_age_seconds: None,
            signing_algorithms: None,
            replay_store: None,
        },
    )
    .await
    .unwrap();
    assert!(!verified_dpop.jkt.is_empty());
}
