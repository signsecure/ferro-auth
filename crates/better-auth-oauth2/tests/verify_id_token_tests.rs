//! Complete port of `packages/core/src/oauth2/verify-id-token.test.ts`.

use std::sync::{Arc, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_oauth2::error::{JoseError, OAuth2Error};
use better_auth_oauth2::jws::{
    Jwk, Jwks, JwtHeader, MaxTokenAge, SigningKeyMaterial, generate_jwk_keypair, sign_jws,
};
use better_auth_oauth2::oauth_provider::{
    IdTokenJwksConfig, JwksResolver, NonceComparison, OAuthIdTokenConfig, ProviderOptions,
};
use better_auth_oauth2::verify_id_token::{
    ProviderIdTokenDescriptor, supports_id_token_sign_in, verify_id_token, verify_provider_id_token,
};
use chrono::Utc;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const ISSUER: &str = "https://issuer.test";
const AUDIENCE: &str = "client-123";

fn keyset_pair() -> &'static (Jwk, Jwk) {
    static PAIR: OnceLock<(Jwk, Jwk)> = OnceLock::new();
    PAIR.get_or_init(|| {
        let (priv_k, mut pub_k) = generate_jwk_keypair("RS256").unwrap();
        pub_k.kid = Some("test-key".to_string());
        pub_k.alg = Some("RS256".to_string());
        pub_k.use_ = Some("sig".to_string());
        (priv_k, pub_k)
    })
}

fn attacker_priv() -> &'static Jwk {
    static KEY: OnceLock<Jwk> = OnceLock::new();
    KEY.get_or_init(|| generate_jwk_keypair("RS256").unwrap().0)
}

fn local_jwks() -> JwksResolver {
    JwksResolver::Local(Jwks {
        keys: vec![keyset_pair().1.clone()],
    })
}

fn sign_id_token(claims: Map<String, Value>, kid: Option<&str>, priv_key: &Jwk) -> String {
    let now = Utc::now().timestamp();
    let mut payload = Map::new();
    payload.insert("iss".into(), json!(ISSUER));
    payload.insert("aud".into(), json!(AUDIENCE));
    payload.insert("iat".into(), json!(now));
    payload.insert("exp".into(), json!(now + 3600));
    for (k, v) in claims {
        payload.insert(k, v);
    }
    sign_jws(
        &JwtHeader {
            alg: Some("RS256".to_string()),
            kid: kid.map(ToString::to_string),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(priv_key),
    )
    .unwrap()
}

fn provider_with(
    id_token: Option<OAuthIdTokenConfig>,
    options: ProviderOptions,
) -> ProviderIdTokenDescriptor {
    ProviderIdTokenDescriptor {
        id: "test-provider".to_string(),
        id_token,
        options,
    }
}

fn default_jwks_config() -> IdTokenJwksConfig {
    IdTokenJwksConfig {
        jwks: local_jwks(),
        issuer: Some(vec![ISSUER.to_string()]),
        audience: vec![AUDIENCE.to_string()],
        algorithms: None,
        max_token_age: None,
        nonce_comparison: NonceComparison::Exact,
        allow_opaque_token: false,
        verify_claims: None,
    }
}

#[tokio::test]
async fn accepts_valid_signed_token_with_and_without_kid() {
    let mut claims = Map::new();
    claims.insert("sub".into(), json!("u1"));
    claims.insert("nonce".into(), json!("n1"));
    let token = sign_id_token(claims, Some("test-key"), &keyset_pair().0);
    let provider = provider_with(
        Some(OAuthIdTokenConfig::Jwks(default_jwks_config())),
        ProviderOptions::default(),
    );
    assert!(verify_provider_id_token(&provider, &token, Some("n1")).await);

    // Without kid header
    let mut claims = Map::new();
    claims.insert("sub".into(), json!("u1"));
    let kidless = sign_id_token(claims, None, &keyset_pair().0);
    assert!(verify_provider_id_token(&provider, &kidless, None).await);
}

#[tokio::test]
async fn rejects_forged_key_alg_none_missing_exp_or_iat_wrong_iss_or_aud() {
    let provider = provider_with(
        Some(OAuthIdTokenConfig::Jwks(default_jwks_config())),
        ProviderOptions::default(),
    );

    // Forged key
    let mut claims = Map::new();
    claims.insert("sub".into(), json!("victim"));
    let forged = sign_id_token(claims, Some("test-key"), attacker_priv());
    assert!(!verify_provider_id_token(&provider, &forged, None).await);

    // Unsigned alg:none
    let seg = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
    let none = format!(
        "{}.{}.",
        seg(json!({ "alg": "none", "kid": "test-key" })),
        seg(json!({ "sub": "victim", "iss": ISSUER, "aud": AUDIENCE }))
    );
    assert!(!verify_provider_id_token(&provider, &none, None).await);

    // Missing exp or iat
    let now = Utc::now().timestamp();
    let mut no_exp = Map::new();
    no_exp.insert("sub".into(), json!("u1"));
    no_exp.insert("iss".into(), json!(ISSUER));
    no_exp.insert("aud".into(), json!(AUDIENCE));
    no_exp.insert("iat".into(), json!(now));
    let tok_no_exp = sign_jws(
        &JwtHeader {
            alg: Some("RS256".into()),
            kid: Some("test-key".into()),
            ..Default::default()
        },
        &no_exp,
        SigningKeyMaterial::Jwk(&keyset_pair().0),
    )
    .unwrap();
    assert!(!verify_provider_id_token(&provider, &tok_no_exp, None).await);

    let mut no_iat = Map::new();
    no_iat.insert("sub".into(), json!("u1"));
    no_iat.insert("iss".into(), json!(ISSUER));
    no_iat.insert("aud".into(), json!(AUDIENCE));
    no_iat.insert("exp".into(), json!(now + 3600));
    let tok_no_iat = sign_jws(
        &JwtHeader {
            alg: Some("RS256".into()),
            kid: Some("test-key".into()),
            ..Default::default()
        },
        &no_iat,
        SigningKeyMaterial::Jwk(&keyset_pair().0),
    )
    .unwrap();
    assert!(!verify_provider_id_token(&provider, &tok_no_iat, None).await);

    // Wrong issuer or audience
    let mut claims = Map::new();
    claims.insert("sub".into(), json!("u1"));
    let tok = sign_id_token(claims, Some("test-key"), &keyset_pair().0);

    let mut bad_iss = default_jwks_config();
    bad_iss.issuer = Some(vec!["https://evil.test".to_string()]);
    assert!(
        !verify_provider_id_token(
            &provider_with(Some(OAuthIdTokenConfig::Jwks(bad_iss)), Default::default()),
            &tok,
            None
        )
        .await
    );

    let mut bad_aud = default_jwks_config();
    bad_aud.audience = vec!["other-client".to_string()];
    assert!(
        !verify_provider_id_token(
            &provider_with(Some(OAuthIdTokenConfig::Jwks(bad_aud)), Default::default()),
            &tok,
            None
        )
        .await
    );
}

#[tokio::test]
async fn enforces_nonce_exact_and_exact_or_sha256_and_verify_claims() {
    let raw = "raw-nonce";
    let mut c1 = Map::new();
    c1.insert("sub".into(), json!("u1"));
    c1.insert("nonce".into(), json!(raw));
    let t1 = sign_id_token(c1, Some("test-key"), &keyset_pair().0);

    let exact_provider = provider_with(
        Some(OAuthIdTokenConfig::Jwks(default_jwks_config())),
        Default::default(),
    );
    assert!(verify_provider_id_token(&exact_provider, &t1, Some(raw)).await);
    assert!(!verify_provider_id_token(&exact_provider, &t1, Some("mismatch")).await);

    let hashed_nonce = hex::encode(Sha256::digest(raw.as_bytes()));
    let mut c2 = Map::new();
    c2.insert("sub".into(), json!("u1"));
    c2.insert("nonce".into(), json!(hashed_nonce));
    let t2 = sign_id_token(c2, Some("test-key"), &keyset_pair().0);

    let mut hashed_cfg = default_jwks_config();
    hashed_cfg.nonce_comparison = NonceComparison::ExactOrSha256;
    let hashed_provider = provider_with(
        Some(OAuthIdTokenConfig::Jwks(hashed_cfg)),
        Default::default(),
    );
    assert!(verify_provider_id_token(&hashed_provider, &t2, Some(raw)).await);

    // Custom verify_claims check (e.g. Google `hd`)
    let mut hd_cfg = default_jwks_config();
    hd_cfg.verify_claims = Some(Arc::new(|claims| {
        claims.get("hd").and_then(Value::as_str) == Some("acme.com")
    }));
    let hd_provider = provider_with(Some(OAuthIdTokenConfig::Jwks(hd_cfg)), Default::default());
    assert!(!verify_provider_id_token(&hd_provider, &t1, None).await);

    let mut c_hd = Map::new();
    c_hd.insert("sub".into(), json!("u1"));
    c_hd.insert("hd".into(), json!("acme.com"));
    let t_hd = sign_id_token(c_hd, Some("test-key"), &keyset_pair().0);
    assert!(verify_provider_id_token(&hd_provider, &t_hd, None).await);

    // Nonce mismatch and custom verify_claims rejection return JwtClaimValidationFailed (not InvalidConfig)
    let nonce_err = verify_id_token(&t1, &default_jwks_config(), Some("mismatch"))
        .await
        .unwrap_err();
    assert!(matches!(
        nonce_err,
        OAuth2Error::Jose(JoseError::JwtClaimValidationFailed { ref claim, .. }) if claim == "nonce"
    ));

    let mut reject_claims_cfg = default_jwks_config();
    reject_claims_cfg.verify_claims = Some(Arc::new(|_| false));
    let claims_err = verify_id_token(&t1, &reject_claims_cfg, None)
        .await
        .unwrap_err();
    assert!(matches!(
        claims_err,
        OAuth2Error::Jose(JoseError::JwtClaimValidationFailed { ref claim, .. }) if claim == "claims"
    ));
}

#[tokio::test]
async fn fail_closed_overrides_disable_flag_opaque_tokens_and_empty_audience() {
    let mut c = Map::new();
    c.insert("sub".into(), json!("u1"));
    let tok = sign_id_token(c, Some("test-key"), &keyset_pair().0);

    // Fail-closed when unconfigured
    let unconfigured = provider_with(None, Default::default());
    assert!(!supports_id_token_sign_in(&unconfigured));
    assert!(!verify_provider_id_token(&unconfigured, &tok, None).await);

    // Honors options.verify_id_token override
    let overridden = provider_with(
        None,
        ProviderOptions {
            verify_id_token: Some(Arc::new(|_, _| Box::pin(async { Ok(true) }))),
            ..Default::default()
        },
    );
    assert!(supports_id_token_sign_in(&overridden));
    assert!(verify_provider_id_token(&overridden, "anything", None).await);

    // Honors disable_id_token_sign_in even with valid config
    let disabled = provider_with(
        Some(OAuthIdTokenConfig::Jwks(default_jwks_config())),
        ProviderOptions {
            disable_id_token_sign_in: true,
            ..Default::default()
        },
    );
    assert!(!supports_id_token_sign_in(&disabled));
    assert!(!verify_provider_id_token(&disabled, &tok, None).await);

    // Fail-closed when custom verifiers fail
    let override_err = provider_with(
        None,
        ProviderOptions {
            verify_id_token: Some(Arc::new(|_, _| {
                Box::pin(async { Err(OAuth2Error::InvalidConfig("override boom".into())) })
            })),
            ..Default::default()
        },
    );
    assert!(!verify_provider_id_token(&override_err, "token", None).await);

    let remote_err = provider_with(
        Some(OAuthIdTokenConfig::CustomVerify(Arc::new(|_, _| {
            Box::pin(async { Err(OAuth2Error::InvalidConfig("remote boom".into())) })
        }))),
        Default::default(),
    );
    assert!(!verify_provider_id_token(&remote_err, "token", None).await);

    // Opaque token gating
    let opaque = "opaque-access-token";
    let mut allow_opaque = default_jwks_config();
    allow_opaque.allow_opaque_token = true;
    assert!(
        verify_provider_id_token(
            &provider_with(
                Some(OAuthIdTokenConfig::Jwks(allow_opaque)),
                Default::default()
            ),
            opaque,
            None
        )
        .await
    );
    assert!(
        !verify_provider_id_token(
            &provider_with(
                Some(OAuthIdTokenConfig::Jwks(default_jwks_config())),
                Default::default()
            ),
            opaque,
            None
        )
        .await
    );

    // Empty / missing audience rejected
    for empty_aud in [vec![], vec![String::new()]] {
        let mut cfg = default_jwks_config();
        cfg.audience = empty_aud;
        let p = provider_with(Some(OAuthIdTokenConfig::Jwks(cfg)), Default::default());
        assert!(!verify_provider_id_token(&p, &tok, None).await);
    }
}

#[tokio::test]
async fn clock_skew_30s_tolerance_on_nbf_iat_exp() {
    let cases = [
        ("nbf", 25i64, true),
        ("nbf", 35, false),
        ("iat", 25, true),
        ("iat", 35, false),
        ("exp", -25, true),
        ("exp", -35, false),
    ];

    for (claim, offset, valid) in cases {
        let now = Utc::now().timestamp();
        let mut payload = Map::new();
        payload.insert("sub".into(), json!("u1"));
        payload.insert("iss".into(), json!(ISSUER));
        payload.insert("aud".into(), json!(AUDIENCE));
        payload.insert("iat".into(), json!(now - 60));
        payload.insert("exp".into(), json!(now + 3600));
        payload.insert(claim.to_string(), json!(now + offset));

        let token = sign_jws(
            &JwtHeader {
                alg: Some("RS256".into()),
                kid: Some("test-key".into()),
                ..Default::default()
            },
            &payload,
            SigningKeyMaterial::Jwk(&keyset_pair().0),
        )
        .unwrap();

        let mut cfg = default_jwks_config();
        cfg.max_token_age = Some(MaxTokenAge::Duration("1h".to_string()));
        let provider = provider_with(Some(OAuthIdTokenConfig::Jwks(cfg)), Default::default());
        assert_eq!(
            verify_provider_id_token(&provider, &token, None).await,
            valid,
            "claim={claim} offset={offset}"
        );
    }
}
