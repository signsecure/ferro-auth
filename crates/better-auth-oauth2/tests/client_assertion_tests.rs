//! Complete port of `packages/core/src/oauth2/client-assertion.test.ts`.

use std::sync::OnceLock;

use better_auth_oauth2::client_assertion::{
    ClientAssertionContext, ClientAssertionGrantType, PrivateKeyJwtClientAssertionGetterOptions,
    SignPrivateKeyJwtParams, create_private_key_jwt_client_assertion_getter,
    sign_private_key_jwt_client_assertion,
};
use better_auth_oauth2::jws::{
    Jwk, Jwks, JwtVerifyOptions, decode_jwt_payload, decode_protected_header, generate_jwk_keypair,
    verify_jws_with_jwks,
};

const CLIENT_ID: &str = "test-client-id";
const TOKEN_ENDPOINT: &str = "https://idp.example.com/token";

fn rsa_pair() -> &'static (Jwk, Jwk) {
    static PAIR: OnceLock<(Jwk, Jwk)> = OnceLock::new();
    PAIR.get_or_init(|| generate_jwk_keypair("RS256").unwrap())
}

#[test]
fn signs_valid_jwt_with_rsa_jwk() {
    let (private_jwk, public_jwk) = rsa_pair();
    let assertion = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(private_jwk.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: Some("RS256".to_string()),
        expires_in: None,
    })
    .unwrap();

    let verified = verify_jws_with_jwks(
        &assertion,
        &Jwks {
            keys: vec![public_jwk.clone()],
        },
        &JwtVerifyOptions {
            algorithms: Some(vec!["RS256".to_string()]),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(verified.payload["iss"], CLIENT_ID);
    assert_eq!(verified.payload["sub"], CLIENT_ID);
    assert_eq!(verified.payload["aud"], TOKEN_ENDPOINT);
    assert!(verified.payload["jti"].is_string());
    let iat = verified.payload["iat"].as_i64().unwrap();
    let exp = verified.payload["exp"].as_i64().unwrap();
    assert_eq!(exp - iat, 120);
}

#[test]
fn signs_valid_jwt_with_eddsa_jwk() {
    let (private_jwk, public_jwk) = generate_jwk_keypair("EdDSA").unwrap();
    let assertion = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(private_jwk),
        private_key_pem: None,
        kid: None,
        algorithm: Some("EdDSA".to_string()),
        expires_in: None,
    })
    .unwrap();

    let verified = verify_jws_with_jwks(
        &assertion,
        &Jwks {
            keys: vec![public_jwk],
        },
        &JwtVerifyOptions {
            algorithms: Some(vec!["EdDSA".to_string()]),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(verified.payload["iss"], CLIENT_ID);
    assert_eq!(verified.payload["sub"], CLIENT_ID);
}

#[test]
fn includes_kid_in_jwt_header_when_provided() {
    let (private_jwk, _) = rsa_pair();
    let assertion = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(private_jwk.clone()),
        private_key_pem: None,
        kid: Some("my-key-id".to_string()),
        algorithm: Some("RS256".to_string()),
        expires_in: None,
    })
    .unwrap();

    let header = decode_protected_header(&assertion).unwrap();
    assert_eq!(header.kid.as_deref(), Some("my-key-id"));
    assert_eq!(header.alg.as_deref(), Some("RS256"));
}

#[test]
fn produces_unique_jti_on_each_call() {
    let (private_jwk, _) = rsa_pair();
    let params = SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(private_jwk.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: None,
        expires_in: None,
    };
    let a1 = sign_private_key_jwt_client_assertion(&params).unwrap();
    let a2 = sign_private_key_jwt_client_assertion(&params).unwrap();
    let p1 = decode_jwt_payload(&a1).unwrap();
    let p2 = decode_jwt_payload(&a2).unwrap();
    assert_ne!(p1["jti"], p2["jti"]);
}

#[test]
fn auto_extracts_kid_and_prefers_explicit_kid() {
    let (base_priv, _) = rsa_pair();
    let mut with_kid = base_priv.clone();
    with_kid.kid = Some("jwk-kid".to_string());

    let a1 = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(with_kid.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: None,
        expires_in: None,
    })
    .unwrap();
    assert_eq!(
        decode_protected_header(&a1).unwrap().kid.as_deref(),
        Some("jwk-kid")
    );

    let a2 = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(with_kid),
        private_key_pem: None,
        kid: Some("explicit-kid".to_string()),
        algorithm: None,
        expires_in: None,
    })
    .unwrap();
    assert_eq!(
        decode_protected_header(&a2).unwrap().kid.as_deref(),
        Some("explicit-kid")
    );
}

#[test]
fn auto_extracts_alg_from_jwk() {
    let (mut private_jwk, public_jwk) = generate_jwk_keypair("ES256").unwrap();
    private_jwk.alg = Some("ES256".to_string());

    let assertion = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(private_jwk),
        private_key_pem: None,
        kid: None,
        algorithm: None,
        expires_in: None,
    })
    .unwrap();

    assert_eq!(
        decode_protected_header(&assertion).unwrap().alg.as_deref(),
        Some("ES256")
    );
    let verified = verify_jws_with_jwks(
        &assertion,
        &Jwks {
            keys: vec![public_jwk],
        },
        &JwtVerifyOptions {
            algorithms: Some(vec!["ES256".to_string()]),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(verified.payload["iss"], CLIENT_ID);
}

#[test]
fn rejects_disallowed_or_conflicting_algorithms_and_missing_keys() {
    let (base_priv, _) = rsa_pair();

    let mut hs_jwk = base_priv.clone();
    hs_jwk.alg = Some("HS256".to_string());

    let err = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(hs_jwk.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: None,
        expires_in: None,
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Unsupported private_key_jwt signing algorithm: HS256")
    );

    let mut rs_jwk = base_priv.clone();
    rs_jwk.alg = Some("RS256".to_string());
    let err = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(rs_jwk),
        private_key_pem: None,
        kid: None,
        algorithm: Some("PS256".to_string()),
        expires_in: None,
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("JWK alg \"RS256\" does not match configured algorithm \"PS256\"")
    );

    let err = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(hs_jwk.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: Some("RS256".to_string()),
        expires_in: None,
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Unsupported private_key_jwt signing algorithm: HS256")
    );

    let err = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: Some(base_priv.clone()),
        private_key_pem: None,
        kid: None,
        algorithm: Some("HS256".to_string()),
        expires_in: None,
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Unsupported private_key_jwt signing algorithm: HS256")
    );

    let err =
        create_private_key_jwt_client_assertion_getter(PrivateKeyJwtClientAssertionGetterOptions {
            private_key_jwk: Some(hs_jwk),
            ..Default::default()
        })
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("Unsupported private_key_jwt signing algorithm: HS256")
    );

    let err =
        create_private_key_jwt_client_assertion_getter(PrivateKeyJwtClientAssertionGetterOptions {
            algorithm: Some("RS256".to_string()),
            ..Default::default()
        })
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("private_key_jwt requires either privateKeyJwk or privateKeyPem")
    );

    let err = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        private_key_jwk: None,
        private_key_pem: None,
        kid: None,
        algorithm: None,
        expires_in: None,
    })
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "private_key_jwt requires either privateKeyJwk or privateKeyPem"
    );
}

#[tokio::test]
async fn creates_private_key_jwt_client_assertion_getter() {
    let (private_jwk, public_jwk) = rsa_pair();
    let getter =
        create_private_key_jwt_client_assertion_getter(PrivateKeyJwtClientAssertionGetterOptions {
            private_key_jwk: Some(private_jwk.clone()),
            algorithm: Some("RS256".to_string()),
            ..Default::default()
        })
        .unwrap();

    let assertion = getter(ClientAssertionContext {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: TOKEN_ENDPOINT.to_string(),
        grant_type: ClientAssertionGrantType::AuthorizationCode,
    })
    .await
    .unwrap();

    let verified = verify_jws_with_jwks(
        &assertion,
        &Jwks {
            keys: vec![public_jwk.clone()],
        },
        &JwtVerifyOptions {
            algorithms: Some(vec!["RS256".to_string()]),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(verified.payload["iss"], CLIENT_ID);
    assert_eq!(verified.payload["sub"], CLIENT_ID);
    assert_eq!(verified.payload["aud"], TOKEN_ENDPOINT);
}
