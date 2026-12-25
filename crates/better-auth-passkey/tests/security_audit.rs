//! Security audit regression tests for `better-auth-passkey` (M4, L3, L4, L5, L6).

mod common;

use better_auth::test_utils::{cookie_setter, get_test_instance};
use better_auth_core::db::adapter::{CreateArgs, FindManyArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::types::BetterAuthOptions;
use better_auth_passkey::webauthn::{
    VerifyAuthenticationParams, VerifyRegistrationParams, encode_base64url,
    verify_authentication_response, verify_registration_response,
};
use better_auth_passkey::{PASSKEY_ERROR_CODES, PASSKEY_TABLE_NAME, PasskeyOptions, passkey};
use ciborium::value::Value as CborValue;
use common::{SoftwareAuthenticator, TestAlg};
use http::HeaderMap;
use rsa::RsaPrivateKey;
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "http://localhost:3000";
const RP_ID: &str = "localhost";
const CHALLENGE: &str = "test-challenge-security-audit";

fn cbor_encode(val: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(val, &mut buf).expect("cbor encode");
    buf
}

fn es256_cose_key() -> Vec<u8> {
    let mut rng = rand::rngs::OsRng;
    let sk = p256::ecdsa::SigningKey::random(&mut rng);
    let vk = *sk.verifying_key();
    let pt = vk.to_encoded_point(false);
    cbor_encode(&CborValue::Map(vec![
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
    ]))
}

fn build_auth_data(
    rp_id: &str,
    flags: u8,
    cred_id_raw: &[u8],
    cose_key: &[u8],
    trailing: &[u8],
) -> Vec<u8> {
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id_raw);
    auth_data.extend_from_slice(cose_key);
    auth_data.extend_from_slice(trailing);
    auth_data
}

fn build_reg_response(
    id: &str,
    raw_id: &str,
    cred_type: &str,
    client_data: Value,
    att_obj_cbor: CborValue,
) -> Value {
    let att_bytes = cbor_encode(&att_obj_cbor);
    json!({
        "id": id,
        "rawId": raw_id,
        "type": cred_type,
        "response": {
            "clientDataJSON": encode_base64url(client_data.to_string().as_bytes()),
            "attestationObject": encode_base64url(&att_bytes),
        }
    })
}

fn default_create_client_data(cross_origin: bool) -> Value {
    json!({
        "type": "webauthn.create",
        "challenge": CHALLENGE,
        "origin": ORIGIN,
        "crossOrigin": cross_origin,
    })
}

fn verify_reg(resp: &Value) -> Result<(), String> {
    let origins = vec![ORIGIN.to_owned()];
    verify_registration_response(VerifyRegistrationParams {
        response: resp,
        expected_challenge: CHALLENGE,
        expected_origins: &origins,
        expected_rp_id: RP_ID,
        require_user_verification: false,
        supported_algorithm_ids: None,
    })
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// M4: Reject missing `fmt`, `fmt == "none"` with non-empty `attStmt`, and
/// unverified/unknown attestation formats (`"packed"`, `"apple"`, `"totally-made-up"`).
#[test]
fn m4_rejects_unverified_and_malformed_attestation_formats() {
    let cred_raw = [0x11u8; 16];
    let cred_id = encode_base64url(&cred_raw);
    let auth_data = build_auth_data(RP_ID, 0x41, &cred_raw, &es256_cose_key(), &[]);

    // 1. Missing `fmt`
    let missing_fmt = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        CborValue::Map(vec![
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data.clone()),
            ),
        ]),
    );
    assert!(verify_reg(&missing_fmt).is_err(), "missing fmt must fail");

    // 2. `fmt: "none"` with non-empty `attStmt`
    let non_empty_none = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![(
                    CborValue::Text("sig".into()),
                    CborValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
                )]),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data.clone()),
            ),
        ]),
    );
    assert!(
        verify_reg(&non_empty_none).is_err(),
        "fmt=none with non-empty attStmt must fail"
    );

    // 3. Unverified / unknown attestation formats
    for fmt in ["packed", "apple", "totally-made-up"] {
        let resp = build_reg_response(
            &cred_id,
            &cred_id,
            "public-key",
            default_create_client_data(false),
            CborValue::Map(vec![
                (CborValue::Text("fmt".into()), CborValue::Text(fmt.into())),
                (
                    CborValue::Text("attStmt".into()),
                    CborValue::Map(vec![(
                        CborValue::Text("garbage".into()),
                        CborValue::Bytes(vec![1, 2, 3]),
                    )]),
                ),
                (
                    CborValue::Text("authData".into()),
                    CborValue::Bytes(auth_data.clone()),
                ),
            ]),
        );
        assert!(
            verify_reg(&resp).is_err(),
            "unverified fmt={fmt} must be rejected"
        );
    }

    // 4. Valid `fmt: "none"` with empty `attStmt` succeeds
    let valid = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
        ]),
    );
    assert!(verify_reg(&valid).is_ok());
}

/// L3: Tightened WebAuthn registration checks (`rawId`/`id`, `type`, credId length,
/// BS=1 with BE=0, trailing bytes in `authData`, RSA >= 2048 bits).
#[test]
fn l3_enforces_strict_webauthn_registration_validation() {
    let cred_raw = [0x22u8; 16];
    let cred_id = encode_base64url(&cred_raw);
    let cose = es256_cose_key();
    let valid_auth_data = build_auth_data(RP_ID, 0x41, &cred_raw, &cose, &[]);
    let valid_att = |ad: Vec<u8>| {
        CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            (CborValue::Text("authData".into()), CborValue::Bytes(ad)),
        ])
    };

    // 1. Mismatched rawId
    let bad_raw_id = build_reg_response(
        &cred_id,
        "different-raw-id",
        "public-key",
        default_create_client_data(false),
        valid_att(valid_auth_data.clone()),
    );
    assert!(verify_reg(&bad_raw_id).is_err());

    // 2. Wrong credential type
    let bad_type = build_reg_response(
        &cred_id,
        &cred_id,
        "password",
        default_create_client_data(false),
        valid_att(valid_auth_data.clone()),
    );
    assert!(verify_reg(&bad_type).is_err());

    // 3. Empty credential ID (0 bytes)
    let empty_cred_ad = build_auth_data(RP_ID, 0x41, &[], &cose, &[]);
    let empty_cred = build_reg_response(
        "",
        "",
        "public-key",
        default_create_client_data(false),
        valid_att(empty_cred_ad),
    );
    assert!(verify_reg(&empty_cred).is_err());

    // 4. Oversized credential ID (1024 bytes > 1023)
    let huge_cred_raw = vec![0x33u8; 1024];
    let huge_cred_id = encode_base64url(&huge_cred_raw);
    let huge_cred_ad = build_auth_data(RP_ID, 0x41, &huge_cred_raw, &cose, &[]);
    let huge_cred = build_reg_response(
        &huge_cred_id,
        &huge_cred_id,
        "public-key",
        default_create_client_data(false),
        valid_att(huge_cred_ad),
    );
    assert!(verify_reg(&huge_cred).is_err());

    // 5. BS=1 (0x10) without BE=1 (0x08)
    let bad_flags_ad = build_auth_data(RP_ID, 0x01 | 0x10 | 0x40, &cred_raw, &cose, &[]);
    let bad_flags = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        valid_att(bad_flags_ad),
    );
    assert!(verify_reg(&bad_flags).is_err());

    // 6. Trailing unparsed bytes after COSE key when ED=0
    let trailing_ad = build_auth_data(RP_ID, 0x41, &cred_raw, &cose, &[0xde, 0xad, 0xbe, 0xef]);
    let trailing_resp = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        valid_att(trailing_ad),
    );
    assert!(verify_reg(&trailing_resp).is_err());

    // 7. Weak 1024-bit RSA key (< 2048 bits) rejected
    let mut rng = rand::rngs::OsRng;
    let weak_rsa = RsaPrivateKey::new(&mut rng, 1024).expect("1024-bit rsa");
    let weak_pub = weak_rsa.to_public_key();
    let weak_cose = cbor_encode(&CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer((-257).into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Bytes(weak_pub.n().to_bytes_be()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(weak_pub.e().to_bytes_be()),
        ),
    ]));
    let weak_rsa_ad = build_auth_data(RP_ID, 0x41, &cred_raw, &weak_cose, &[]);
    let weak_rsa_resp = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        valid_att(weak_rsa_ad),
    );
    assert!(
        verify_reg(&weak_rsa_resp).is_err(),
        "1024-bit RSA key must be rejected"
    );
}

/// L4: Reject weak/small-order Ed25519 keys (identity point `[1, 0, ..., 0]`).
#[test]
fn l4_rejects_weak_ed25519_identity_point_public_key() {
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;

    let weak_ed_cose = cbor_encode(&CborValue::Map(vec![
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
            CborValue::Bytes(identity_point.to_vec()),
        ),
    ]));

    let cred_raw = [0x44u8; 16];
    let cred_id = encode_base64url(&cred_raw);
    let auth_data = build_auth_data(RP_ID, 0x41, &cred_raw, &weak_ed_cose, &[]);
    let reg_resp = build_reg_response(
        &cred_id,
        &cred_id,
        "public-key",
        default_create_client_data(false),
        CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
        ]),
    );
    assert!(
        verify_reg(&reg_resp).is_err(),
        "identity-point Ed25519 key must be rejected during registration"
    );

    // Also verify authentication rejects a pre-stored weak Ed25519 key
    let mut assert_ad = Vec::new();
    assert_ad.extend_from_slice(&Sha256::digest(RP_ID.as_bytes()));
    assert_ad.push(0x01);
    assert_ad.extend_from_slice(&1u32.to_be_bytes());
    let assert_client_data = json!({
        "type": "webauthn.get",
        "challenge": CHALLENGE,
        "origin": ORIGIN,
        "crossOrigin": false,
    });
    let auth_resp = json!({
        "id": cred_id,
        "rawId": cred_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": encode_base64url(assert_client_data.to_string().as_bytes()),
            "authenticatorData": encode_base64url(&assert_ad),
            "signature": encode_base64url(&[0u8; 64]),
        }
    });
    let origins = vec![ORIGIN.to_owned()];
    let res = verify_authentication_response(VerifyAuthenticationParams {
        response: &auth_resp,
        expected_challenge: CHALLENGE,
        expected_origins: &origins,
        expected_rp_id: RP_ID,
        credential_id: &cred_id,
        credential_public_key: &weak_ed_cose,
        credential_counter: 0,
        require_user_verification: false,
    });
    assert!(
        res.is_err(),
        "identity-point Ed25519 key must be rejected during authentication"
    );
}

/// L6: Reject `crossOrigin: true` in `clientDataJSON` for both registration and authentication.
#[test]
fn l6_rejects_cross_origin_true_in_client_data_json() {
    let auth = SoftwareAuthenticator::new(RP_ID, TestAlg::Es256);

    // Registration with crossOrigin: true
    let mut reg = auth.register(CHALLENGE, ORIGIN, true);
    let cross_create = default_create_client_data(true);
    reg["response"]["clientDataJSON"] =
        json!(encode_base64url(cross_create.to_string().as_bytes()));
    assert!(
        verify_reg(&reg).is_err(),
        "crossOrigin=true must be rejected on registration"
    );

    // Authentication with crossOrigin: true
    let valid_reg = auth.register(CHALLENGE, ORIGIN, true);
    let origins = vec![ORIGIN.to_owned()];
    let verified = verify_registration_response(VerifyRegistrationParams {
        response: &valid_reg,
        expected_challenge: CHALLENGE,
        expected_origins: &origins,
        expected_rp_id: RP_ID,
        require_user_verification: false,
        supported_algorithm_ids: None,
    })
    .unwrap();
    let pub_key = verified.registration_info.unwrap().credential.public_key;

    let mut assertion = auth.assert_with_counter(CHALLENGE, ORIGIN, true, 1);
    let cross_get = json!({
        "type": "webauthn.get",
        "challenge": CHALLENGE,
        "origin": ORIGIN,
        "crossOrigin": true,
    });
    assertion["response"]["clientDataJSON"] =
        json!(encode_base64url(cross_get.to_string().as_bytes()));
    let auth_res = verify_authentication_response(VerifyAuthenticationParams {
        response: &assertion,
        expected_challenge: CHALLENGE,
        expected_origins: &origins,
        expected_rp_id: RP_ID,
        credential_id: &auth.credential_id,
        credential_public_key: &pub_key,
        credential_counter: 0,
        require_user_verification: false,
    });
    assert!(
        auth_res.is_err(),
        "crossOrigin=true must be rejected on authentication"
    );
}

/// L5: Unique `credentialID` constraint rejects concurrent duplicate registrations,
/// and atomic guarded counter update prevents concurrent clone-detection bypass.
#[tokio::test]
async fn l5_unique_credential_id_and_atomic_guarded_counter_update() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions::default()));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    // 1. Concurrent duplicate registrations with TWO distinct challenges for the same credentialID
    let mut h1 = user.headers.clone();
    let mut h2 = user.headers.clone();
    let g1 = instance
        .get("/passkey/generate-register-options")
        .headers(&h1)
        .header("origin", ORIGIN)
        .await;
    cookie_setter(&mut h1, &g1);
    let ch1 = g1.json()["challenge"].as_str().unwrap().to_owned();

    let g2 = instance
        .get("/passkey/generate-register-options")
        .headers(&h2)
        .header("origin", ORIGIN)
        .await;
    cookie_setter(&mut h2, &g2);
    let ch2 = g2.json()["challenge"].as_str().unwrap().to_owned();

    let auth = SoftwareAuthenticator::new(RP_ID, TestAlg::Es256);
    let body1 = json!({ "response": auth.register(&ch1, ORIGIN, true) });
    let body2 = json!({ "response": auth.register(&ch2, ORIGIN, true) });

    let (r1, r2) = tokio::join!(
        instance
            .post("/passkey/verify-registration", body1)
            .headers(&h1)
            .header("origin", ORIGIN),
        instance
            .post("/passkey/verify-registration", body2)
            .headers(&h2)
            .header("origin", ORIGIN),
    );
    let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|&b| b).count();
    assert_eq!(ok_count, 1, "only one duplicate registration may succeed");
    let loser = if r1.is_ok() { r2 } else { r1 };
    assert_eq!(loser.status(), 400);
    assert_eq!(loser.code(), PASSKEY_ERROR_CODES.PREVIOUSLY_REGISTERED.code);

    let rows = instance
        .db()
        .await
        .find_many(FindManyArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("credentialID", auth.credential_id.as_str())],
        ))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);

    // Direct DB duplicate insert must also fail with unique constraint violation
    let mut dup_rec = DbRecord::new();
    dup_rec.insert("userId".to_owned(), DbValue::from(user.user_id()));
    dup_rec.insert(
        "credentialID".to_owned(),
        DbValue::from(auth.credential_id.clone()),
    );
    dup_rec.insert("publicKey".to_owned(), DbValue::from("AAAA"));
    dup_rec.insert("counter".to_owned(), DbValue::from(0i64));
    dup_rec.insert("deviceType".to_owned(), DbValue::from("singleDevice"));
    dup_rec.insert("backedUp".to_owned(), DbValue::from(false));
    let dup_err = instance
        .db()
        .await
        .create(CreateArgs::new(PASSKEY_TABLE_NAME, dup_rec))
        .await
        .unwrap_err();
    assert!(
        is_unique_violation(&dup_err),
        "expected unique violation on duplicate credentialID, got: {dup_err}"
    );

    // 2. Concurrent authentications with two distinct challenges and the SAME counter=5
    let mut b1 = HeaderMap::new();
    let mut b2 = HeaderMap::new();
    let ga1 = instance.get("/passkey/generate-authenticate-options").await;
    cookie_setter(&mut b1, &ga1);
    let ach1 = ga1.json()["challenge"].as_str().unwrap().to_owned();

    let ga2 = instance.get("/passkey/generate-authenticate-options").await;
    cookie_setter(&mut b2, &ga2);
    let ach2 = ga2.json()["challenge"].as_str().unwrap().to_owned();

    let a_body1 = json!({ "response": auth.assert_with_counter(&ach1, ORIGIN, true, 5) });
    let a_body2 = json!({ "response": auth.assert_with_counter(&ach2, ORIGIN, true, 5) });

    let (ar1, ar2) = tokio::join!(
        instance
            .post("/passkey/verify-authentication", a_body1)
            .headers(&b1)
            .header("origin", ORIGIN),
        instance
            .post("/passkey/verify-authentication", a_body2)
            .headers(&b2)
            .header("origin", ORIGIN),
    );
    let auth_ok_count = [ar1.is_ok(), ar2.is_ok()]
        .into_iter()
        .filter(|&b| b)
        .count();
    assert_eq!(
        auth_ok_count, 1,
        "only one concurrent authentication with counter=5 may succeed"
    );
    let auth_loser = if ar1.is_ok() { ar2 } else { ar1 };
    assert_eq!(auth_loser.status(), 400);
    assert_eq!(
        auth_loser.code(),
        PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED.code
    );
}
