//! Integration tests for `siwe` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/siwe/siwe.test.ts`
//! PLUS pure-Rust `k256` secp256k1 `ecrecover` & EIP-55 checksum verification tests!

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use better_auth::test_utils::{
    TestConfig, get_test_instance, get_test_instance_with, session_setter,
};
use better_auth_core::db::adapter::{CreateArgs, FindManyArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, DatabaseHooks, HookData, ModelHooks, OperationHooks,
    UserOptions, ValidateUserInfoMethod, ValidateUserInfoParams, ValidateUserInfoRejection,
};
use better_auth_plugins_web::common::{PluginSchemaOverrides, TableSchemaOverride};
use better_auth_plugins_web::siwe::{
    EnsLookupArgs, EnsLookupResult, SiwePluginOptions, SiweVerifyMessageArgs, eip191_hash,
    recover_eip191_address, siwe, to_checksum_address, verify_eip191_signature,
};
use chrono::{Duration, Utc};
use http::HeaderMap;
use k256::ecdsa::SigningKey;
use serde_json::json;
use sha3::{Digest, Keccak256};

const WALLET_ADDRESS: &str = "0x000000000000000000000000000000000000dEaD";
const DOMAIN: &str = "example.com";
const CHAIN_ID: i64 = 1;
const NONCE: &str = "A1b2C3d4E5f6G7h8J";

fn build_siwe_message(
    domain: &str,
    address: &str,
    chain_id: i64,
    nonce: &str,
    expiration_time: Option<&str>,
    not_before: Option<&str>,
) -> String {
    let mut msg = format!(
        "{domain} wants you to sign in with your Ethereum account:\n\
{address}\n\n\
Sign in.\n\n\
URI: https://{domain}\n\
Version: 1\n\
Chain ID: {chain_id}\n\
Nonce: {nonce}\n\
Issued At: 2024-01-01T00:00:00.000Z"
    );
    if let Some(exp) = expiration_time {
        msg.push_str(&format!("\nExpiration Time: {exp}"));
    }
    if let Some(nbf) = not_before {
        msg.push_str(&format!("\nNot Before: {nbf}"));
    }
    msg
}

fn default_siwe_opts(anonymous: bool) -> SiwePluginOptions {
    let mut opts = SiwePluginOptions::new(DOMAIN);
    opts.anonymous = anonymous;
    opts.get_nonce = Some(AsyncCallback::from_async(|()| async {
        Ok(NONCE.to_owned())
    }));
    opts.verify_message = Some(AsyncCallback::from_async(
        |args: SiweVerifyMessageArgs| async move { Ok(args.signature == "valid_signature") },
    ));
    opts
}

/// Derives the EIP-55 Ethereum address for a `k256::ecdsa::SigningKey` and signs an EIP-191 message.
fn sign_eip191_with_k256(key: &SigningKey, message: &str) -> (String, String) {
    let vk = key.verifying_key();
    let encoded = vk.to_encoded_point(false);
    let pubkey_uncompressed = &encoded.as_bytes()[1..]; // 64 bytes
    let addr_hash = Keccak256::digest(pubkey_uncompressed);
    let raw_addr = format!("0x{}", hex::encode(&addr_hash[12..]));
    let checksummed = to_checksum_address(&raw_addr).expect("valid checksum address");

    let digest = eip191_hash(message);
    let (sig, recid) = key
        .sign_prehash_recoverable(&digest)
        .expect("recoverable secp256k1 sign");
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&sig.to_bytes());
    bytes[64] = recid.to_byte() + 27;
    (checksummed, format!("0x{}", hex::encode(bytes)))
}

#[test]
fn siwe_pure_rust_eip55_and_k256_ecrecover() {
    // EIP-55 test vectors
    assert_eq!(
        to_checksum_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap(),
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    );
    assert_eq!(
        to_checksum_address("0x000000000000000000000000000000000000dead").unwrap(),
        "0x000000000000000000000000000000000000dEaD"
    );

    // Pure-Rust k256 EIP-191 sign + ecrecover roundtrip
    let key = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let msg = build_siwe_message(DOMAIN, WALLET_ADDRESS, 1, NONCE, None, None);
    let (addr, sig) = sign_eip191_with_k256(&key, &msg);
    let recovered = recover_eip191_address(&msg, &sig).expect("recover address");
    assert_eq!(recovered, addr);
    assert!(verify_eip191_signature(&msg, &sig, &addr));
    assert!(verify_eip191_signature(
        &msg,
        &sig,
        &addr.to_ascii_lowercase()
    ));
    assert!(!verify_eip191_signature("tampered", &sig, &addr));
    assert!(!verify_eip191_signature(&msg, &sig, WALLET_ADDRESS));
}

#[tokio::test]
async fn siwe_end_to_end_with_pure_rust_k256_ecrecover_without_custom_verifier() {
    let key = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
    let (addr, _) = sign_eip191_with_k256(&key, "probe");

    // No custom verify_message — exercises built-in pure-Rust k256 ecrecover!
    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(SiwePluginOptions::new(DOMAIN)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let nonce_res = test.post("/siwe/nonce", json!({})).await;
    assert_eq!(nonce_res.status(), 200);
    let nonce = nonce_res.json()["nonce"].as_str().unwrap().to_owned();
    assert_eq!(nonce.len(), 17);
    assert!(nonce.chars().all(|c| c.is_ascii_alphanumeric()));

    let msg = build_siwe_message(DOMAIN, &addr, 1, &nonce, None, None);
    let (_, sig) = sign_eip191_with_k256(&key, &msg);

    let verify_res = test
        .post("/siwe/verify", json!({ "message": msg, "signature": sig }))
        .await;
    assert_eq!(verify_res.status(), 200);
    assert_eq!(verify_res.json()["success"], true);
    assert_eq!(verify_res.json()["user"]["walletAddress"], addr);

    // Replay with same nonce must fail
    let replay = test
        .post("/siwe/verify", json!({ "message": msg, "signature": sig }))
        .await;
    assert_eq!(replay.status(), 401);
    assert_eq!(replay.code(), "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE");
}

#[tokio::test]
async fn siwe_nonce_validation_aliases_and_input_rejection() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
        ..Default::default()
    })
    .await;

    // 1. Valid nonce & empty body & get-nonce alias
    let n1 = test.post("/siwe/nonce", json!({})).await;
    assert_eq!(n1.status(), 200);
    assert_eq!(n1.json()["nonce"], NONCE);

    let n_alias = test.post("/siwe/get-nonce", json!({})).await;
    assert_eq!(n_alias.status(), 200);
    assert_eq!(n_alias.json()["nonce"], NONCE);

    // 2. Obsolete wallet-bound nonce inputs rejected with 400
    let obsolete_nonce = test
        .post(
            "/siwe/nonce",
            json!({ "walletAddress": WALLET_ADDRESS, "chainId": CHAIN_ID }),
        )
        .await;
    assert_eq!(obsolete_nonce.status(), 400);

    // 3. Server nonce not following ERC-4361 -> 500 SIWE_INVALID_NONCE
    let mut bad_nonce_opts = SiwePluginOptions::new(DOMAIN);
    bad_nonce_opts.get_nonce = Some(AsyncCallback::from_async(|()| async {
        Ok("your-secure-random-nonce".to_owned())
    }));
    let t_bad = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(siwe(bad_nonce_opts))],
        ..Default::default()
    })
    .await;
    let bad_n = t_bad.post("/siwe/nonce", json!({})).await;
    assert_eq!(bad_n.status(), 500);
    assert_eq!(bad_n.code(), "SIWE_INVALID_NONCE");

    // 4. Short, non-alphanumeric, and oversized nonces rejected before lookup (401 MISMATCH)
    for bad in [
        "abc1234".to_owned(),
        "some-other-nonce".to_owned(),
        "A".repeat(251),
    ] {
        let msg = build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, &bad, None, None);
        let r = test
            .post(
                "/siwe/verify",
                json!({ "message": msg, "signature": "valid_signature" }),
            )
            .await;
        assert_eq!(r.status(), 401);
        assert_eq!(r.code(), "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH");
    }

    // 5. Missing/unissued nonce -> 401 UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE
    let fresh = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
        ..Default::default()
    })
    .await;
    let missing = fresh
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(missing.status(), 401);
    assert_eq!(missing.code(), "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE");

    // 6. Invalid address, chain ID 0, obsolete wallet-bound verify inputs, invalid message, invalid signature
    //    (Note: per upstream E3, each tampered request with a valid nonce consumes that nonce!)
    assert_eq!(fresh.post("/siwe/nonce", json!({})).await.status(), 200);
    assert_eq!(
        fresh
            .post(
                "/siwe/verify",
                json!({
                    "message": build_siwe_message(DOMAIN, "invalid", CHAIN_ID, NONCE, None, None),
                    "signature": "valid_signature"
                }),
            )
            .await
            .code(),
        "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH"
    );
    assert_eq!(fresh.post("/siwe/nonce", json!({})).await.status(), 200);
    assert_eq!(
        fresh
            .post(
                "/siwe/verify",
                json!({
                    "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, 0, NONCE, None, None),
                    "signature": "valid_signature"
                }),
            )
            .await
            .code(),
        "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH"
    );
    assert_eq!(
        fresh
            .post(
                "/siwe/verify",
                json!({
                    "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                    "signature": "valid_signature",
                    "walletAddress": WALLET_ADDRESS,
                    "chainId": CHAIN_ID
                }),
            )
            .await
            .status(),
        400
    );
    assert_eq!(
        fresh
            .post(
                "/siwe/verify",
                json!({ "message": "invalid_message", "signature": "valid_signature" }),
            )
            .await
            .status(),
        401
    );
    assert_eq!(fresh.post("/siwe/nonce", json!({})).await.status(), 200);
    assert_eq!(
        fresh
            .post(
                "/siwe/verify",
                json!({
                    "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                    "signature": "invalid_signature"
                }),
            )
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn siwe_anonymous_false_email_binding_collisions_race_and_validate_user_info() {
    // 1. anonymous: false rejects missing email & accepts valid email
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(siwe(default_siwe_opts(false)))],
        ..Default::default()
    })
    .await;

    let no_email = test
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(no_email.status(), 400);
    assert_eq!(
        no_email.json()["message"],
        "[body.email] Email is required when the anonymous plugin option is disabled."
    );

    // Existing email collision falls back silently to placeholder email
    assert_eq!(test.post("/siwe/nonce", json!({})).await.status(), 200);
    let collide = test
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature",
                "email": test.test_user.email
            }),
        )
        .await;
    assert_eq!(collide.status(), 200);
    let mut hdrs = HeaderMap::new();
    session_setter(&mut hdrs, &collide);
    let sess = test.get("/get-session").headers(&hdrs).await.json();
    assert_ne!(sess["user"]["email"], test.test_user.email);
    assert_eq!(
        sess["user"]["email"],
        format!(
            "{}@siwe.placeholder.invalid",
            WALLET_ADDRESS.to_ascii_lowercase()
        )
    );

    // Fresh email succeeds & creates siwe account
    let w2 = "0x1111111111111111111111111111111111111111";
    assert_eq!(test.post("/siwe/nonce", json!({})).await.status(), 200);
    let ok = test
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, w2, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature",
                "email": "fresh-siwe@example.com"
            }),
        )
        .await;
    assert_eq!(ok.status(), 200);
    let uid = ok.json()["user"]["id"].as_str().unwrap().to_owned();
    let ctx = test.auth.context().await.unwrap();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(&uid)
        .await
        .unwrap();
    assert!(accts.iter().any(|a| a.provider_id == "siwe"));

    // 2. Mid-request race claiming email during ensLookup falls back to wallet email
    let claimed_email = "raced-siwe@example.com";
    let racer_slot: Arc<
        std::sync::Mutex<Option<Arc<dyn better_auth_core::db::adapter::DbAdapter>>>,
    > = Arc::new(std::sync::Mutex::new(None));
    let racer_slot_c = racer_slot.clone();
    let mut race_opts = default_siwe_opts(false);
    race_opts.ens_lookup = Some(AsyncCallback::from_async(move |_args: EnsLookupArgs| {
        let racer_slot_c = racer_slot_c.clone();
        async move {
            let db = racer_slot_c.lock().unwrap().clone().unwrap();
            let exists = db
                .find_one(FindOneArgs {
                    model: "user".to_owned(),
                    where_clause: vec![Where::eq("email", claimed_email)],
                    select: None,
                    join: None,
                })
                .await?;
            if exists.is_none() {
                let mut u = DbRecord::new();
                u.insert(
                    "email".to_owned(),
                    DbValue::String(claimed_email.to_owned()),
                );
                u.insert("name".to_owned(), DbValue::String("racer".to_owned()));
                u.insert("emailVerified".to_owned(), DbValue::Bool(false));
                u.insert("createdAt".to_owned(), DbValue::Date(Utc::now()));
                u.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                db.create(CreateArgs {
                    model: "user".to_owned(),
                    data: u,
                    select: None,
                    force_allow_id: false,
                })
                .await?;
            }
            Ok(EnsLookupResult::default())
        }
    }));
    let t_race = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(race_opts))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    *racer_slot.lock().unwrap() = Some(t_race.db().await);
    assert_eq!(t_race.post("/siwe/nonce", json!({})).await.status(), 200);
    let race_res = t_race
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature",
                "email": claimed_email
            }),
        )
        .await;
    assert_eq!(race_res.status(), 200);
    let mut race_hdrs = HeaderMap::new();
    session_setter(&mut race_hdrs, &race_res);
    let race_sess = t_race.get("/get-session").headers(&race_hdrs).await.json();
    assert_eq!(
        race_sess["user"]["email"],
        format!(
            "{}@siwe.placeholder.invalid",
            WALLET_ADDRESS.to_ascii_lowercase()
        )
    );

    // 3. validateUserInfo rejection
    let t_val = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                validate_user_info: Some(AsyncCallback::from_async(
                    |params: ValidateUserInfoParams| async move {
                        assert_eq!(params.source.method, ValidateUserInfoMethod::Siwe);
                        Ok(Some(ValidateUserInfoRejection {
                            error: "siwe_blocked".to_owned(),
                            error_description: Some("SIWE sign-up is not allowed".to_owned()),
                        }))
                    },
                )),
                ..Default::default()
            },
            plugins: vec![Arc::new(siwe(default_siwe_opts(false)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(t_val.post("/siwe/nonce", json!({})).await.status(), 200);
    let blocked = t_val
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature",
                "email": "siwe@example.com"
            }),
        )
        .await;
    assert_eq!(blocked.code(), "siwe_blocked");
    assert_eq!(blocked.json()["message"], "SIWE sign-up is not allowed");
}

#[tokio::test]
async fn siwe_transaction_rollback_error_redaction_concurrency_multichain_and_message_binding() {
    // 1. Account creation hook error rolls back user + walletAddress atomically
    let t_rollback = get_test_instance_with(
        BetterAuthOptions {
            database_hooks: DatabaseHooks {
                account: ModelHooks {
                    create: OperationHooks {
                        before: Some(AsyncCallback::from_async(|_: HookData| async {
                            Err(better_auth_core::Error::msg("rejected by account hook"))
                        })),
                        after: None,
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        t_rollback.post("/siwe/nonce", json!({})).await.status(),
        200
    );
    let rb_res = t_rollback
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(rb_res.status(), 401);
    let db_rb = t_rollback.db().await;
    assert!(
        db_rb
            .find_many(FindManyArgs {
                model: "user".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db_rb
            .find_many(FindManyArgs {
                model: "walletAddress".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Internal errors are redacted (never leak SQL/table names)
    let t_redact = get_test_instance_with(
        BetterAuthOptions {
            database_hooks: DatabaseHooks {
                session: ModelHooks {
                    create: OperationHooks {
                        before: Some(AsyncCallback::from_async(|_: HookData| async {
                            Err(better_auth_core::Error::msg(
                                "relation \"session\" does not exist",
                            ))
                        })),
                        after: None,
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(t_redact.post("/siwe/nonce", json!({})).await.status(), 200);
    let red = t_redact
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(red.status(), 401);
    assert!(!red.text().contains("does not exist"));

    // 3. Concurrent single-use nonce race: exactly one succeeds, exactly 1 wallet & 1 session persisted
    let t_conc = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(t_conc.post("/siwe/nonce", json!({})).await.status(), 200);
    let msg = build_siwe_message(DOMAIN, WALLET_ADDRESS, CHAIN_ID, NONCE, None, None);
    let (r1, r2) = tokio::join!(
        t_conc.post(
            "/siwe/verify",
            json!({ "message": msg, "signature": "valid_signature" })
        ),
        t_conc.post(
            "/siwe/verify",
            json!({ "message": msg, "signature": "valid_signature" })
        ),
    );
    let ok_count = [&r1, &r2].into_iter().filter(|r| r.status() == 200).count();
    assert_eq!(ok_count, 1);
    let db_conc = t_conc.db().await;
    let conc_wallets = db_conc
        .find_many(FindManyArgs {
            model: "walletAddress".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    let conc_sessions = db_conc
        .find_many(FindManyArgs {
            model: "session".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        conc_wallets.len(),
        1,
        "concurrent SIWE race must create exactly 1 wallet"
    );
    assert_eq!(
        conc_sessions.len(),
        1,
        "concurrent SIWE race must create exactly 1 session"
    );

    // 4. Expired nonce, domain mismatch, expired message, notBefore in future
    assert_eq!(t_conc.post("/siwe/nonce", json!({})).await.status(), 200);
    let db_c = t_conc.db().await;
    let mut exp_upd = DbRecord::new();
    exp_upd.insert(
        "expiresAt".to_owned(),
        DbValue::Date(Utc::now() - Duration::minutes(1)),
    );
    db_c.update(UpdateArgs {
        model: "verification".to_owned(),
        where_clause: vec![Where::eq("identifier", format!("siwe:{NONCE}"))],
        update: exp_upd,
    })
    .await
    .unwrap();
    let exp_nonce_res = t_conc
        .post(
            "/siwe/verify",
            json!({ "message": msg, "signature": "valid_signature" }),
        )
        .await;
    assert_eq!(exp_nonce_res.status(), 401);
    assert_eq!(
        exp_nonce_res.code(),
        "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE"
    );

    // Domain mismatch, expired message, notBefore in future
    for (bad_msg, expected_code) in [
        (
            build_siwe_message("evil.example", WALLET_ADDRESS, CHAIN_ID, NONCE, None, None),
            "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH",
        ),
        (
            build_siwe_message(
                DOMAIN,
                WALLET_ADDRESS,
                CHAIN_ID,
                NONCE,
                Some("2020-01-01T00:00:00.000Z"),
                None,
            ),
            "UNAUTHORIZED_SIWE_MESSAGE_EXPIRED",
        ),
        (
            build_siwe_message(
                DOMAIN,
                WALLET_ADDRESS,
                CHAIN_ID,
                NONCE,
                None,
                Some("2099-01-01T00:00:00.000Z"),
            ),
            "UNAUTHORIZED_SIWE_MESSAGE_NOT_YET_VALID",
        ),
    ] {
        assert_eq!(t_conc.post("/siwe/nonce", json!({})).await.status(), 200);
        let r = t_conc
            .post(
                "/siwe/verify",
                json!({ "message": bad_msg, "signature": "valid_signature" }),
            )
            .await;
        assert_eq!(r.status(), 401);
        assert_eq!(r.code(), expected_code);
    }

    // 5. EIP-55 storage & multi-chain same address + custom schema override
    let mut schema = PluginSchemaOverrides::new();
    let mut fields = BTreeMap::new();
    fields.insert("address".to_owned(), "wallet_addr".to_owned());
    schema.insert(
        "walletAddress".to_owned(),
        TableSchemaOverride {
            model_name: Some("wallets".to_owned()),
            fields,
        },
    );
    let mut custom_opts = default_siwe_opts(true);
    custom_opts.schema = Some(schema);
    let t_schema = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(custom_opts))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(t_schema.post("/siwe/nonce", json!({})).await.status(), 200);
    let lower_addr = WALLET_ADDRESS.to_ascii_lowercase();
    let c1 = t_schema
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, &lower_addr, 1, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(c1.status(), 200);
    let uid1 = c1.json()["user"]["id"].as_str().unwrap().to_owned();

    // Same address on chain 137 signs into the SAME user (multi-chain)
    assert_eq!(t_schema.post("/siwe/nonce", json!({})).await.status(), 200);
    let c2 = t_schema
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, 137, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(c2.status(), 200);
    assert_eq!(c2.json()["user"]["id"], uid1);
    let _ = AtomicBool::new(false);
}

/// Regression tests for E1: Independent published EIP-191/EIP-4361 vectors, both `v=27/28`
/// and `v=0/1`, invalid EIP-55 checksum rejection, malformed signatures, high-S signature
/// rejection, and strict EIP-4361 message grammar validation.
#[tokio::test]
async fn siwe_strict_eip4361_grammar_vectors_v_formats_checksum_and_high_s_rejection() {
    // 1. Published ethers.js / MetaMask EIP-191 personal_sign vector:
    //    Private key: 0x0123456789012345678901234567890123456789012345678901234567890123
    //    Address:     0x14791697260E4c9A71f18484C9f997B308e59325
    let vec_key = SigningKey::from_slice(
        &hex::decode("0123456789012345678901234567890123456789012345678901234567890123").unwrap(),
    )
    .unwrap();
    let vec_msg = "Hello World";
    let (vec_addr, vec_sig_27_28) = sign_eip191_with_k256(&vec_key, vec_msg);
    assert_eq!(vec_addr, "0x14791697260E4c9A71f18484C9f997B308e59325");
    assert!(verify_eip191_signature(vec_msg, &vec_sig_27_28, &vec_addr));

    // Also test v=0/1 variant (subtract 27 from final byte)
    let mut sig_bytes = hex::decode(vec_sig_27_28.strip_prefix("0x").unwrap()).unwrap();
    let orig_v = sig_bytes[64];
    assert!(orig_v == 27 || orig_v == 28);
    sig_bytes[64] = orig_v - 27;
    let vec_sig_0_1 = format!("0x{}", hex::encode(&sig_bytes));
    assert!(verify_eip191_signature(vec_msg, &vec_sig_0_1, &vec_addr));

    // Malformed signatures (wrong length, invalid hex, invalid v byte) rejected
    assert!(recover_eip191_address(vec_msg, "0x1234").is_none());
    assert!(recover_eip191_address(vec_msg, "not-hex").is_none());
    let mut bad_v = sig_bytes.clone();
    bad_v[64] = 29;
    assert!(recover_eip191_address(vec_msg, &format!("0x{}", hex::encode(&bad_v))).is_none());

    // High-S malleable signature (s' = n - s, flip parity v) MUST be rejected!
    // secp256k1 order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    let n_bytes =
        hex::decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141").unwrap();
    let mut high_s = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(n_bytes[i]) - i16::from(sig_bytes[32 + i]) - borrow;
        if diff < 0 {
            high_s[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            high_s[i] = diff as u8;
            borrow = 0;
        }
    }
    let mut high_s_sig = sig_bytes.clone();
    high_s_sig[32..64].copy_from_slice(&high_s);
    high_s_sig[64] = if sig_bytes[64] == 0 { 28 } else { 27 };
    assert!(
        recover_eip191_address(vec_msg, &format!("0x{}", hex::encode(&high_s_sig))).is_none(),
        "malleable high-S signature must be rejected"
    );

    // 2. Strict EIP-4361 message grammar validation on `/siwe/verify`
    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let bad_messages = [
        // Wrong mixed-case EIP-55 checksum (`DeAd` instead of `dEaD`)
        build_siwe_message(
            DOMAIN,
            "0x000000000000000000000000000000000000DeAd",
            1,
            NONCE,
            None,
            None,
        ),
        // Wrong Version (2 instead of 1)
        format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n{WALLET_ADDRESS}\n\nSign in.\n\nURI: https://{DOMAIN}\nVersion: 2\nChain ID: 1\nNonce: {NONCE}\nIssued At: 2024-01-01T00:00:00.000Z"
        ),
        // Mismatched URI audience
        format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n{WALLET_ADDRESS}\n\nSign in.\n\nURI: https://evil.example\nVersion: 1\nChain ID: 1\nNonce: {NONCE}\nIssued At: 2024-01-01T00:00:00.000Z"
        ),
        // Duplicate field (two Nonce lines)
        format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n{WALLET_ADDRESS}\n\nSign in.\n\nURI: https://{DOMAIN}\nVersion: 1\nChain ID: 1\nNonce: {NONCE}\nNonce: {NONCE}\nIssued At: 2024-01-01T00:00:00.000Z"
        ),
        // Malformed Issued At
        format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n{WALLET_ADDRESS}\n\nSign in.\n\nURI: https://{DOMAIN}\nVersion: 1\nChain ID: 1\nNonce: {NONCE}\nIssued At: not-a-date"
        ),
        // Malformed Expiration Time (must NOT be silently ignored!)
        build_siwe_message(DOMAIN, WALLET_ADDRESS, 1, NONCE, Some("not-a-date"), None),
        // Malformed Not Before (must NOT be silently ignored!)
        build_siwe_message(DOMAIN, WALLET_ADDRESS, 1, NONCE, None, Some("not-a-date")),
        // Out-of-order required fields (Chain ID before Version)
        format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n{WALLET_ADDRESS}\n\nSign in.\n\nURI: https://{DOMAIN}\nChain ID: 1\nVersion: 1\nNonce: {NONCE}\nIssued At: 2024-01-01T00:00:00.000Z"
        ),
    ];

    for bad_msg in bad_messages {
        assert_eq!(test.post("/siwe/nonce", json!({})).await.status(), 200);
        let r = test
            .post(
                "/siwe/verify",
                json!({ "message": bad_msg, "signature": "valid_signature" }),
            )
            .await;
        assert_eq!(
            r.status(),
            401,
            "invalid EIP-4361 message must be rejected: {bad_msg}"
        );
    }
}

/// Regression tests for E2 & E3:
/// - E2: Additional-chain wallet + account creation rolls back atomically on failure (no orphan wallet row)
///   and schema declares unique index on `(address, chainId)`.
/// - E3: Failed/tampered verification consumes the nonce early so retries against the same nonce fail.
#[tokio::test]
async fn siwe_multichain_rollback_uniqueness_and_early_nonce_consumption() {
    // 1. Schema declares unique `(address, chainId)` index
    let schema = better_auth_plugins_web::siwe::siwe_schema();
    let indexes = schema["walletAddress"]
        .indexes
        .as_ref()
        .expect("walletAddress indexes");
    assert!(
        indexes
            .iter()
            .any(|idx| idx.fields == vec!["address", "chainId"] && idx.unique == Some(true))
    );

    // 2. Additional-chain creation rollback leaves NO orphan wallet row for chain 137
    let fail_second_account = Arc::new(AtomicBool::new(false));
    let fail_flag = fail_second_account.clone();
    let test_rb = get_test_instance_with(
        BetterAuthOptions {
            database_hooks: DatabaseHooks {
                account: ModelHooks {
                    create: OperationHooks {
                        before: Some(AsyncCallback::from_async(move |_: HookData| {
                            let fail_flag = fail_flag.clone();
                            async move {
                                if fail_flag.load(std::sync::atomic::Ordering::SeqCst) {
                                    return Err(better_auth_core::Error::msg(
                                        "simulated multichain account failure",
                                    ));
                                }
                                Ok(better_auth_core::types::HookDecision::Continue)
                            }
                        })),
                        after: None,
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // Chain 1 succeeds
    assert_eq!(test_rb.post("/siwe/nonce", json!({})).await.status(), 200);
    let r1 = test_rb
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, 1, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(r1.status(), 200);

    // Chain 137 fails during account creation -> transaction MUST roll back chain 137 walletAddress!
    fail_second_account.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(test_rb.post("/siwe/nonce", json!({})).await.status(), 200);
    let r2 = test_rb
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, 137, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(r2.status(), 401);

    let wallets = test_rb
        .db()
        .await
        .find_many(FindManyArgs {
            model: "walletAddress".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        wallets.len(),
        1,
        "failed additional-chain creation must roll back without leaving an orphan walletAddress"
    );
    assert_eq!(wallets[0].get("chainId"), Some(&DbValue::Integer(1)));

    // 3. E3: Tampered verification attempt burns the nonce so a subsequent valid attempt cannot reuse it
    let test_e3 = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(siwe(default_siwe_opts(true)))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(test_e3.post("/siwe/nonce", json!({})).await.status(), 200);
    // Tampered domain attempt burns NONCE
    let tampered = test_e3
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message("evil.example", WALLET_ADDRESS, 1, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(tampered.status(), 401);
    assert_eq!(tampered.code(), "UNAUTHORIZED_SIWE_MESSAGE_MISMATCH");

    // Reusing the same nonce on a valid message MUST now fail as invalid/expired!
    let retry = test_e3
        .post(
            "/siwe/verify",
            json!({
                "message": build_siwe_message(DOMAIN, WALLET_ADDRESS, 1, NONCE, None, None),
                "signature": "valid_signature"
            }),
        )
        .await;
    assert_eq!(retry.status(), 401);
    assert_eq!(retry.code(), "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE");
}
