//! Ported from `.upstream/better-auth/packages/passkey/src/passkey.test.ts`.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, cookie_setter, get_test_instance};
use better_auth_core::db::adapter::{FindManyArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, Callback, DatabaseHooks, HookData, ModelHooks,
    OperationHooks, UserProvisioningSource,
};
use better_auth_passkey::{
    AfterRegistrationVerificationArgs, AfterRegistrationVerificationResult, PASSKEY_ERROR_CODES,
    PASSKEY_TABLE_NAME, PasskeyOptions, PasskeyRegistrationOptions, PasskeyRegistrationUser,
    ResolveUserArgs, passkey,
};
use chrono::{DateTime, Duration, Utc};
use common::{SoftwareAuthenticator, TestAlg};
use http::HeaderMap;
use serde_json::{Value, json};

const ORIGIN: &str = "http://localhost:3000";

async fn register_helper(
    instance: &TestInstance,
    headers: &mut HeaderMap,
    auth: &SoftwareAuthenticator,
    name: Option<&str>,
    create_session: bool,
) -> better_auth::test_utils::TestResponse {
    let gen_res = instance
        .get("/passkey/generate-register-options")
        .headers(headers)
        .header("origin", ORIGIN)
        .await;
    assert!(gen_res.is_ok(), "gen_reg failed: {}", gen_res.text());
    cookie_setter(headers, &gen_res);
    let challenge = gen_res.json()["challenge"].as_str().unwrap().to_owned();

    let mut body = json!({
        "response": auth.register(&challenge, ORIGIN, true),
    });
    if let Some(n) = name {
        body["name"] = json!(n);
    }
    if create_session {
        body["createSession"] = json!(true);
    }

    instance
        .post("/passkey/verify-registration", body)
        .headers(headers)
        .header("origin", ORIGIN)
        .await
}

#[tokio::test]
async fn registration_session_authority_and_revoked_cookie_cache() {
    // 1. Revoked cached session rejected on generate-register-options & verify-registration
    let mut opts = BetterAuthOptions::default();
    opts.session.cookie_cache.enabled = Some(true);
    opts.session.cookie_cache.max_age = Some(300);
    opts.plugins.push(passkey(PasskeyOptions::default()));

    let instance = get_test_instance(opts).await;
    let sign_in_res = instance
        .post(
            "/sign-in/email",
            json!({
                "email": instance.test_user.email,
                "password": instance.test_user.password,
            }),
        )
        .await;
    let mut headers = HeaderMap::new();
    cookie_setter(&mut headers, &sign_in_res);
    let sess = instance.get("/get-session").headers(&headers).await;
    cookie_setter(&mut headers, &sess);
    let session_token = sess.json()["session"]["token"].as_str().unwrap().to_owned();
    assert!(
        headers
            .get("cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("session_data")
    );

    // Issue challenge while live
    let gen_res = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;
    assert!(gen_res.is_ok());
    cookie_setter(&mut headers, &gen_res);
    let challenge = gen_res.json()["challenge"].as_str().unwrap().to_owned();

    // Revoke DB session while cookie cache remains valid
    let ctx = instance.auth.context().await.unwrap();
    ctx.require_internal_adapter()
        .unwrap()
        .delete_session(&session_token)
        .await
        .unwrap();

    // Both generate and verify must reject with 401
    let gen_after = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .await;
    assert_eq!(gen_after.status(), 401);

    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let ver_after = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": auth.register(&challenge, ORIGIN, true) }),
        )
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(ver_after.status(), 401);

    // 2. Optional session mode stores hashed session token (not raw) and rejects after revocation
    let mut opts2 = BetterAuthOptions::default();
    opts2.plugins.push(passkey(PasskeyOptions {
        registration: Some(PasskeyRegistrationOptions {
            require_session: Some(false),
            resolve_user: Some(AsyncCallback::from_async(|_: ResolveUserArgs| async {
                Ok(PasskeyRegistrationUser {
                    id: "unused-resolver".to_owned(),
                    name: "unused@example.com".to_owned(),
                    display_name: None,
                })
            })),
            ..Default::default()
        }),
        ..Default::default()
    }));
    let inst2 = get_test_instance(opts2).await;
    let si2 = inst2.sign_in_with_test_user().await;
    let mut h2 = si2.headers.clone();
    let tok2 = si2.token().to_owned();

    let gen2 = inst2
        .get("/passkey/generate-register-options")
        .headers(&h2)
        .header("origin", ORIGIN)
        .await;
    cookie_setter(&mut h2, &gen2);
    let ch2 = gen2.json()["challenge"].as_str().unwrap().to_owned();

    // Verify stored verification value contains registrationSource digest, NOT raw token
    let verifications = inst2
        .db()
        .await
        .find_many(FindManyArgs::new("verification", []))
        .await
        .unwrap();
    let row = verifications
        .iter()
        .find(|r| {
            r.get("value")
                .and_then(DbValue::as_str)
                .is_some_and(|v| v.contains("registrationSource"))
        })
        .expect("challenge row");
    assert!(
        !row.get("value")
            .and_then(DbValue::as_str)
            .unwrap()
            .contains(&tok2)
    );

    // Revoke session -> verify must reject 401
    let ctx2 = inst2.auth.context().await.unwrap();
    ctx2.require_internal_adapter()
        .unwrap()
        .delete_session(&tok2)
        .await
        .unwrap();

    let ver2 = inst2
        .post(
            "/passkey/verify-registration",
            json!({ "response": auth.register(&ch2, ORIGIN, true) }),
        )
        .headers(&h2)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(ver2.status(), 401);
}

#[tokio::test]
async fn register_authenticate_counter_clone_detection_list_update_delete_and_ownership() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions::default()));
    let instance = get_test_instance(opts).await;
    let user_a = instance.sign_in_with_test_user().await;
    let mut headers_a = user_a.headers.clone();

    // Missing response rejected 400
    let gen_missing = instance
        .get("/passkey/generate-register-options")
        .headers(&headers_a)
        .await;
    cookie_setter(&mut headers_a, &gen_missing);
    let missing_resp = instance
        .post("/passkey/verify-registration", json!({}))
        .headers(&headers_a)
        .await;
    assert_eq!(missing_resp.status(), 400);

    // Wrong challenge -> 400 FAILED_TO_VERIFY_REGISTRATION without leaking expected challenge
    let gen_bad = instance
        .get("/passkey/generate-register-options")
        .headers(&headers_a)
        .await;
    cookie_setter(&mut headers_a, &gen_bad);
    let real_challenge = gen_bad.json()["challenge"].as_str().unwrap().to_owned();
    let auth = SoftwareAuthenticator::with_aaguid(
        "localhost",
        TestAlg::Es256,
        [
            0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5,
            0x75, 0xd4,
        ],
    );
    let bad_reg = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": auth.register("wrong-challenge", ORIGIN, true) }),
        )
        .headers(&headers_a)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(bad_reg.status(), 400);
    assert_eq!(bad_reg.code(), "FAILED_TO_VERIFY_REGISTRATION");
    assert!(!bad_reg.text().contains(&real_challenge));

    // Real registration with trimmed name + known Google AAGUID
    let reg_res = register_helper(
        &instance,
        &mut headers_a,
        &auth,
        Some("  My Work Key  "),
        false,
    )
    .await;
    assert!(reg_res.is_ok(), "{}", reg_res.text());
    let passkey_json = reg_res.json();
    let passkey_id = passkey_json["id"].as_str().unwrap().to_owned();
    assert_eq!(passkey_json["name"], "My Work Key");
    assert_eq!(
        passkey_json["aaguid"],
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"
    );

    // Duplicate credentialID rejected
    let dup_res = register_helper(&instance, &mut headers_a, &auth, None, false).await;
    assert_eq!(dup_res.status(), 400);
    assert_eq!(
        dup_res.code(),
        PASSKEY_ERROR_CODES.PREVIOUSLY_REGISTERED.code
    );

    // Authentication succeeds, updates counter, sets session cookie
    let mut browser = HeaderMap::new();
    let gen_auth = instance.get("/passkey/generate-authenticate-options").await;
    assert!(gen_auth.is_ok());
    cookie_setter(&mut browser, &gen_auth);
    let auth_ch = gen_auth.json()["challenge"].as_str().unwrap().to_owned();

    let auth_res = instance
        .post(
            "/passkey/verify-authentication",
            json!({ "response": auth.assert_with_counter(&auth_ch, ORIGIN, true, 5) }),
        )
        .headers(&browser)
        .header("origin", ORIGIN)
        .await;
    assert!(auth_res.is_ok(), "{}", auth_res.text());
    assert_eq!(auth_res.json()["user"]["id"], user_a.user_id());
    assert!(auth_res.set_cookie().contains("session_token="));

    // Counter rollback (clone detection: counter 3 <= stored 5) rejected
    let mut browser2 = HeaderMap::new();
    let gen_auth2 = instance.get("/passkey/generate-authenticate-options").await;
    cookie_setter(&mut browser2, &gen_auth2);
    let auth_ch2 = gen_auth2.json()["challenge"].as_str().unwrap().to_owned();
    let clone_res = instance
        .post(
            "/passkey/verify-authentication",
            json!({ "response": auth.assert_with_counter(&auth_ch2, ORIGIN, true, 3) }),
        )
        .headers(&browser2)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(clone_res.status(), 400);
    assert_eq!(clone_res.code(), "AUTHENTICATION_FAILED");

    // List user passkeys
    let listed = instance
        .get("/passkey/list-user-passkeys")
        .headers(&user_a.headers)
        .await
        .json();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], passkey_id);
    assert_eq!(listed[0]["counter"], 5);

    // Update passkey name & reject whitespace-only
    let bad_upd = instance
        .post(
            "/passkey/update-passkey",
            json!({ "id": passkey_id, "name": "   " }),
        )
        .headers(&user_a.headers)
        .await;
    assert_eq!(bad_upd.status(), 400);

    let upd = instance
        .post(
            "/passkey/update-passkey",
            json!({ "id": passkey_id, "name": "Renamed Key" }),
        )
        .headers(&user_a.headers)
        .await;
    assert!(upd.is_ok());
    assert_eq!(upd.json()["passkey"]["name"], "Renamed Key");

    // Cross-user update & delete rejected (GHSA-4vcf-q4xf-f48m)
    instance
        .call(
            "signUpEmail",
            ApiInput::new().body(json!({
                "email": "attacker@test.com",
                "password": "password123",
                "name": "Attacker",
            })),
        )
        .await
        .unwrap();
    let attacker = instance
        .sign_in_with_user("attacker@test.com", "password123")
        .await;

    let cross_upd = instance
        .post(
            "/passkey/update-passkey",
            json!({ "id": passkey_id, "name": "Hacked" }),
        )
        .headers(&attacker.headers)
        .await;
    assert_eq!(cross_upd.status(), 401);

    let cross_del = instance
        .post("/passkey/delete-passkey", json!({ "id": passkey_id }))
        .headers(&attacker.headers)
        .await;
    assert_eq!(cross_del.status(), 401);

    // Non-existent delete -> 404
    let missing_del = instance
        .post("/passkey/delete-passkey", json!({ "id": "non-existent" }))
        .headers(&user_a.headers)
        .await;
    assert_eq!(missing_del.status(), 404);

    // Owner delete -> 200
    let del = instance
        .post("/passkey/delete-passkey", json!({ "id": passkey_id }))
        .headers(&user_a.headers)
        .await;
    assert!(del.is_ok());
    assert_eq!(del.json()["status"], true);
}

#[tokio::test]
async fn pre_auth_registration_create_session_after_verification_naming_and_ceremony_isolation() {
    // 1. Pre-auth registration with createSession: true + afterVerification userId & name fallback
    let created_uid = Arc::new(Mutex::new(String::new()));
    let uid_ref = created_uid.clone();

    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions {
        registration: Some(PasskeyRegistrationOptions {
            require_session: Some(false),
            resolve_user: Some(AsyncCallback::from_async(|_: ResolveUserArgs| async {
                Ok(PasskeyRegistrationUser {
                    id: "pending-reg".to_owned(),
                    name: "passkey-first@example.com".to_owned(),
                    display_name: None,
                })
            })),
            after_verification: Some(AsyncCallback::from_async(
                move |args: AfterRegistrationVerificationArgs| {
                    let uid_ref = uid_ref.clone();
                    async move {
                        let mut user_rec = DbRecord::new();
                        user_rec.insert("name".to_owned(), DbValue::from("Passkey First"));
                        user_rec.insert(
                            "email".to_owned(),
                            DbValue::from("passkey-first@example.com"),
                        );
                        let user = args
                            .ctx
                            .context
                            .require_internal_adapter()?
                            .create_user(
                                user_rec,
                                UserProvisioningSource {
                                    method: better_auth_core::types::ValidateUserInfoMethod::Other(
                                        "passkey".to_owned(),
                                    ),
                                    oauth: None,
                                    sso: None,
                                },
                            )
                            .await?;
                        *uid_ref.lock().unwrap() = user.id.clone();
                        Ok(Some(AfterRegistrationVerificationResult {
                            user_id: Some(user.id),
                            name: Some("Hook Fallback Name".to_owned()),
                        }))
                    }
                },
            )),
            ..Default::default()
        }),
        ..Default::default()
    }));

    let instance = get_test_instance(opts).await;
    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);

    // Cross-ceremony rejection: auth challenge cannot be used for registration
    let gen_auth = instance.get("/passkey/generate-authenticate-options").await;
    let mut cross_headers = HeaderMap::new();
    cookie_setter(&mut cross_headers, &gen_auth);
    let auth_ch = gen_auth.json()["challenge"].as_str().unwrap().to_owned();

    let cross_reg = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": auth.register(&auth_ch, ORIGIN, true) }),
        )
        .headers(&cross_headers)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(cross_reg.status(), 400);
    assert_eq!(cross_reg.code(), "CHALLENGE_NOT_FOUND");

    // Pre-auth registration with whitespace-only name -> falls back to afterVerification name + creates session
    let mut pre_headers = HeaderMap::new();
    let reg_res = register_helper(&instance, &mut pre_headers, &auth, Some("   "), true).await;
    assert!(reg_res.is_ok(), "{}", reg_res.text());
    let reg_json = reg_res.json();
    let uid = created_uid.lock().unwrap().clone();
    assert_eq!(reg_json["name"], "Hook Fallback Name");
    assert_eq!(reg_json["userId"], uid);
    assert_eq!(reg_json["session"]["userId"], uid);
    assert_eq!(reg_json["user"]["id"], uid);
    assert!(reg_res.set_cookie().contains("session_token="));

    // 2. Concurrent verification of the same challenge registers at most one passkey
    let mut opts_race = BetterAuthOptions::default();
    opts_race.plugins.push(passkey(PasskeyOptions::default()));
    let race_inst = get_test_instance(opts_race).await;
    let race_user = race_inst.sign_in_with_test_user().await;
    let mut race_headers = race_user.headers.clone();
    let gen_race = race_inst
        .get("/passkey/generate-register-options")
        .headers(&race_headers)
        .await;
    cookie_setter(&mut race_headers, &gen_race);
    let race_ch = gen_race.json()["challenge"].as_str().unwrap().to_owned();
    let race_auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let race_body = json!({ "response": race_auth.register(&race_ch, ORIGIN, true) });

    let (r1, r2) = tokio::join!(
        race_inst
            .post("/passkey/verify-registration", race_body.clone())
            .headers(&race_headers)
            .header("origin", ORIGIN),
        race_inst
            .post("/passkey/verify-registration", race_body)
            .headers(&race_headers)
            .header("origin", ORIGIN),
    );
    let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|&x| x).count();
    assert_eq!(ok_count, 1);

    let stored_race = race_inst
        .db()
        .await
        .find_many(FindManyArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("credentialID", race_auth.credential_id.clone())],
        ))
        .await
        .unwrap();
    assert_eq!(stored_race.len(), 1);

    // 3. Per-request expirationTime computation (not frozen at init time)
    let clock = Arc::new(Mutex::new(Utc::now()));
    let clock_ref = clock.clone();
    let mut opts_clock = BetterAuthOptions::default();
    opts_clock.plugins.push(passkey(PasskeyOptions {
        clock: Some(Callback(Arc::new(move || *clock_ref.lock().unwrap()))),
        ..Default::default()
    }));
    let clock_inst = get_test_instance(opts_clock).await;
    *clock.lock().unwrap() += Duration::minutes(6);
    let now_after = *clock.lock().unwrap();
    let _ = clock_inst
        .get("/passkey/generate-authenticate-options")
        .await;
    let verifs = clock_inst
        .db()
        .await
        .find_many(FindManyArgs::new("verification", []))
        .await
        .unwrap();
    let last_v = verifs.last().unwrap();
    let exp = match last_v.get("expiresAt").unwrap() {
        DbValue::Date(d) => *d,
        DbValue::String(s) => DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc),
        other => panic!("unexpected expiresAt: {other:?}"),
    };
    assert!(exp > now_after);

    // 4. Empty resolved userId guard rejects before persistence
    let mut opts_empty = BetterAuthOptions::default();
    opts_empty.plugins.push(passkey(PasskeyOptions {
        registration: Some(PasskeyRegistrationOptions {
            require_session: Some(false),
            resolve_user: Some(AsyncCallback::from_async(|_: ResolveUserArgs| async {
                Ok(PasskeyRegistrationUser {
                    id: "seed-uid".to_owned(),
                    name: "seed@example.com".to_owned(),
                    display_name: None,
                })
            })),
            ..Default::default()
        }),
        ..Default::default()
    }));
    let empty_inst = get_test_instance(opts_empty).await;
    let mut eh = HeaderMap::new();
    let gen_e = empty_inst.get("/passkey/generate-register-options").await;
    cookie_setter(&mut eh, &gen_e);
    let ch_e = gen_e.json()["challenge"].as_str().unwrap().to_owned();

    // Tamper stored challenge userData.id to ""
    let vrows = empty_inst
        .db()
        .await
        .find_many(FindManyArgs::new("verification", []))
        .await
        .unwrap();
    let vrow = vrows.last().unwrap();
    let vid = vrow.get("id").and_then(DbValue::as_str).unwrap().to_owned();
    let mut parsed: Value =
        serde_json::from_str(vrow.get("value").and_then(DbValue::as_str).unwrap()).unwrap();
    parsed["userData"]["id"] = json!("");
    let mut upd = DbRecord::new();
    upd.insert("value".to_owned(), DbValue::from(parsed.to_string()));
    empty_inst
        .db()
        .await
        .update(UpdateArgs::new("verification", [Where::eq("id", vid)], upd))
        .await
        .unwrap();

    let empty_auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let empty_res = empty_inst
        .post(
            "/passkey/verify-registration",
            json!({ "response": empty_auth.register(&ch_e, ORIGIN, true) }),
        )
        .headers(&eh)
        .header("origin", ORIGIN)
        .await;
    assert_eq!(empty_res.status(), 400);
    assert_eq!(empty_res.code(), "RESOLVED_USER_INVALID");
}

#[tokio::test]
async fn registration_with_create_session_rolls_back_passkey_on_session_failure() {
    let fail_session_create = Arc::new(AtomicBool::new(false));
    let fail_flag = fail_session_create.clone();

    let mut opts = BetterAuthOptions {
        database_hooks: DatabaseHooks {
            session: ModelHooks {
                create: OperationHooks {
                    before: Some(AsyncCallback::from_async(move |_hook: HookData| {
                        let fail_flag = fail_flag.clone();
                        async move {
                            if fail_flag.load(Ordering::SeqCst) {
                                return Err(better_auth_core::error::Error::msg(
                                    "injected session create failure",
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
        ..Default::default()
    };
    opts.plugins.push(passkey(PasskeyOptions::default()));

    let instance = get_test_instance(opts).await;
    let signed_in = instance.sign_in_with_test_user().await;
    let mut headers = signed_in.headers.clone();

    // Arm the session-creation failure right before registration verification with createSession=true
    fail_session_create.store(true, Ordering::SeqCst);

    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let reg_res = register_helper(&instance, &mut headers, &auth, Some("Rollback Key"), true).await;
    assert_eq!(
        reg_res.status(),
        500,
        "expected 500 on session create failure: {}",
        reg_res.text()
    );
    assert_eq!(
        reg_res.code(),
        PASSKEY_ERROR_CODES.FAILED_TO_VERIFY_REGISTRATION.code
    );

    // Confirm the passkey row was rolled back and NOT left orphaned in the database
    let stored = instance
        .db()
        .await
        .find_many(FindManyArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("credentialID", auth.credential_id.clone())],
        ))
        .await
        .unwrap();
    assert!(
        stored.is_empty(),
        "passkey row should have been rolled back when session creation failed"
    );
}

#[tokio::test]
async fn concurrent_authentication_ceremony_enforces_single_use_challenge() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions::default()));
    let instance = get_test_instance(opts).await;

    let signed_in = instance.sign_in_with_test_user().await;
    let mut reg_headers = signed_in.headers.clone();

    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let reg_res =
        register_helper(&instance, &mut reg_headers, &auth, Some("Race Auth"), false).await;
    assert!(reg_res.is_ok(), "{}", reg_res.text());

    // Generate a single authentication challenge & cookie
    let mut auth_headers = HeaderMap::new();
    let gen_auth = instance
        .get("/passkey/generate-authenticate-options")
        .header("origin", ORIGIN)
        .await;
    assert!(gen_auth.is_ok(), "{}", gen_auth.text());
    cookie_setter(&mut auth_headers, &gen_auth);
    let challenge = gen_auth.json()["challenge"].as_str().unwrap().to_owned();

    // Build assertion for this single challenge and fire 6 concurrent verifications
    let assertion = auth.assert_next(&challenge, ORIGIN, true);
    let futs = (0..6).map(|_| {
        let inst = instance.clone();
        let hdrs = auth_headers.clone();
        let payload = assertion.clone();
        async move {
            inst.post(
                "/passkey/verify-authentication",
                json!({ "response": payload }),
            )
            .headers(&hdrs)
            .header("origin", ORIGIN)
            .await
        }
    });

    let results = futures::future::join_all(futs).await;
    let succeeded: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
    let rejected: Vec<_> = results.iter().filter(|r| !r.is_ok()).collect();

    assert_eq!(
        succeeded.len(),
        1,
        "exactly one concurrent auth attempt must succeed"
    );
    assert_eq!(rejected.len(), 5, "all remaining attempts must fail");
    for r in rejected {
        assert_eq!(r.status(), 400);
        assert_eq!(r.code(), PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND.code);
    }
}
