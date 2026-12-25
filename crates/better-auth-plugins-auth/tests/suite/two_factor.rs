use super::super::*;
async fn enroll(t: &TestInstance) -> (Value, HeaderMap) {
    let s = t.sign_in_with_test_user().await;
    let r = t
        .post(
            "/two-factor/enable",
            json!({"password":t.test_user.password}),
        )
        .headers(&s.headers)
        .await;
    let result = ok(&r);
    let mut h = s.headers;
    cookie_setter(&mut h, &r);
    (result, h)
}
fn current(v: &Value) -> String {
    at(v, Utc::now().timestamp() as u64)
}
fn at(v: &Value, seconds: u64) -> String {
    let url = url::Url::parse(v["totpURI"].as_str().unwrap()).unwrap();
    let raw =
        totp::Totp::decode(&url.query_pairs().find(|(k, _)| k == "secret").unwrap().1).unwrap();
    totp::Totp::default().generate(&raw, seconds).unwrap()
}
#[tokio::test]
async fn enroll_challenge_and_verify() {
    let t = instance(TwoFactorPlugin {
        allowed_attempts: 1,
        max_failed_attempts: 1,
        ..Default::default()
    })
    .await;
    let (setup, h) = enroll(&t).await;
    let code = current(&setup);
    let r = t
        .post("/two-factor/verify-totp", json!({"code":code}))
        .headers(&h)
        .await;
    assert_eq!(ok(&r)["user"]["twoFactorEnabled"], true);
    let active = cookies(&r);
    assert_eq!(
        t.post(TOTP, json!({"code":code}))
            .headers(&active)
            .await
            .code(),
        "INVALID_CODE"
    );
    let challenge = login(&t).await;
    assert_eq!(ok(&challenge)["twoFactorRedirect"], true);
    let h = cookies(&challenge);
    let r = t
        .post("/two-factor/verify-totp", json!({"code":code}))
        .headers(&h)
        .await;
    assert_eq!(r.code(), "INVALID_CODE");
    assert_eq!(
        factor(&t).await["failedVerificationCount"].as_i64(),
        Some(0)
    );
    let next = at(&setup, Utc::now().timestamp() as u64 + 30);
    let r = t.post(TOTP, json!({"code":next})).headers(&h).await;
    assert!(ok(&r)["token"].is_string())
}
mod account_lockout;
mod attempt_cap;
mod regression;
mod security;
const ENABLE: &str = "/two-factor/enable";
const DISABLE: &str = "/two-factor/disable";
const TOTP: &str = "/two-factor/verify-totp";
const BACKUP: &str = "/two-factor/verify-backup-code";
const GENERATE: &str = "/two-factor/generate-backup-codes";
const URI: &str = "/two-factor/get-totp-uri";
const SEND: &str = "/two-factor/send-otp";
const OTP: &str = "/two-factor/verify-otp";
fn plugin(i: &Inbox) -> TwoFactorPlugin {
    let send = i.send();
    TwoFactorPlugin {
        skip_verification_on_enable: true,
        send_otp: Some(AsyncCallback::from_async(move |(_, data)| send(data))),
        ..Default::default()
    }
}
async fn challenge(t: &TestInstance) -> HeaderMap {
    let r = login(t).await;
    assert_eq!(ok(&r)["twoFactorRedirect"], true);
    cookies(&r)
}
async fn factor(t: &TestInstance) -> better_auth_core::db::DbRecord {
    let u = internal(t)
        .await
        .find_user_by_email(&t.test_user.email, false)
        .await
        .unwrap()
        .unwrap()
        .user;
    t.db()
        .await
        .find_one(FindOneArgs::new("twoFactor", [Where::eq("userId", u.id)]))
        .await
        .unwrap()
        .unwrap()
}
async fn code(t: &TestInstance, h: &HeaderMap, path: &str, value: &str) -> TestResponse {
    t.post(path, json!({"code":value})).headers(h).await
}
async fn send(t: &TestInstance, h: &HeaderMap) {
    ok(&t.post(SEND, json!({})).headers(h).await);
}
async fn config(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.skip_verification_on_enable = !matches!(
        case,
        "pending" | "restart" | "enroll" | "no_challenge" | "fallback" | "null_verified"
    );
    if case == "table" {
        p.table_name = Some("mfa".into())
    }
    if case == "issuer" {
        p.issuer = Some("Issuer Name".into())
    }
    if case == "otp_missing" {
        p.send_otp = None
    }
    p.disable_totp = case == "totp_disabled";
    p.allow_passwordless = case.starts_with("passwordless");
    if case == "cookie_age" {
        p.two_factor_cookie_max_age = 90
    }
    if case == "trust_age" {
        p.trust_device_max_age = 600
    }
    p.store_otp = match case {
        "hashed" | "hashed_wrong" => Storage::Hashed,
        "encrypted" => Storage::Encrypted,
        "custom" => custom_hash(),
        _ => Storage::Plain,
    };
    p.store_backup_codes = match case {
        "plain" => Storage::Plain,
        "custom_backup" => custom_encryption(),
        _ => Storage::Encrypted,
    };
    let t = instance(p).await;
    let s = t.sign_in_with_test_user().await;
    let mut h = s.headers.clone();
    let pw = json!({"password":t.test_user.password});
    if case == "not_enabled" {
        assert_eq!(
            t.post(GENERATE, pw).headers(&h).await.code(),
            "TWO_FACTOR_NOT_ENABLED"
        );
        return;
    }
    if case.starts_with("passwordless") {
        let db = internal(&t).await;
        if case != "passwordless_credential" {
            db.delete_accounts(s.user_id()).await.unwrap()
        }
        let r = t
            .post(
                ENABLE,
                if case == "passwordless_long" {
                    json!({"password":"a".repeat(200)})
                } else {
                    json!({})
                },
            )
            .headers(&h)
            .await;
        if case == "passwordless_credential" {
            assert_eq!(r.code(), "INVALID_PASSWORD");
            return;
        }
        ok(&r);
        cookie_setter(&mut h, &r);
        for path in [URI, GENERATE, DISABLE] {
            ok(&t.post(path, json!({})).headers(&h).await);
        }
        return;
    }
    if case == "wrong_password" || case == "long_enable" {
        let b = if case == "wrong_password" {
            "wrong".into()
        } else {
            "a".repeat(200)
        };
        assert_eq!(
            t.post(ENABLE, json!({"password":b}))
                .headers(&h)
                .await
                .code(),
            if case == "wrong_password" {
                "INVALID_PASSWORD"
            } else {
                "PASSWORD_TOO_LONG"
            }
        );
        return;
    }
    let mut b = pw.clone();
    if case == "issuer_request" {
        b["issuer"] = "Example App".into()
    }
    if matches!(
        case,
        "otp_only" | "otp_missing" | "otp_enable" | "otp_disable" | "otp_login"
    ) {
        b["method"] = "otp".into()
    }
    let r = t.post(ENABLE, b).headers(&h).await;
    if case == "otp_missing" {
        assert_eq!(r.code(), "OTP_NOT_CONFIGURED");
        return;
    }
    if case == "totp_disabled" {
        assert_eq!(r.code(), "TOTP_NOT_CONFIGURED");
        return;
    }
    let setup = ok(&r);
    cookie_setter(&mut h, &r);
    if setup["method"] == "otp" {
        assert!(setup.get("totpURI").is_none());
        let r = login(&t).await;
        assert_eq!(ok(&r)["twoFactorMethods"], json!(["otp"]));
        let challenge = cookies(&r);
        send(&t, &challenge).await;
        let result = code(&t, &challenge, OTP, &i.code()).await;
        ok(&result);
        if case == "otp_disable" {
            ok(&t.post(DISABLE, pw).headers(&cookies(&result)).await);
            assert!(ok(&login(&t).await)["token"].is_string())
        }
        return;
    }
    assert_eq!(setup["method"], "totp");
    assert_eq!(setup["backupCodes"].as_array().unwrap().len(), 10);
    let uri = setup["totpURI"].as_str().unwrap();
    if case == "issuer_request" {
        assert!(uri.starts_with("otpauth://totp/Example%20App:"));
        return;
    }
    if case == "issuer" {
        assert!(uri.contains("Issuer%20Name"));
        assert_eq!(ok(&t.post(URI, pw).headers(&h).await)["totpURI"], uri);
        return;
    }
    if case == "app_name" {
        assert!(uri.contains("Better%20Auth"));
        return;
    }
    if case == "table" {
        assert_eq!(ok(&t.post(URI, pw).headers(&h).await)["totpURI"], uri);
        return;
    }
    if case == "long_uri" {
        assert_eq!(
            t.post(URI, json!({"password":"a".repeat(200)}))
                .headers(&h)
                .await
                .code(),
            "PASSWORD_TOO_LONG"
        );
        return;
    }
    let row = factor(&t).await;
    let uid = row["userId"].as_str().unwrap();
    let view = || api(&t, "viewBackupCodes", json!({"userId":uid}));
    assert!(!row["secret"].as_str().unwrap().contains(uri));
    let backup = setup["backupCodes"][0].as_str().unwrap();
    if case == "revoked" {
        let active = ok(&t.get("/get-session").headers(&h).await);
        internal(&t)
            .await
            .delete_session(active["session"]["token"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(t.post(GENERATE, pw).headers(&h).await.status(), 401);
        return;
    }
    if case == "fallback" || case == "preserve" {
        let r = t
            .post(
                ENABLE,
                json!({"method":"otp","password":t.test_user.password}),
            )
            .headers(&h)
            .await;
        ok(&r);
        assert_eq!(factor(&t).await["secret"], row["secret"]);
        let r = login(&t).await;
        if case == "fallback" {
            assert_eq!(ok(&r)["twoFactorMethods"], json!(["otp"]));
            assert_eq!(
                code(&t, &cookies(&r), TOTP, &current(&setup)).await.code(),
                "TOTP_NOT_ENABLED"
            );
            send(&t, &cookies(&r)).await;
            ok(&code(&t, &cookies(&r), OTP, &i.code()).await);
        }
        return;
    }
    if case == "null_verified" {
        t.db()
            .await
            .update(UpdateArgs::new(
                "twoFactor",
                [Where::eq("userId", uid)],
                record! {"verified"=>better_auth_core::db::DbValue::Null},
            ))
            .await
            .unwrap();
    }
    if row["verified"].as_bool() == Some(false) {
        assert!(ok(&login(&t).await)["token"].is_string());
        if case == "restart" {
            let next = ok(&t.post(ENABLE, pw).headers(&h).await);
            assert_ne!(next["totpURI"], setup["totpURI"]);
            return;
        }
        let previous = ok(&t.get("/get-session").headers(&h).await);
        let r = code(&t, &h, TOTP, &current(&setup)).await;
        ok(&r);
        cookie_setter(&mut h, &r);
        assert_eq!(factor(&t).await["verified"].as_bool(), Some(true));
        let next = ok(&t.get("/get-session").headers(&h).await);
        assert_eq!(
            previous["session"]["createdAt"],
            next["session"]["createdAt"]
        );
        assert_ne!(previous["session"]["token"], next["session"]["token"]);
        return;
    }
    match case {
        "duplicate" => assert_eq!(
            t.post(ENABLE, pw).headers(&h).await.code(),
            "TOTP_ALREADY_ENABLED"
        ),
        "disable" => {
            ok(&t.post(DISABLE, pw).headers(&h).await);
            assert!(ok(&login(&t).await)["token"].is_string())
        }
        "view" => assert_eq!(view().await["backupCodes"], setup["backupCodes"]),
        "hidden" => assert_eq!(
            t.post("/two-factor/view-backup-codes", json!({"userId":uid}))
                .await
                .status(),
            404
        ),
        "regenerate" | "repeat" => {
            for _ in 0..if case == "repeat" { 3 } else { 1 } {
                let v = ok(&t.post(GENERATE, pw.clone()).headers(&h).await);
                assert_eq!(view().await, v);
                assert_ne!(v["backupCodes"], setup["backupCodes"])
            }
        }
        "backup" | "plain" | "custom_backup" | "backup_encrypted" => {
            let pending = challenge(&t).await;
            ok(&code(&t, &pending, BACKUP, backup).await);
            let v = view().await;
            assert_eq!(v["backupCodes"].as_array().unwrap().len(), 9);
            assert!(
                !v["backupCodes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(backup))
            );
            assert_eq!(
                code(&t, &challenge(&t).await, BACKUP, backup).await.code(),
                "INVALID_BACKUP_CODE"
            );
            let r = factor(&t).await;
            let raw = r["backupCodes"].as_str().unwrap();
            assert_eq!(raw.starts_with('['), case == "plain");
            assert_eq!(raw.starts_with("enc:"), case == "custom_backup")
        }
        "missing" => assert_eq!(
            code(&t, &HeaderMap::new(), TOTP, "bad").await.code(),
            "INVALID_TWO_FACTOR_COOKIE"
        ),
        "bad" => assert_eq!(
            code(&t, &challenge(&t).await, TOTP, "bad").await.code(),
            "INVALID_CODE"
        ),
        "trusted" | "trust_age" | "trust_default" | "signout" | "revoke_trust" | "trust_expiry" => {
            let pending = challenge(&t).await;
            let r = t
                .post(BACKUP, json!({"code":backup,"trustDevice":true}))
                .headers(&pending)
                .await;
            ok(&r);
            assert_eq!(
                r.cookies()["better-auth.trust_device"].max_age,
                Some(if case == "trust_age" { 600 } else { 2592000 })
            );
            let trusted = cookies(&r);
            if case == "revoke_trust" {
                let r = t.post(DISABLE, pw).headers(&trusted).await;
                ok(&r);
                assert_eq!(r.cookies()["better-auth.trust_device"].max_age, Some(0));
                return;
            }
            if case == "trust_expiry" {
                let v = r.cookies()["better-auth.trust_device"].value.clone();
                let raw = percent_encoding::percent_decode_str(&v)
                    .decode_utf8()
                    .unwrap();
                let id = raw.split_once('!').unwrap().1.split('.').next().unwrap();
                internal(&t)
                    .await
                    .update_verification_by_identifier(
                        id,
                        record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
                    )
                    .await
                    .unwrap();
            }
            if case == "signout" {
                ok(&t.post("/sign-out", json!({})).headers(&trusted).await);
            }
            let renew = ok(&t.post("/sign-in/email", creds(&t)).headers(&trusted).await);
            if case == "trust_expiry" {
                assert_eq!(renew["twoFactorRedirect"], true)
            } else {
                assert!(renew["token"].is_string());
                let replay = t.post("/sign-in/email", creds(&t)).headers(&trusted).await;
                assert_eq!(ok(&replay)["twoFactorRedirect"], true)
            }
        }
        "cookie_age" | "cookie_default" | "methods" => {
            let r = login(&t).await;
            assert_eq!(ok(&r)["twoFactorMethods"], json!(["totp", "otp"]));
            assert_eq!(
                r.cookies()["better-auth.two_factor"].max_age,
                Some(if case == "cookie_age" { 90 } else { 600 })
            )
        }
        "imported" => {
            let raw = b"12345678901234567890";
            let key = better_auth::cookies::secret_key(context(&t).await.as_ref());
            let encrypted = better_auth_crypto::symmetric_encrypt(
                &key,
                &format!(
                    "base32:{}",
                    data_encoding::BASE32_NOPAD.encode(raw).to_lowercase()
                ),
            )
            .unwrap();
            t.db()
                .await
                .update(UpdateArgs::new(
                    "twoFactor",
                    [Where::eq("userId", uid)],
                    record! {"secret"=>encrypted},
                ))
                .await
                .unwrap();
            let value = totp::Totp::default()
                .generate(raw, Utc::now().timestamp() as u64)
                .unwrap();
            ok(&code(&t, &challenge(&t).await, TOTP, &value).await);
        }
        _ => {
            let pending = challenge(&t).await;
            send(&t, &pending).await;
            if case == "hashed_wrong" {
                assert_eq!(code(&t, &pending, OTP, "bad").await.code(), "INVALID_CODE")
            }
            ok(&code(&t, &pending, OTP, &i.code()).await);
        }
    }
}
cases!(config,
    pending: "pending",
    custom_issuer: "issuer_request",
    default_issuer: "app_name",
    enroll_totp: "enroll",
    methods: "methods",
    missing_cookie: "missing",
    invalid_totp: "bad",
    regenerate: "regenerate",
    backup_login: "backup",
    trust_device: "trusted",
    disable: "disable",
    otp_only: "otp_only",
    missing_otp: "otp_missing",
    disabled_totp: "totp_disabled",
    preserve_totp: "preserve",
    otp_disable: "otp_disable",
    view_codes: "view",
    repeat_regeneration: "repeat",
    hidden_endpoint: "hidden",
    trust_expiry: "trust_expiry",
    trust_signout: "signout",
    trust_revoked: "revoke_trust",
    trust_age: "trust_age",
    trust_default: "trust_default",
    challenge_age: "cookie_age",
    challenge_default: "cookie_default",
    table_name: "table",
    issuer: "issuer",
    hashed: "hashed",
    invalid_hashed: "hashed_wrong",
    encrypted: "encrypted",
    custom_hashing: "custom",
    null_verified: "null_verified",
    imported_secret: "imported",
    restart: "restart",
    otp_fallback: "fallback",
    passwordless: "passwordless",
    passwordless_credentials: "passwordless_credential",
    passwordless_long: "passwordless_long",
    invalid_password: "wrong_password",
    long_password: "long_enable",
    long_uri: "long_uri",
    backup_plain: "plain",
    backup_encrypted: "backup_encrypted",
    backup_custom: "custom_backup",
    not_enabled: "not_enabled",
    revoked: "revoked",
    already_configured: "duplicate",
);
#[test]
fn rfc6238() {
    use totp::{Algorithm::*, Totp};
    for (algorithm, n, expected) in [
        (Sha1, 20, "94287082"),
        (Sha256, 32, "46119246"),
        (Sha512, 64, "90693936"),
    ] {
        let config = Totp {
            algorithm,
            digits: 8,
            ..Default::default()
        };
        let secret = "1234567890".repeat(7);
        assert_eq!(
            config.generate(&secret.as_bytes()[..n], 59).unwrap(),
            expected
        );
        assert_eq!(
            config
                .verify(&secret.as_bytes()[..n], expected, 60)
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            config
                .verify(&secret.as_bytes()[..n], expected, 90)
                .unwrap(),
            None
        )
    }
}

async fn rotate_session(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.skip_verification_on_enable = false;
    let mut opts = options(p);
    opts.session.model.additional_fields.insert(
        "deviceKey".into(),
        better_auth_core::db::DBFieldAttribute::string()
            .unique()
            .default_fn(|| better_auth_crypto::generate_id(None).into()),
    );
    let t = Box::pin(get_test_instance(opts)).await;
    let signed = t.sign_in_with_test_user().await;
    let mut h = signed.headers;
    let password = json!({"password":t.test_user.password});
    let enrollment = if case == "totp" {
        ok(&t.post(ENABLE, password.clone()).headers(&h).await)
    } else if case == "disable" {
        let r = t
            .post(
                ENABLE,
                json!({"password":t.test_user.password,"method":"otp"}),
            )
            .headers(&h)
            .await;
        ok(&r);
        cookie_setter(&mut h, &r);
        Value::Null
    } else {
        Value::Null
    };
    let s = ok(&t.get("/get-session").headers(&h).await);
    let id = s["session"]["id"].as_str().unwrap();
    t.db()
        .await
        .update(UpdateArgs::new(
            "session",
            [Where::eq("id", id)],
            record! {"createdAt"=>Utc::now()-Duration::days(2)},
        ))
        .await
        .unwrap();
    let old = ok(&t.get("/get-session").headers(&h).await);
    let r = match case {
        "totp" => code(&t, &h, TOTP, &current(&enrollment)).await,
        "otp" => {
            send(&t, &h).await;
            code(&t, &h, OTP, &i.code()).await
        }
        _ => t.post(DISABLE, password).headers(&h).await,
    };
    ok(&r);
    cookie_setter(&mut h, &r);
    let new = ok(&t.get("/get-session").headers(&h).await);
    assert_eq!(old["session"]["createdAt"], new["session"]["createdAt"]);
    assert_ne!(old["session"]["token"], new["session"]["token"]);
    assert!(new["session"]["deviceKey"].is_string());
    assert_ne!(old["session"]["deviceKey"], new["session"]["deviceKey"]);
}
cases!(rotate_session,
    preserve_age_on_disable: "disable",
    preserve_age_on_otp: "otp",
    preserve_age_on_totp: "totp",
);

#[tokio::test]
async fn cached_session_reads_newly_enabled_factor() {
    let mut o = options(plugin(&Inbox::default()));
    o.session.cookie_cache.enabled = Some(true);
    let t = Box::pin(get_test_instance(o)).await;
    let stale = t.sign_in_with_test_user().await;
    enroll(&t).await;
    let response = t
        .post(GENERATE, json!({"password":t.test_user.password}))
        .headers(&stale.headers)
        .await;
    assert_eq!(ok(&response)["backupCodes"].as_array().unwrap().len(), 10);
    assert!(
        ok(&t.get("/get-session").headers(&stale.headers).await)
            .get("twoFactorRedirect")
            .is_none()
    );
}
