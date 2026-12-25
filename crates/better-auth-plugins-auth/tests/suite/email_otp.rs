use super::super::*;
#[tokio::test]
async fn sends_then_verifies() {
    let i = Inbox::default();
    let t = instance(EmailOtpPlugin::new(i.send())).await;
    ok(&t
        .post(
            "/email-otp/send-verification-otp",
            json!({"email":t.test_user.email,"type":"sign-in"}),
        )
        .await);
    let b = json!({"email":t.test_user.email,"otp":i.code(),"type":"sign-in"});
    ok(&t.post("/email-otp/check-verification-otp", b.clone()).await);
    assert!(ok(&t.post("/sign-in/email-otp", b).await)["token"].is_string())
}
mod attempts;
const SEND: &str = "/email-otp/send-verification-otp";
const CHECK: &str = "/email-otp/check-verification-otp";
const SIGN: &str = "/sign-in/email-otp";
const VERIFY: &str = "/email-otp/verify-email";
const REQUEST: &str = "/email-otp/request-password-reset";
const RESET: &str = "/email-otp/reset-password";
const CHANGE: &str = "/email-otp/change-email";
const REQUEST_CHANGE: &str = "/email-otp/request-email-change";
const NEW: &str = "other@example.org";
#[tokio::test]
async fn alternate_signup_route_sends_verification() {
    struct AlternateSignup;
    impl Plugin for AlternateSignup {
        fn id(&self) -> &str {
            "alternate-signup"
        }
        fn endpoints(&self) -> indexmap::IndexMap<String, EndpointDef> {
            let mut signup = better_auth::api::routes::sign_up::sign_up_email();
            signup.path = Some("/sign-up/custom".into());
            indexmap::IndexMap::from([("customSignup".into(), signup)])
        }
    }
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    p.send_verification_on_sign_up = true;
    let mut o = options(p);
    o.plugins.push(Arc::new(AlternateSignup));
    let t = Box::pin(get_test_instance(o)).await;
    let before = i.len();
    ok(&t
        .post(
            "/sign-up/custom",
            json!({"name":"New","email":NEW,"password":t.test_user.password}),
        )
        .await);
    assert_eq!(i.len(), before + 1);
    assert_eq!(i.last().purpose, "email-verification");
    assert_eq!(i.last().destination, NEW);
}

#[tokio::test]
async fn mixed_case_stored_email_cannot_be_its_own_change_target() {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    p.change_email = true;
    let t = instance(p).await;
    let s = t.sign_in_with_test_user().await;
    t.db()
        .await
        .update(UpdateArgs::new(
            "user",
            [Where::eq("id", s.user_id())],
            record! {"email"=>t.test_user.email.to_uppercase()},
        ))
        .await
        .unwrap();
    for path in [REQUEST_CHANGE, CHANGE] {
        let r = t
            .post(path, json!({"newEmail":t.test_user.email}))
            .headers(&s.headers)
            .await;
        assert_eq!(r.status(), 400);
        assert_eq!(r.json()["message"], "Email is the same");
    }
    assert_eq!(i.len(), 0);
}
fn body(e: &str, t: &str) -> Value {
    json!({"email":e,"type":t})
}
async fn send(t: &TestInstance, e: &str, kind: &str) {
    assert_eq!(ok(&t.post(SEND, body(e, kind)).await)["success"], true)
}
async fn flow(case: &str) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    if case == "expired" {
        p.expires_in = -1
    }
    if case == "custom" {
        p.otp_length = 8
    }
    if case == "generator" {
        p.generate_otp = Some(AsyncCallback::from_async(|_| async { Ok("abc123".into()) }))
    }
    p.send_verification_on_sign_up = matches!(case, "on_signup" | "override_both" | "veto_signup");
    p.override_default_email_verification = case.starts_with("override");
    p.disable_sign_up = matches!(case, "disabled" | "enumeration" | "unregistered");
    p.reuse = case.starts_with("reuse");
    p.store_otp = match case {
        "reuse_hash" => Storage::Hashed,
        "reuse_custom" => custom_hash(),
        _ => Storage::Plain,
    };
    let mut opts = options(p);
    let events = Arc::new(Mutex::new(vec![]));
    if case.starts_with("override") {
        opts.email_verification.send_on_sign_up = Some(true);
        let after = events.clone();
        opts.email_verification.after_email_verification =
            Some(AsyncCallback::from_async(move |e: UserEvent| {
                after.lock().unwrap().push(e.user.email);
                async { Ok(()) }
            }))
    }
    if case.starts_with("veto") {
        veto(&mut opts)
    }
    if case == "gate" {
        deny_method(&mut opts, ValidateUserInfoMethod::EmailOtp)
    }
    if matches!(case, "fields" | "protected") {
        extra_fields(&mut opts)
    }
    if matches!(case, "navigate" | "cross" | "server") {
        opts.advanced.disable_csrf_check = Some(false);
        opts.advanced.disable_origin_check = Some(false)
    }
    if matches!(case, "auto" | "leftover") {
        opts.email_verification.auto_sign_in_after_verification = Some(true)
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let e = &t.test_user.email;
    if matches!(
        case,
        "invalid_email" | "change_type" | "navigate" | "cross" | "server" | "veto_issue"
    ) {
        let v = match case {
            "invalid_email" => body("no", "sign-in"),
            "change_type" => body(e, "change-email"),
            _ => body(e, "sign-in"),
        };
        let req = t.post(SEND, v);
        let r = match case {
            "navigate" => {
                req.header("sec-fetch-site", "cross-site")
                    .header("sec-fetch-mode", "navigate")
                    .await
            }
            "cross" => req.header("origin", "https://foreign.example").await,
            _ => req.await,
        };
        assert_eq!(
            r.status(),
            match case {
                "navigate" | "cross" => 403,
                "server" => 200,
                "veto_issue" => 500,
                _ => 400,
            }
        );
        assert_eq!(i.len(), usize::from(case == "server"));
        return;
    }
    if matches!(case, "on_signup" | "veto_signup" | "default") || case.starts_with("override") {
        let before = i.len();
        ok(&signup(&t, json!({})).await);
        if matches!(case, "veto_signup" | "default") {
            assert_eq!(i.len(), 0);
            return;
        }
        assert_eq!(i.len(), before + 1);
        assert_eq!(i.last().destination, NEW);
        assert_eq!(i.last().purpose, "email-verification");
        ok(&t.post(VERIFY, json!({"email":NEW,"otp":i.code()})).await);
        if case.starts_with("override") {
            assert_eq!(events.lock().unwrap().as_slice(), [NEW]);
        }
        return;
    }
    if matches!(
        case,
        "disabled" | "enumeration" | "unregistered" | "no_email"
    ) {
        let kind = if case == "no_email" {
            "email-verification"
        } else {
            "sign-in"
        };
        send(&t, NEW, kind).await;
        assert_eq!(i.len(), 0);
        assert!(stored(&t, &format!("{kind}-otp-{NEW}")).await.is_none());
        if case == "enumeration" {
            for addr in [NEW, e] {
                assert_eq!(
                    t.post(SIGN, json!({"email":addr,"otp":"x"})).await.code(),
                    "INVALID_OTP"
                )
            }
        }
        if case == "disabled" {
            send(&t, e, kind).await;
            assert_eq!(i.len(), 1)
        }
        return;
    }
    let verify = matches!(
        case,
        "verify" | "auto" | "verify_race" | "leftover" | "latest" | "different_session"
    );
    let kind = if verify {
        "email-verification"
    } else {
        "sign-in"
    };
    let address = match case {
        "signup" | "image" | "fields" | "protected" | "gate" => NEW,
        "upper" => "OTHER@EXAMPLE.ORG",
        "mixed" => "OtHeR@eXaMpLe.OrG",
        _ => e,
    };
    let id = format!("{kind}-otp-{}", address.to_lowercase());
    if case == "different_session" {
        ok(&signup(&t, json!({})).await);
    }
    send(&t, address, kind).await;
    let first = i.code();
    assert_eq!(i.last().destination, address.to_lowercase());
    if case == "custom" {
        assert_eq!(first.len(), 8)
    }
    if case == "generator" {
        assert_eq!(first, "abc123")
    }
    if case == "reuse_expired" {
        internal(&t)
            .await
            .update_verification_by_identifier(
                &id,
                record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
            )
            .await
            .unwrap();
    }
    if case.starts_with("reuse") || matches!(case, "cap" | "wrong" | "latest" | "resend") {
        let n = match case {
            "reuse_exhausted" | "cap" => 3,
            "wrong" | "resend" => 1,
            _ => 0,
        };
        for _ in 0..n {
            assert_eq!(
                t.post(SIGN, json!({"email":address,"otp":"bad"}))
                    .await
                    .code(),
                "INVALID_OTP"
            )
        }
        if case == "cap" {
            assert_eq!(
                t.post(SIGN, json!({"email":address,"otp":first}))
                    .await
                    .code(),
                "TOO_MANY_ATTEMPTS"
            );
            assert!(stored(&t, &id).await.is_none());
            return;
        }
        if case != "wrong" {
            send(&t, address, kind).await;
            assert_eq!(i.code() == first, case == "reuse")
        }
    }
    let path = if verify { VERIFY } else { SIGN };
    let b = json!({"email":address.to_lowercase(),"otp":i.code(),"name":"Name","image":"https://example.org/a","city":"Madrid","protected":"bad"});
    if case.ends_with("race") {
        let req = || t.post(path, b.clone()).into_future();
        let (a, b) = tokio::join!(req(), req());
        assert_ne!(a.is_ok(), b.is_ok());
        return;
    }
    let r = if case == "different_session" {
        let other = t.sign_in_with_user(NEW, &t.test_user.password).await;
        let r = t.post(path, b.clone()).headers(&other.headers).await;
        assert_eq!(
            ok(&t.get("/get-session").headers(&other.headers).await)["user"]["emailVerified"],
            false
        );
        r
    } else {
        t.post(path, b.clone()).await
    };
    match case {
        "expired" => {
            assert_eq!(r.code(), "OTP_EXPIRED");
            return;
        }
        "gate" => {
            assert_eq!(r.code(), "DENIED");
            return;
        }
        _ => {}
    }
    let result = ok(&r);
    assert_eq!(result["user"]["emailVerified"], true);
    assert_eq!(result["user"]["email"], address.to_lowercase());
    if matches!(case, "image" | "signup") {
        assert_eq!(result["user"]["name"], "Name");
        assert_eq!(result["user"]["image"], b["image"])
    }
    if matches!(case, "fields" | "protected") {
        assert_eq!(result["user"]["city"], "Madrid");
        assert_eq!(result["user"]["protected"], "default")
    }
    if case == "adopt" {
        assert!(!login(&t).await.is_ok())
    }
    if case == "auto" {
        assert!(result["token"].is_string())
    }
    if case == "leftover" {
        send(&t, e, kind).await;
        let r = t.post(VERIFY, json!({"email":e,"otp":i.code()})).await;
        assert!(ok(&r)["token"].is_null());
        assert!(r.set_cookie().is_empty())
    }
    assert!(stored(&t, &id).await.is_none());
    assert_eq!(t.post(path, b).await.code(), "INVALID_OTP");
}
cases!(flow,
    verify_email: "verify",
    adopt_unverified: "adopt",
    otp_signup: "signup",
    gate: "gate",
    name_and_image: "image",
    upper: "upper",
    mixed_case: "mixed",
    send_on_signup: "on_signup",
    invalid_email: "invalid_email",
    reject_change_type: "change_type",
    expired: "expired",
    automatic_session: "auto",
    already_verified: "leftover",
    custom_length: "custom",
    disabled: "disabled",
    enumeration: "enumeration",
    unknown_signin: "unregistered",
    latest: "latest",
    cap: "cap",
    custom_generator: "generator",
    override_signup: "override_signup",
    default_verification: "default",
    override_once: "override_both",
    extra_fields_signup: "fields",
    protected_input: "protected",
    concurrent_signin: "signin_race",
    concurrent_verify: "verify_race",
    wrong_then_correct: "wrong",
    reuse: "reuse",
    reuse_expired: "reuse_expired",
    reuse_hash: "reuse_hash",
    reuse_custom: "reuse_custom",
    unknown_email: "no_email",
    reuse_exhausted: "reuse_exhausted",
    different_session: "different_session",
    navigation: "navigate",
    foreign_origin: "cross",
    server: "server",
    resend_wrong: "resend",
    veto_signin: "veto_issue",
    veto_signup: "veto_signup",
);
async fn storage((mode, hash): (Storage, bool)) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    p.store_otp = mode;
    let t = instance(p).await;
    let e = &t.test_user.email;
    let code = api(&t, "createVerificationOTP", body(e, "sign-in")).await;
    assert_eq!(code.as_str().unwrap().len(), 6);
    assert_eq!(i.len(), 0);
    let get = || {
        t.call(
            "getVerificationOTP",
            ApiInput::new()
                .query("email", e.clone())
                .query("type", "sign-in"),
        )
    };
    let r = get().await;
    if hash {
        assert_eq!(r.unwrap_err().as_api_error().unwrap().status, 400)
    } else {
        assert_eq!(r.unwrap().json()["otp"], code)
    }
    ok(&t.post(SIGN, json!({"email":e,"otp":code})).await);
    assert!(get().await.unwrap().json()["otp"].is_null());
}
cases!(storage,
    server_plain: (Storage::Plain,false),
    server_encrypted: (Storage::Encrypted,false),
    server_hashed: (Storage::Hashed,true),
    server_custom_hash: (custom_hash(),true),
    server_custom_cipher: (custom_encryption(),false),
);
async fn reset(case: &str) {
    let i = Inbox::default();
    let p = EmailOtpPlugin::new(i.send());
    let mut opts = options(p);
    opts.email_and_password.revoke_sessions_on_password_reset = Some(true);
    let calls = Arc::new(Mutex::new(vec![]));
    let events = calls.clone();
    let throws = case == "throw";
    opts.email_and_password.on_password_reset =
        Some(AsyncCallback::from_async(move |v: UserEvent| {
            events.lock().unwrap().push(v.user.email);
            async move {
                if throws {
                    return Err(better_auth::Error::msg("callback error"));
                }
                Ok(())
            }
        }));
    if case == "update_veto" {
        opts.database_hooks.user.update.before = Some(AsyncCallback::from_async(|_| async {
            Ok(HookDecision::Cancel)
        }))
    }
    if case == "revoke_veto" {
        opts.database_hooks.session.delete.before = Some(AsyncCallback::from_async(|_| async {
            Err(better_auth::Error::msg("session store unavailable"))
        }))
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let s = t.sign_in_with_test_user().await;
    let e = &t.test_user.email;
    if case == "passwordless" {
        internal(&t)
            .await
            .delete_accounts(s.user_id())
            .await
            .unwrap()
    }
    let address = if case == "uppercase" {
        e.to_uppercase()
    } else {
        e.clone()
    };
    let path = if case == "legacy" {
        "/forget-password/email-otp"
    } else {
        REQUEST
    };
    ok(&t.post(path, json!({"email":address})).await);
    let b = json!({"email":e,"otp":i.code(),"password":"changed-password"});
    if case == "short" {
        let mut bad = b.clone();
        bad["password"] = "short".into();
        assert_eq!(t.post(RESET, bad).await.code(), "PASSWORD_TOO_SHORT")
    }
    if case == "cap" {
        let mut bad = b.clone();
        bad["otp"] = "bad".into();
        for _ in 0..3 {
            assert_eq!(t.post(RESET, bad.clone()).await.code(), "INVALID_OTP")
        }
        assert_eq!(t.post(RESET, b).await.code(), "TOO_MANY_ATTEMPTS");
        return;
    }
    let r = t.post(RESET, b.clone()).await;
    if case.ends_with("veto") {
        assert!(!r.is_ok());
        ok(&login(&t).await);
        assert!(
            stored(&t, &format!("forget-password-otp-{e}"))
                .await
                .is_some()
        );
        assert!(
            internal(&t)
                .await
                .find_session(s.token())
                .await
                .unwrap()
                .is_some()
        );
        return;
    }
    if throws {
        assert_eq!(r.status(), 500)
    } else {
        ok(&r);
    }
    assert_eq!(calls.lock().unwrap().as_slice(), [e.as_str()]);
    assert!(
        internal(&t)
            .await
            .find_session(s.token())
            .await
            .unwrap()
            .is_none()
    );
    let auth = t.sign_in_with_user(e, "changed-password").await;
    assert_eq!(auth.user()["emailVerified"], true);
    assert_eq!(t.post(RESET, b).await.code(), "INVALID_OTP")
}
cases!(reset,
    reset_password: "reset",
    legacy_reset: "legacy",
    revocation_failure: "revoke_veto",
    callback_failure: "throw",
    mark_failure: "update_veto",
    short_password: "short",
    passwordless_reset: "passwordless",
    uppercase_reset: "uppercase",
    reset_cap: "cap",
);
async fn change(case: &str) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    p.change_email = case != "disabled";
    p.verify_current_email = case.starts_with("current");
    let mut o = options(p);
    if case == "veto" {
        veto(&mut o)
    }
    let events = Arc::new(Mutex::new(vec![]));
    for slot in [
        &mut o.email_verification.before_email_verification,
        &mut o.email_verification.after_email_verification,
    ] {
        let events = events.clone();
        *slot = Some(AsyncCallback::from_async(move |event: UserEvent| {
            events.lock().unwrap().push(event.user.email);
            async { Ok(()) }
        }))
    }
    let t = Box::pin(get_test_instance(o)).await;
    let e = &t.test_user.email;
    let s = t.sign_in_with_test_user().await;
    let mut b = json!({"newEmail":if case=="same"{e}else{NEW}});
    if case.starts_with("current") && case != "current_missing" {
        if case != "current_none" {
            send(&t, e, "email-verification").await;
            b["otp"] = i.code().into()
        }
        if case == "current_bad" || case == "current_none" {
            b["otp"] = "bad".into()
        }
        if case == "current_expired" {
            internal(&t)
                .await
                .update_verification_by_identifier(
                    &format!("email-verification-otp-{e}"),
                    record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
                )
                .await
                .unwrap();
        }
    }
    if case == "taken" {
        ok(&signup(&t, json!({})).await);
    }
    let req = t.post(REQUEST_CHANGE, b.clone());
    let r = match case {
        "missing" => req.await,
        "invalid" => req.bearer("invalid").await,
        _ => req.headers(&s.headers).await,
    };
    if matches!(case, "missing" | "invalid") {
        assert_eq!(r.status(), 401);
        return;
    }
    if case == "current_missing" {
        assert_eq!(
            r.json()["message"],
            "OTP is required to verify current email"
        );
    }
    if matches!(
        case,
        "same"
            | "disabled"
            | "current_missing"
            | "current_bad"
            | "current_none"
            | "current_expired"
    ) {
        assert_eq!(r.status(), 400);
        return;
    }
    ok(&r);
    if matches!(case, "taken" | "veto") {
        assert_eq!(i.len(), 0);
        return;
    }
    let code = i.code();
    assert_eq!(i.last().purpose, "change-email");
    if case == "expired" {
        internal(&t)
            .await
            .update_verification_by_identifier(
                &format!("change-email-otp-{}:{NEW}", s.user_id()),
                record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
            )
            .await
            .unwrap();
    }
    b["otp"] = if case == "bad" {
        "bad".into()
    } else {
        code.into()
    };
    if case == "different" {
        b["newEmail"] = "someone@example.org".into()
    }
    let req = t.post(CHANGE, b);
    let r = match case {
        "anonymous" => req.await,
        "bogus" => req.bearer("bogus").await,
        "other" | "both" => {
            let r = signup(&t, json!({"email":"third@example.org"})).await;
            let h = cookies(&r);
            if case == "both" {
                ok(&t
                    .post(REQUEST_CHANGE, json!({"newEmail":NEW}))
                    .headers(&h)
                    .await);
            }
            req.headers(&h).await
        }
        _ => req.headers(&s.headers).await,
    };
    match case {
        "anonymous" | "bogus" => assert_eq!(r.status(), 401),
        "different" | "other" | "both" | "bad" => assert_eq!(r.code(), "INVALID_OTP"),
        "expired" => assert_eq!(r.code(), "OTP_EXPIRED"),
        _ => {
            ok(&r);
            assert_eq!(events.lock().unwrap().as_slice(), [e.as_str(), NEW]);
            assert_eq!(
                ok(&t.get("/get-session").headers(&cookies(&r)).await)["user"]["email"],
                NEW
            )
        }
    }
}
cases!(change,
    change_email: "change",
    missing_session: "missing",
    invalid_session: "invalid",
    change_disabled: "disabled",
    same_address: "same",
    taken_address: "taken",
    current_missing: "current_missing",
    current_wrong: "current_bad",
    current_none: "current_none",
    current_expired: "current_expired",
    current_correct: "current_ok",
    anonymous_change: "anonymous",
    invalid_change: "bogus",
    different_address: "different",
    bad_change: "bad",
    expired_change: "expired",
    different_account: "other",
    both_accounts: "both",
    change_veto: "veto",
);

async fn rate_limit(path: &str) {
    let i = Inbox::default();
    let mut plugin = EmailOtpPlugin::new(i.send());
    plugin.rate_limit.window = 1;
    let mut opts = options(plugin);
    opts.rate_limit.enabled = Some(true);
    let t = Box::pin(get_test_instance(opts)).await;
    let req = || {
        t.post(
            path,
            json!({"email":t.test_user.email,"type":"sign-in","otp":"12312"}),
        )
    };
    for n in 0..10 {
        assert_eq!(req().await.status() == 429, n >= 3);
    }
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    assert_ne!(req().await.status(), 429);
}
cases!(rate_limit,
    rate_limit_send: SEND,
    rate_limit_sign_in: SIGN,
    rate_limit_verify: VERIFY,
);
