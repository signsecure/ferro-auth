use super::super::*;
const PHONE: &str = "+1234567890";
#[tokio::test]
async fn mixed_user_update_preserves_verified_phone() {
    let t = instance(PhoneNumberPlugin::default()).await;
    let s = t.sign_in_with_test_user().await;
    let db = internal(&t).await;
    db.update_user(
        s.user_id(),
        record! {"phoneNumber"=>PHONE, "phoneNumberVerified"=>true},
    )
    .await
    .unwrap();
    ok(&t
        .post(
            "/update-user",
            json!({"name":"Updated","phoneNumber":"+1999999999"}),
        )
        .headers(&s.headers)
        .await);
    let user = db.find_user_by_id(s.user_id()).await.unwrap().unwrap();
    assert_eq!(user.name, "Updated");
    assert_eq!(user.additional_fields["phoneNumber"], PHONE);
    assert_eq!(user.additional_fields["phoneNumberVerified"], true);

    // Exercise the database hook directly, bypassing the profile input parser.
    use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
    let mut ctx = AuthEndpointContext::new(context(&t).await);
    ctx.path = "/sync-profile".into();
    let user = run_with_endpoint_context(
        Arc::new(ctx),
        db.update_user(
            s.user_id(),
            record! {"name"=>"Synced", "phoneNumber"=>"+1999999999"},
        ),
    )
    .await
    .unwrap();
    assert_eq!(user.name, "Synced");
    assert_eq!(user.additional_fields["phoneNumber"], PHONE);
    assert_eq!(user.additional_fields["phoneNumberVerified"], true);
}

#[tokio::test]
async fn sms_failure_does_not_change_recovery_or_signin_response() {
    let fired = Arc::new(Mutex::new(Vec::new()));
    let calls = fired.clone();
    let fail = AsyncCallback::from_async(move |d: Delivery| {
        calls.lock().unwrap().push(d.purpose);
        async { Err(better_auth::Error::msg("sms unavailable")) }
    });
    let t = instance(PhoneNumberPlugin {
        send_otp: Some(fail.clone()),
        send_password_reset_otp: Some(fail),
        require_verification: true,
        ..Default::default()
    })
    .await;
    let s = t.sign_in_with_test_user().await;
    let db = internal(&t).await;
    let absent = ok(&t.post(REQUEST, request()).await);
    db.update_user(
        s.user_id(),
        record! {"phoneNumber"=>PHONE,"phoneNumberVerified"=>true},
    )
    .await
    .unwrap();
    assert_eq!(ok(&t.post(REQUEST, request()).await), absent);
    db.update_user(s.user_id(), record! {"phoneNumberVerified"=>false})
        .await
        .unwrap();
    let r = t
        .post(
            SIGN,
            json!({"phoneNumber":PHONE,"password":t.test_user.password}),
        )
        .await;
    assert_eq!(r.code(), "PHONE_NUMBER_NOT_VERIFIED");
    assert_eq!(*fired.lock().unwrap(), ["reset-password", "phone-number"]);
}
#[tokio::test]
async fn binds_verified_number() {
    let i = Inbox::default();
    let t = instance(PhoneNumberPlugin {
        send_otp: Some(i.send()),
        ..Default::default()
    })
    .await;
    let s = t.sign_in_with_test_user().await;
    ok(&t
        .post("/phone-number/send-otp", json!({"phoneNumber":PHONE}))
        .await);
    let b = json!({"phoneNumber":PHONE,"code":i.code(),"updatePhoneNumber":true});
    assert_eq!(
        ok(&t.post("/phone-number/verify", b).headers(&s.headers).await)["user"]["phoneNumberVerified"],
        true
    );
}
const SEND: &str = "/phone-number/send-otp";
const VERIFY: &str = "/phone-number/verify";
const SIGN: &str = "/sign-in/phone-number";
const REQUEST: &str = "/phone-number/request-password-reset";
const RESET: &str = "/phone-number/reset-password";
const ID: &str = "phone-number-otp-+1234567890";
fn plugin(i: &Inbox) -> PhoneNumberPlugin {
    PhoneNumberPlugin {
        send_otp: Some(i.send()),
        send_password_reset_otp: Some(i.send()),
        sign_up_on_verification: Some(Arc::new(|s| format!("{s}@example.org"))),
        ..Default::default()
    }
}
fn request() -> Value {
    json!({"phoneNumber":PHONE})
}
fn verify(code: &str) -> Value {
    json!({"phoneNumber":PHONE,"code":code})
}
async fn send(t: &TestInstance) {
    assert_eq!(ok(&t.post(SEND, request()).await)["message"], "code sent")
}
async fn flow(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    if case == "expired" {
        p.expires_in = -1
    }
    if case == "zero" {
        p.allowed_attempts = 0
    }
    if case == "no_signup" {
        p.sign_up_on_verification = None
    }
    if case == "no_delivery" {
        p.send_otp = None
    }
    if case == "invalid_number" {
        p.phone_number_validator = Some(AsyncCallback::from_async(|_| async { Ok(false) }))
    }
    if case == "given_name" {
        p.get_temp_name = Some(Arc::new(|_| "Phone User".into()))
    }
    if case.starts_with("custom") {
        p.verify_otp = Some(AsyncCallback::from_async(|d: Delivery| async move {
            Ok(d.code == "provider")
        }))
    }
    if matches!(case, "error" | "background") {
        p.send_otp = Some(AsyncCallback::from_async(|_| async {
            Err(better_auth::Error::msg("sms unavailable"))
        }))
    }
    let events = Arc::new(Mutex::new(vec![]));
    let calls = events.clone();
    p.callback_on_verification = Some(AsyncCallback::from_async(move |v: UserEvent| {
        calls.lock().unwrap().push(v.user.id);
        async { Ok(()) }
    }));
    let mut opts = options(p);
    if case == "dispatch_panic" {
        opts.advanced.background_tasks =
            Some(Callback(Arc::new(|_| panic!("scheduler unavailable"))));
    }
    if case == "background" {
        opts.advanced.background_tasks = Some(Callback(Arc::new(|task| {
            tokio::spawn(task);
        })))
    }
    if case == "gate" {
        deny_method(&mut opts, ValidateUserInfoMethod::PhoneNumber)
    }
    if case == "extra" {
        extra_fields(&mut opts)
    }
    if case == "veto" {
        veto(&mut opts)
    }
    if case == "secondary" {
        secondary(&mut opts);
    }
    let t = Box::pin(get_test_instance(opts)).await;
    if matches!(
        case,
        "error" | "background" | "dispatch_panic" | "invalid_number" | "no_delivery" | "veto"
    ) {
        let r = t.post(SEND, request()).await;
        assert_eq!(
            r.status(),
            match case {
                "no_delivery" => 501,
                "invalid_number" => 400,
                "background" | "dispatch_panic" => 200,
                _ => 500,
            }
        );
        if case != "dispatch_panic" {
            assert_eq!(i.len(), 0);
        }
        return;
    }
    if case == "hidden" {
        assert_eq!(
            t.post("/phone-number/consume-otp", verify("provider"))
                .await
                .status(),
            404
        );
        return;
    }
    if !case.starts_with("custom") || case == "custom_override" {
        send(&t).await;
        assert_eq!(i.last().destination, PHONE);
        assert_eq!(i.code().len(), 6)
    }
    if case == "latest" {
        let original = i.code();
        send(&t).await;
        assert_ne!(original, i.code());
        assert_eq!(
            t.post(VERIFY, verify(&original)).await.code(),
            "INVALID_OTP"
        )
    }
    if case == "isolated" {
        ok(&t
            .post(REQUEST, json!({"phoneNumber":format!("{PHONE}-otp")}))
            .await);
        assert!(stored(&t, ID).await.is_some())
    }
    let mut b = verify(&if case.starts_with("custom") && case != "custom_bad" {
        "provider".to_string()
    } else if case == "custom_bad" {
        "bad".to_string()
    } else {
        i.code()
    });
    if case == "consume" || case == "custom_consume" {
        assert_eq!(api(&t, "consumePhoneNumberOTP", b).await["status"], true);
        assert!(stored(&t, ID).await.is_none());
        assert!(
            internal(&t)
                .await
                .find_user_by_email(&format!("{PHONE}@example.org"), false)
                .await
                .unwrap()
                .is_none()
        );
        return;
    }
    if case == "concurrent" {
        let req = || t.post(VERIFY, b.clone()).into_future();
        let (a, b) = tokio::join!(req(), req());
        assert_ne!(a.is_ok(), b.is_ok());
        return;
    }
    if matches!(case, "zero" | "cap" | "corrupt" | "counter") {
        if case == "corrupt" {
            internal(&t)
                .await
                .update_verification_by_identifier(
                    ID,
                    record! {"value"=>format!("{}:oops",i.code())},
                )
                .await
                .unwrap();
        }
        if case != "zero" {
            for n in 1..=3 {
                assert_eq!(t.post(VERIFY, verify("bad")).await.code(), "INVALID_OTP");
                assert!(
                    stored(&t, ID)
                        .await
                        .unwrap()
                        .value
                        .ends_with(&format!(":{n}"))
                )
            }
        }
        assert_eq!(t.post(VERIFY, b).await.code(), "TOO_MANY_ATTEMPTS");
        return;
    }
    if case == "extra" {
        b["city"] = "Madrid".into();
        b["protected"] = "bad".into()
    }
    if case == "disable_session" {
        b["disableSession"] = true.into()
    }
    let update = matches!(
        case,
        "custom_update"
            | "update"
            | "disassociate"
            | "release"
            | "no_session"
            | "password"
            | "taken"
            | "callback"
    );
    let s = t.sign_in_with_test_user().await;
    if update {
        b["updatePhoneNumber"] = true.into()
    }
    let req = t.post(VERIFY, b.clone());
    let r = if update && case != "no_session" {
        req.headers(&s.headers).await
    } else {
        req.await
    };
    match case {
        "custom_bad" => {
            assert_eq!(r.code(), "INVALID_OTP");
            return;
        }
        "expired" => {
            assert_eq!(r.code(), "OTP_EXPIRED");
            return;
        }
        "no_signup" => {
            assert_eq!(r.code(), "PHONE_NUMBER_NOT_EXIST");
            return;
        }
        "no_session" => {
            assert_eq!(r.status(), 401);
            return;
        }
        "gate" => {
            assert_eq!(r.code(), "DENIED");
            return;
        }
        _ => {}
    }
    let data = ok(&r);
    let u = &data["user"];
    assert_eq!(u["phoneNumberVerified"], true);
    assert_eq!(u["phoneNumber"], PHONE);
    assert_eq!(
        events.lock().unwrap().as_slice(),
        [u["id"].as_str().unwrap()]
    );
    if update {
        assert_eq!(data["token"], s.token())
    }
    if case == "given_name" {
        assert_eq!(u["name"], "Phone User")
    }
    if case == "extra" {
        assert_eq!(u["city"], "Madrid");
        assert_eq!(u["protected"], "default")
    }
    if case == "disable_session" {
        assert!(data["token"].is_null());
        assert!(r.set_cookie().is_empty())
    }
    if case == "password" {
        let auth = ok(&t
            .post(
                SIGN,
                json!({"phoneNumber":PHONE,"password":t.test_user.password}),
            )
            .await);
        assert_eq!(auth["user"]["id"], s.user_id());
    }
    if case == "signin_again" {
        send(&t).await;
        assert_eq!(
            ok(&t.post(VERIFY, verify(&i.code())).await)["user"]["id"],
            u["id"]
        )
    }
    if matches!(case, "disassociate" | "release") {
        ok(&t
            .post("/update-user", json!({"phoneNumber":null}))
            .headers(&s.headers)
            .await);
        let user = &ok(&t.get("/get-session").headers(&s.headers).await)["user"];
        assert!(user["phoneNumber"].is_null());
        assert_eq!(user["phoneNumberVerified"], false)
    }
    if matches!(case, "release" | "taken") {
        let other = signup(&t, json!({})).await;
        send(&t).await;
        b["code"] = i.code().into();
        let r = t.post(VERIFY, b).headers(&cookies(&other)).await;
        if case == "release" {
            assert_eq!(ok(&r)["user"]["id"], ok(&other)["user"]["id"])
        } else {
            assert_eq!(r.code(), "PHONE_NUMBER_EXIST")
        }
        return;
    }
    if !case.starts_with("custom") {
        assert_eq!(t.post(VERIFY, b).await.code(), "OTP_NOT_FOUND")
    }
}
cases!(flow,
    signup_phone: "signup",
    resend: "latest",
    otp_expired: "expired",
    server_consume: "consume",
    reset_isolated: "isolated",
    hidden: "hidden",
    corrupt_attempts: "corrupt",
    zero_attempts: "zero",
    callback: "callback",
    delivery_error: "error",
    background: "background",
    scheduler_failure: "dispatch_panic",
    no_delivery: "no_delivery",
    invalid_number: "invalid_number",
    signin_again: "signin_again",
    password_login: "password",
    attempt_cap: "cap",
    single_winner: "concurrent",
    counter: "counter",
    disassociate: "disassociate",
    reuse_released: "release",
    reject_taken: "taken",
    extra_fields_phone: "extra",
    custom_verify: "custom",
    custom_reject: "custom_bad",
    custom_override: "custom_override",
    custom_update: "custom_update",
    custom_consume: "custom_consume",
    signup_denied: "gate",
    no_signup: "no_signup",
    secondary_storage: "secondary",
    veto_send: "veto",
    disable_session: "disable_session",
    no_session: "no_session",
    temp_name: "given_name",
);
async fn reset(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.require_verification = true;
    let provider = Arc::new(Mutex::new(0));
    let count = provider.clone();
    if case.starts_with("custom") {
        p.verify_otp = Some(AsyncCallback::from_async(move |d: Delivery| {
            *count.lock().unwrap() += 1;
            async move { Ok(d.code == "provider") }
        }))
    }
    let called = Arc::new(Mutex::new(vec![]));
    let calls = called.clone();
    let mut opts = options(p);
    opts.email_and_password.revoke_sessions_on_password_reset =
        Some(case == "revoke" || case == "fail");
    opts.email_and_password.on_password_reset =
        Some(AsyncCallback::from_async(move |e: UserEvent| {
            calls.lock().unwrap().push(e.user.id);
            async { Ok(()) }
        }));
    if case == "fail" {
        opts.database_hooks.session.delete.before = Some(AsyncCallback::from_async(|_| async {
            Err(better_auth::Error::msg("revocation failed"))
        }))
    }
    if case == "veto" {
        veto(&mut opts)
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let s = t.sign_in_with_test_user().await;
    let db = internal(&t).await;
    let verified = !matches!(case, "unverified" | "unverified_new" | "require");
    db.update_user(
        s.user_id(),
        record! {"phoneNumber"=>PHONE,"phoneNumberVerified"=>verified},
    )
    .await
    .unwrap();
    if case == "unverified_new" || case == "new" {
        db.delete_accounts(s.user_id()).await.unwrap()
    }
    if case == "require" {
        let r = t
            .post(
                SIGN,
                json!({"phoneNumber":PHONE,"password":t.test_user.password}),
            )
            .await;
        assert_eq!(r.code(), "PHONE_NUMBER_NOT_VERIFIED");
        assert_eq!(i.len(), 1);
        return;
    }
    ok(&t.post(REQUEST, request()).await);
    if case == "veto" {
        assert_eq!(i.len(), 0);
        return;
    }
    let code = if case == "custom_reject" {
        "bad".into()
    } else if case.starts_with("custom") {
        "provider".into()
    } else if !verified {
        assert_eq!(i.len(), 0);
        stored(&t, &format!("phone-number-reset-{PHONE}"))
            .await
            .unwrap()
            .value
            .split(':')
            .next()
            .unwrap()
            .to_string()
    } else {
        i.code()
    };
    let b = json!({"otp":code,"newPassword":"changed-password","phoneNumber":PHONE});
    if matches!(case, "short" | "custom_short") {
        let mut short = b.clone();
        short["newPassword"] = "x".into();
        assert_eq!(t.post(RESET, short).await.code(), "PASSWORD_TOO_SHORT");
        assert_eq!(*provider.lock().unwrap(), 0)
    }
    if case == "cap" {
        let mut wrong = b.clone();
        wrong["otp"] = "bad".into();
        for _ in 0..3 {
            assert_eq!(t.post(RESET, wrong.clone()).await.code(), "INVALID_OTP")
        }
        assert_eq!(t.post(RESET, b).await.code(), "TOO_MANY_ATTEMPTS");
        return;
    }
    let r = t.post(RESET, b.clone()).await;
    if !verified {
        assert_eq!(r.code(), "PHONE_NUMBER_PENDING_VERIFICATION");
        return;
    }
    if case == "custom_reject" {
        assert_eq!(r.code(), "INVALID_OTP");
        return;
    }
    if case == "fail" {
        assert_eq!(r.status(), 500);
        ok(&login(&t).await);
        assert!(db.find_session(s.token()).await.unwrap().is_some());
        return;
    }
    ok(&r);
    assert_eq!(called.lock().unwrap().as_slice(), [s.user_id()]);
    assert_eq!(
        db.find_session(s.token()).await.unwrap().is_none(),
        case == "revoke"
    );
    let u = t
        .sign_in_with_user(&t.test_user.email, "changed-password")
        .await;
    assert_eq!(u.user_id(), s.user_id());
    if case.starts_with("custom") {
        assert_eq!(*provider.lock().unwrap(), 1)
    } else {
        assert!(!t.post(RESET, b).await.is_ok())
    }
}
cases!(reset,
    reset_cap: "cap",
    reset_existing: "verified",
    reset_new: "new",
    no_reset_unverified: "unverified",
    no_add_unverified: "unverified_new",
    revoke: "revoke",
    failed_revoke: "fail",
    short_password: "short",
    require_verification: "require",
    custom_password_reset: "custom",
    custom_short: "custom_short",
    custom_refused: "custom_reject",
    veto_reset: "veto",
);
async fn guard(case: &str) {
    let i = Inbox::default();
    let mut o = options(plugin(&i));
    o.plugins.push(Arc::new(EmailOtpPlugin::new(i.send())));
    let t = Box::pin(get_test_instance(o)).await;
    match case {
        "signup" => assert_eq!(
            signup(&t, request()).await.code(),
            "PHONE_NUMBER_CANNOT_BE_SET"
        ),
        "empty" => assert!(
            ok(&signup(&t, json!({"phoneNumber":""})).await)["user"]["phoneNumber"].is_null()
        ),
        "otp" => {
            let e = "new@example.org";
            ok(&t
                .post(
                    "/email-otp/send-verification-otp",
                    json!({"email":e,"type":"sign-in"}),
                )
                .await);
            assert_eq!(
                t.post(
                    "/sign-in/email-otp",
                    json!({"email":e,"otp":i.code(),"phoneNumber":PHONE})
                )
                .await
                .code(),
                "PHONE_NUMBER_CANNOT_BE_SET"
            )
        }
        "mapped" => {
            let user = internal(&t)
                .await
                .create_user(
                    record! {"name"=>"User","email"=>"mapped@example.org","phoneNumber"=>PHONE},
                    UserProvisioningSource {
                        method: ValidateUserInfoMethod::OAuth,
                        oauth: None,
                        sso: None,
                    },
                )
                .await
                .unwrap();
            assert!(user.additional_fields["phoneNumber"].is_null())
        }
        "long" => assert_eq!(
            t.post(
                SIGN,
                json!({"phoneNumber":PHONE,"password":"x".repeat(130)})
            )
            .await
            .code(),
            "PASSWORD_TOO_LONG"
        ),
        "update" => {
            let s = t.sign_in_with_test_user().await;
            assert_eq!(
                t.post("/update-user", request())
                    .headers(&s.headers)
                    .await
                    .code(),
                "PHONE_NUMBER_CANNOT_BE_UPDATED"
            )
        }
        "server" => {
            let s = t.sign_in_with_test_user().await;
            let u = internal(&t)
                .await
                .update_user(s.user_id(), record! {"phoneNumber"=>PHONE})
                .await
                .unwrap();
            assert_eq!(u.additional_fields["phoneNumber"], PHONE)
        }
        _ => {
            let mut req = t.request(http::Method::POST, "/update-user");
            if case != "missing" {
                req = req.body("application/json", case.to_owned())
            }
            assert_eq!(req.await.status(), 400)
        }
    }
}
cases!(guard,
    email_signup: "signup",
    empty: "empty",
    otp_signup: "otp",
    mapped_profile: "mapped",
    long_password: "long",
    forbid_update: "update",
    server_write: "server",
    missing_body: "missing",
    null_body: "null",
    string_body: "\"phoneNumber\"",
);
#[tokio::test]
async fn concurrent_sends() {
    let i = Inbox::default();
    let mut opts = options(plugin(&i));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    opts.database_hooks.verification.create.before = Some(AsyncCallback::from_async(move |_| {
        let b = barrier.clone();
        async move {
            b.wait().await;
            Ok(HookDecision::Continue)
        }
    }));
    let t = Box::pin(get_test_instance(opts)).await;
    let (a, b) = tokio::join!(
        t.post(SEND, request()).into_future(),
        t.post(SEND, request()).into_future()
    );
    ok(&a);
    ok(&b);
    assert_eq!(i.len(), 2);
    let first = i.0.lock().unwrap()[0].code.clone();
    assert_eq!(first, i.code());
    ok(&t.post(VERIFY, verify(&first)).await);
}

async fn profile_sync(case: &str) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use better_auth_social_providers::{
        ProviderBridge,
        providers::{Google, GoogleOptions},
    };
    let mut config = GoogleOptions::new("test", "test");
    config.provider.verify_id_token = Some(Arc::new(|_, _| Box::pin(async { Ok(true) })));
    let mapped = if case == "empty" { "" } else { PHONE };
    config.provider.map_profile_to_user = Some(Arc::new(move |_| {
        Box::pin(async move {
            Ok(serde_json::Map::from_iter([
                ("phoneNumber".into(), json!(mapped)),
                ("city".into(), json!("Delhi")),
            ]))
        })
    }));
    let mut o = options(PhoneNumberPlugin::default());
    o.social_providers = vec![Arc::new(ProviderBridge::built_in(Arc::new(Google::new(
        config,
    ))))];
    o.account.account_linking.update_user_info_on_link = Some(true);
    extra_fields(&mut o);
    let t = Box::pin(get_test_instance(o)).await;
    let db = internal(&t).await;
    let email = if case == "new" {
        "social@example.org"
    } else {
        &t.test_user.email
    };
    let proven = matches!(case, "same" | "empty");
    if case != "new" {
        let u = db
            .find_user_by_email(email, false)
            .await
            .unwrap()
            .unwrap()
            .user;
        let mut fields = record! {"emailVerified"=>true};
        if proven {
            fields.extend(record! {"phoneNumber"=>PHONE,"phoneNumberVerified"=>true});
        }
        db.update_user(&u.id, fields).await.unwrap();
    }
    let encode = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let token = format!(
        "{}.{}.signature",
        encode(json!({"alg":"none"})),
        encode(json!({"sub":"linked-id","name":"User","email":email,"email_verified":true}))
    );
    let data = ok(&t
        .post(
            "/sign-in/social",
            json!({"provider":"google","idToken":{"token":token}}),
        )
        .await);
    assert!(data["token"].is_string());
    let u = db
        .find_user_by_email(email, false)
        .await
        .unwrap()
        .unwrap()
        .user;
    assert_eq!(u.additional_fields.get("city"), Some(&json!("Delhi")));
    if proven {
        assert_eq!(u.additional_fields["phoneNumber"], PHONE);
        assert_eq!(u.additional_fields["phoneNumberVerified"], true);
    } else {
        assert!(
            u.additional_fields
                .get("phoneNumber")
                .is_none_or(Value::is_null)
        );
    }
}
cases!(profile_sync,
    linked_profile_cannot_claim_number: "linked",
    linked_profile_preserves_same_number: "same",
    linked_profile_preserves_on_empty: "empty",
    new_profile_cannot_claim_number: "new",
);

#[tokio::test]
async fn held_reset_code_never_checks_guesses() {
    let i = Inbox::default();
    let t = instance(plugin(&i)).await;
    send(&t).await;
    ok(&t.post(VERIFY, verify(&i.code())).await);
    ok(&t.post(REQUEST, request()).await);
    let key = format!("phone-number-reset-{PHONE}");
    let db = internal(&t).await;
    let held = db.consume_verification_value(&key).await.unwrap().unwrap();
    for code in ["wrong", "wrong", "wrong", "wrong", &i.code()] {
        let r = t
            .post(
                RESET,
                json!({"phoneNumber":PHONE,"otp":code,"newPassword":"changed-password"}),
            )
            .await;
        assert_eq!(r.code(), "OTP_NOT_FOUND");
    }
    seed(&t, &key, &held.value).await;
    ok(&t
        .post(
            RESET,
            json!({"phoneNumber":PHONE,"otp":i.code(),"newPassword":"changed-password"}),
        )
        .await);
}

async fn racing_resend(case: &str) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let i = Inbox::default();
    let mut o = options(plugin(&i));
    if case == "cache" {
        secondary(&mut o);
    }
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let armed = Arc::new(AtomicUsize::new(3));
    let (a, b, flag) = (started.clone(), resume.clone(), armed.clone());
    // Pause the first lookup after the old row is atomically removed.
    o.verification.store_identifier = Some(
        StoreIdentifierOption::Custom(AsyncCallback::from_async(move |key: String| {
            let (a, b, flag) = (a.clone(), b.clone(), flag.clone());
            async move {
                if key == ID && flag.fetch_add(1, Ordering::SeqCst) == 2 {
                    a.notify_one();
                    b.notified().await;
                }
                Ok(key)
            }
        }))
        .into(),
    );
    let t = Box::pin(get_test_instance(o)).await;
    send(&t).await;
    armed.store(0, Ordering::SeqCst);
    let action = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        assert!(stored(&t, ID).await.is_none());
        send(&t).await;
        resume.notify_one();
    };
    let (r, ()) = tokio::join!(t.post(VERIFY, verify("wrong")).into_future(), action);
    assert_eq!(r.code(), "INVALID_OTP");
    assert_eq!(i.len(), 2);
    assert_eq!(
        stored(&t, ID).await.unwrap().value,
        format!("{}:0", i.code())
    );
    ok(&t.post(VERIFY, verify(&i.code())).await);
}
cases!(racing_resend,
    resend_while_checking_database: "database",
    resend_while_checking_cache: "cache",
);

#[tokio::test]
async fn exhausted_challenge_keeps_newer_code() {
    let i = Inbox::default();
    let mut o = options(plugin(&i));
    o.database_hooks.verification.delete.after = Some(AsyncCallback::from_async(
        |h: HookData| async move {
            if h.data["value"].as_str() == Some("old:3") {
                let c = h.context.unwrap();
                c.context.require_internal_adapter()?.create_verification_value(
                record!{"identifier"=>ID,"value"=>"new:0","expiresAt"=>Utc::now()+Duration::minutes(5)}
            ).await?;
            }
            Ok(())
        },
    ));
    let t = Box::pin(get_test_instance(o)).await;
    seed(&t, ID, "old:3").await;
    assert_eq!(
        t.post(VERIFY, verify("old")).await.code(),
        "TOO_MANY_ATTEMPTS"
    );
    ok(&t.post(VERIFY, verify("new")).await);
}
