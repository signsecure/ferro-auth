use super::*;
async fn replay(path: &str) {
    let i = Inbox::default();
    let t = instance(plugin(&i)).await;
    let (setup, _) = enroll(&t).await;
    let h = challenge(&t).await;
    if path == OTP {
        send(&t, &h).await
    }
    let valid = match path {
        TOTP => current(&setup),
        BACKUP => setup["backupCodes"][0].as_str().unwrap().into(),
        _ => i.code(),
    };
    let (a, b) = tokio::join!(code(&t, &h, path, &valid), code(&t, &h, path, &valid));
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(code(&t, &h, path, &valid).await.status(), 401);
    if path != OTP {
        assert!(!code(&t, &challenge(&t).await, path, &valid).await.is_ok())
    }
}
cases!(replay,
    totp_single_use: TOTP,
    backup_single_use: BACKUP,
    otp_single_use: OTP,
);
async fn cookie_security(case: &str) {
    let mut opts = options(plugin(&Inbox::default()));
    opts.session.cookie_cache.enabled = Some(case != "no_cache");
    opts.plugins.push(Arc::new(UsernamePlugin::default()));
    opts.plugins.push(Arc::new(PhoneNumberPlugin::default()));
    let t = Box::pin(get_test_instance(opts)).await;
    enroll(&t).await;
    let u = internal(&t)
        .await
        .find_user_by_email(&t.test_user.email, false)
        .await
        .unwrap()
        .unwrap()
        .user;
    let db = internal(&t).await;
    let mut data =
        record! {"username"=>"Username","phoneNumber"=>"+123456789","phoneNumberVerified"=>true};
    if case == "chunks" {
        data.insert("name".into(), "a".repeat(9000).into());
    }
    db.update_user(&u.id, data).await.unwrap();
    let r = match case {
        "username" => {
            t.post(
                "/sign-in/username",
                json!({"username":"username","password":t.test_user.password}),
            )
            .await
        }
        "phone" => {
            t.post(
                "/sign-in/phone-number",
                json!({"phoneNumber":"+123456789","password":t.test_user.password}),
            )
            .await
        }
        _ => login(&t).await,
    };
    assert_eq!(ok(&r)["twoFactorRedirect"], true);
    assert!(r.header("set-auth-token").is_none_or(str::is_empty));
    for value in r.headers().get_all("set-cookie") {
        let v = value.to_str().unwrap();
        if v.starts_with("better-auth.session_") {
            assert!(v.split_once('=').unwrap().1.starts_with(';'))
        }
    }
    let captured = cookies(&r);
    assert!(ok(&t.get("/get-session").headers(&captured).await).is_null());
    assert_eq!(
        t.post(DISABLE, json!({"password":t.test_user.password}))
            .headers(&captured)
            .await
            .status(),
        401
    )
}
cases!(cookie_security,
    email: "email",
    username: "username",
    phone: "phone",
    no_cache: "no_cache",
    chunked_cache: "chunks",
);
#[tokio::test]
async fn expired_challenge() {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.two_factor_cookie_max_age = -1;
    let t = instance(p).await;
    let (setup, _) = enroll(&t).await;
    let h = challenge(&t).await;
    for path in [TOTP, SEND] {
        assert_eq!(
            code(&t, &h, path, &current(&setup)).await.code(),
            "INVALID_TWO_FACTOR_COOKIE"
        )
    }
    assert_eq!(i.len(), 0);
}
#[tokio::test]
async fn trust_is_user_bound() {
    let t = instance(plugin(&Inbox::default())).await;
    let (setup, _) = enroll(&t).await;
    let pending = challenge(&t).await;
    let trusted = t
        .post(
            BACKUP,
            json!({"code":setup["backupCodes"][0],"trustDevice":true}),
        )
        .headers(&pending)
        .await;
    ok(&trusted);
    let other = signup(&t, json!({})).await;
    ok(&t
        .post(ENABLE, json!({"password":t.test_user.password}))
        .headers(&cookies(&other))
        .await);
    let r = t
        .post(
            "/sign-in/email",
            json!({"email":"other@example.org","password":t.test_user.password}),
        )
        .headers(&cookies(&trusted))
        .await;
    assert_eq!(ok(&r)["twoFactorRedirect"], true)
}

async fn secondary_totp(mirror: bool) {
    let mut opts = options(plugin(&Inbox::default()));
    secondary(&mut opts);
    opts.verification.store_in_database = Some(mirror);
    let t = Box::pin(get_test_instance(opts)).await;
    let (setup, _) = enroll(&t).await;
    let v = current(&setup);
    ok(&code(&t, &challenge(&t).await, TOTP, &v).await);
    assert_eq!(
        code(&t, &challenge(&t).await, TOTP, &v).await.code(),
        "INVALID_CODE"
    )
}
cases!(secondary_totp,
    secondary_step: false,
    mirrored_step: true,
);
async fn resend(store: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    let started = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(tokio::sync::Notify::new());
    let (a, b) = (started.clone(), done.clone());
    p.store_otp = Storage::CustomHash(AsyncCallback::from_async(move |v: String| {
        let (a, b) = (a.clone(), b.clone());
        async move {
            if v == "wrong" {
                a.notify_one();
                b.notified().await
            }
            Ok(format!("hash:{v}"))
        }
    }));
    let mut opts = options(p);
    if store != "database" {
        secondary(&mut opts);
        opts.verification.store_in_database = Some(store == "mirrored")
    }
    let t = Box::pin(get_test_instance(opts)).await;
    enroll(&t).await;
    let h = challenge(&t).await;
    send(&t, &h).await;
    let action = async {
        started.notified().await;
        send(&t, &h).await;
        done.notify_one()
    };
    let (r, ()) = tokio::join!(code(&t, &h, OTP, "wrong"), action);
    assert_eq!(r.code(), "INVALID_CODE");
    ok(&code(&t, &h, OTP, &i.code()).await);
}
cases!(resend,
    resend_db: "database",
    resend_cache: "secondary",
    resend_mirror: "mirrored",
);
#[tokio::test]
async fn revoked_enrollment_cache() {
    let mut o = options(TwoFactorPlugin::default());
    o.session.cookie_cache.enabled = Some(true);
    let t = Box::pin(get_test_instance(o)).await;
    let r = login(&t).await;
    let h = cookies(&r);
    let data = ok(&t
        .post(ENABLE, json!({"password":t.test_user.password}))
        .headers(&h)
        .await);
    internal(&t)
        .await
        .delete_session(ok(&r)["token"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(code(&t, &h, TOTP, &current(&data)).await.status(), 401);
    assert_eq!(factor(&t).await["verified"].as_bool(), Some(false))
}
#[tokio::test]
async fn mfa_does_not_intercept_magic_link() {
    let i = Inbox::default();
    let mut o = options(plugin(&i));
    o.plugins.push(Arc::new(MagicLinkPlugin::new(i.send())));
    let t = Box::pin(get_test_instance(o)).await;
    enroll(&t).await;
    ok(&t
        .post("/sign-in/magic-link", json!({"email":t.test_user.email}))
        .await);
    let data = ok(&t.get("/magic-link/verify").query("token", &i.code()).await);
    assert!(data["token"].is_string());
    assert!(data.get("twoFactorRedirect").is_none())
}
