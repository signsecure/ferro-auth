use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;
async fn preflight(case: &str) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    p.allowed_attempts = 2;
    let mut opts = options(p);
    let n = Arc::new(AtomicUsize::new(0));
    if case == "veto" {
        opts.database_hooks.verification.create.before =
            Some(AsyncCallback::from_async(move |_| {
                let count = n.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(if count > 0 {
                        HookDecision::Cancel
                    } else {
                        HookDecision::Continue
                    })
                }
            }))
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let e = &t.test_user.email;
    let kind = if case == "verify" {
        "email-verification"
    } else {
        "sign-in"
    };
    send(&t, e, kind).await;
    let b = json!({"email":e,"type":kind,"otp":i.code()});
    let mut bad = b.clone();
    bad["otp"] = "bad".into();
    let r = t.post(CHECK, b.clone()).await;
    if case == "veto" {
        assert_eq!(r.status(), 500);
        return;
    }
    ok(&r);
    assert_eq!(t.post(CHECK, bad.clone()).await.code(), "INVALID_OTP");
    ok(&t.post(CHECK, b.clone()).await);
    let id = format!("{kind}-otp-{e}");
    assert!(stored(&t, &id).await.unwrap().value.ends_with(":1"));
    if case == "budget" {
        assert_eq!(t.post(SIGN, bad).await.code(), "INVALID_OTP");
        assert_eq!(t.post(CHECK, b).await.code(), "TOO_MANY_ATTEMPTS")
    } else {
        ok(&t
            .post(if case == "verify" { VERIFY } else { SIGN }, b)
            .await);
    }
    assert!(stored(&t, &id).await.is_none())
}
cases!(preflight,
    shared_budget: "budget",
    preflight_signin: "signin",
    preflight_verify: "verify",
    veto_restore: "veto",
);
async fn race((storage, mode): (&str, &str)) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    let started = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (a, b, n) = (started.clone(), resume.clone(), calls.clone());
    p.store_otp = Storage::CustomHash(AsyncCallback::from_async(move |s: String| {
        let (a, b, n) = (a.clone(), b.clone(), n.clone());
        async move {
            if n.fetch_add(1, Ordering::SeqCst) == 1 {
                a.notify_one();
                b.notified().await;
            }
            Ok(format!("hash:{s}"))
        }
    }));
    let mut opts = options(p);
    if storage == "cache" || storage == "mirrored" {
        secondary(&mut opts);
        opts.verification.store_in_database = Some(storage == "mirrored");
    }
    if storage == "uuid" {
        opts.advanced.database.generate_id = Some(GenerateId::Uuid)
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let e = &t.test_user.email;
    send(&t, e, "sign-in").await;
    let body = |code: &str| json!({"email":e,"type":"sign-in","otp":code});
    let first = i.code();
    let req = t.post(
        CHECK,
        body(if mode == "correct" { &first } else { "wrong" }),
    );
    let action = async {
        started.notified().await;
        if mode == "guess" {
            assert_eq!(t.post(CHECK, body("wrong2")).await.code(), "INVALID_OTP");
            assert_eq!(calls.load(Ordering::SeqCst), 2)
        } else {
            send(&t, e, "sign-in").await;
            assert_ne!(first, i.code())
        }
        resume.notify_one()
    };
    let (r, ()) = tokio::join!(req.into_future(), action);
    assert_eq!(r.code(), "INVALID_OTP");
    let row = stored(&t, &format!("sign-in-otp-{e}")).await.unwrap();
    assert_eq!(
        row.value,
        format!("hash:{}:{}", i.code(), usize::from(mode == "guess"))
    );
    ok(&t.post(SIGN, body(&i.code())).await);
}
cases!(race,
    guess_db: ("db","guess"),
    guess_cache: ("cache","guess"),
    guess_mirror: ("mirrored","guess"),
    correct_db: ("db","correct"),
    correct_uuid: ("uuid","correct"),
    correct_cache: ("cache","correct"),
    correct_mirror: ("mirrored","correct"),
    wrong_db: ("db","wrong"),
    wrong_cache: ("cache","wrong"),
    wrong_mirror: ("mirrored","wrong"),
);

async fn legacy(mirror: bool) {
    let i = Inbox::default();
    let mut o = options(EmailOtpPlugin::new(i.send()));
    o.verification.store_identifier = Some(StoreIdentifierOption::Hashed.into());
    if mirror {
        secondary(&mut o);
        o.verification.store_in_database = Some(true)
    }
    let t = Box::pin(get_test_instance(o)).await;
    let e = &t.test_user.email;
    t.db().await.create(better_auth_core::db::adapter::CreateArgs::new("verification",record!{"identifier"=>format!("sign-in-otp-{e}"),"value"=>"old:0","expiresAt"=>Utc::now()+Duration::minutes(2),"createdAt"=>Utc::now()-Duration::minutes(1),"updatedAt"=>Utc::now()})).await.unwrap();
    send(&t, e, "sign-in").await;
    assert_eq!(
        t.post(CHECK, json!({"email":e,"type":"sign-in","otp":"wrong"}))
            .await
            .code(),
        "INVALID_OTP"
    );
    ok(&t.post(SIGN, json!({"email":e,"otp":i.code()})).await);
}
cases!(legacy,
    legacy_database: false,
    legacy_mirror: true,
);
async fn collision(mode: &str) {
    let i = Inbox::default();
    let mut p = EmailOtpPlugin::new(i.send());
    if mode != "plain" {
        p.store_otp = Storage::Hashed
    }
    let mut opts = options(p);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    opts.database_hooks.verification.create.before = Some(AsyncCallback::from_async(move |_| {
        let b = barrier.clone();
        async move {
            b.wait().await;
            Ok(HookDecision::Continue)
        }
    }));
    if mode == "veto" {
        opts.database_hooks.verification.update.before =
            Some(AsyncCallback::from_async(|_| async {
                Ok(HookDecision::Cancel)
            }))
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let e = &t.test_user.email;
    let req = || t.post(SEND, body(e, "sign-in")).into_future();
    let (a, b) = tokio::join!(req(), req());
    if mode == "veto" {
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(i.len(), 1)
    } else {
        ok(&a);
        ok(&b);
        assert_eq!(i.len(), 2)
    }
    if mode == "plain" {
        let first = i.0.lock().unwrap()[0].code.clone();
        assert_eq!(first, i.code())
    }
    ok(&t.post(SIGN, json!({"email":e,"otp":i.code()})).await);
}
cases!(collision,
    first_sends: "plain",
    first_sends_hashed: "hash",
    colliding_update_cancelled: "veto",
);

#[tokio::test]
async fn reuse_reissues_when_consumed_before_extension() {
    let inbox = Inbox::default();
    let mut p = EmailOtpPlugin::new(inbox.send());
    p.reuse = true;
    let seq = AtomicUsize::new(0);
    p.generate_otp = Some(AsyncCallback::from_async(move |_| {
        let n = seq.fetch_add(1, Ordering::SeqCst);
        async move { Ok(format!("code{n}")) }
    }));
    let mut o = options(p);
    o.database_hooks.verification.update.before =
        Some(AsyncCallback::from_async(|event: HookData| async move {
            let c = event.context.unwrap();
            let id = format!("sign-in-otp-{}", c.body["email"].as_str().unwrap());
            c.context
                .require_internal_adapter()?
                .delete_verification_by_identifier(&id)
                .await?;
            Ok(HookDecision::Continue)
        }));
    let t = Box::pin(get_test_instance(o)).await;
    let e = &t.test_user.email;
    send(&t, e, "sign-in").await;
    assert_eq!(inbox.code(), "code0");
    send(&t, e, "sign-in").await;
    assert_eq!(inbox.code(), "code1");
    ok(&t.post(SIGN, json!({"email":e,"otp":inbox.code()})).await);
}
#[tokio::test]
async fn create_error_is_not_a_collision() {
    let i = Inbox::default();
    let mut o = options(EmailOtpPlugin::new(i.send()));
    o.database_hooks.verification.create.before = Some(AsyncCallback::from_async(|_| async {
        Err(better_auth::Error::msg(
            "Could not reach the verification store",
        ))
    }));
    let t = Box::pin(get_test_instance(o)).await;
    let r = t.post(SEND, body(&t.test_user.email, "sign-in")).await;
    assert_eq!(r.status(), 500);
    assert_eq!(i.len(), 0);
}
#[tokio::test]
async fn cannot_reset_another_address() {
    let i = Inbox::default();
    let t = instance(EmailOtpPlugin::new(i.send())).await;
    let e = "user@example.com";
    let other = "user@ex\u{e1}mple.com";
    ok(&signup(&t, json!({"email":e})).await);
    let r = t.post(REQUEST, json!({"email":other})).await;
    assert!(r.status() == 400 || r.is_ok());
    assert_eq!(i.len(), 0);
    send(&t, e, "forget-password").await;
    let r = t
        .post(
            RESET,
            json!({"email":other,"otp":i.code(),"password":"new-password"}),
        )
        .await;
    assert!(!r.is_ok());
    assert!(
        t.post(
            "/sign-in/email",
            json!({"email":e,"password":t.test_user.password})
        )
        .await
        .is_ok()
    );
}
