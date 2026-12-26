use super::*;
async fn attempts(path: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.allowed_attempts = 2;
    p.otp_allowed_attempts = 2;
    let t = instance(p).await;
    let (setup, _) = enroll(&t).await;
    let h = challenge(&t).await;
    if path == OTP {
        send(&t, &h).await
    }
    for _ in 0..2 {
        assert_eq!(code(&t, &h, path, "invalid").await.status(), 401)
    }
    let valid = match path {
        OTP => i.code(),
        BACKUP => setup["backupCodes"][0].as_str().unwrap().into(),
        _ => current(&setup),
    };
    assert_eq!(
        code(&t, &h, path, &valid).await.code(),
        "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE"
    );
    if path != OTP {
        assert_eq!(
            code(&t, &h, path, &valid).await.code(),
            "INVALID_TWO_FACTOR_COOKIE"
        )
    }
}
cases!(attempts,
    totp_cap: TOTP,
    backup_cap: BACKUP,
    otp_cap: OTP,
);
#[tokio::test]
async fn errors_restore_budget() {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.allowed_attempts = 1;
    let t = instance(p).await;
    let (setup, _) = enroll(&t).await;
    let h = challenge(&t).await;
    let r = factor(&t).await;
    let update = |s: &str| {
        UpdateArgs::new(
            "twoFactor",
            [Where::eq("id", r["id"].as_str().unwrap())],
            record! {"secret"=>s},
        )
    };
    t.db().await.update(update("bad")).await.unwrap();
    assert_eq!(code(&t, &h, TOTP, "bad").await.status(), 500);
    t.db()
        .await
        .update(update(r["secret"].as_str().unwrap()))
        .await
        .unwrap();
    ok(&code(&t, &h, TOTP, &current(&setup)).await);
}
async fn burst(path: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.allowed_attempts = 3;
    p.otp_allowed_attempts = 3;
    let t = instance(p).await;
    enroll(&t).await;
    let h = challenge(&t).await;
    if path == OTP {
        send(&t, &h).await
    }
    let all = futures::future::join_all((0..10).map(|_| code(&t, &h, path, "bad"))).await;
    let count = all
        .iter()
        .filter(|r| matches!(r.code().as_str(), "INVALID_CODE" | "INVALID_BACKUP_CODE"))
        .count();
    assert!((1..=3).contains(&count));
    assert!(all.iter().all(|r| !r.is_ok()));
}
cases!(burst,
    concurrent_totp: TOTP,
    concurrent_otp: OTP,
    concurrent_backup: BACKUP,
);
