use super::*;
async fn lock(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.max_failed_attempts = 3;
    p.account_lockout = case != "disabled";
    let t = instance(p).await;
    let (setup, _) = enroll(&t).await;
    let id = factor(&t).await["id"].as_str().unwrap().to_string();
    if case == "null" {
        t.db()
            .await
            .update(UpdateArgs::new(
                "twoFactor",
                [Where::eq("id", &id)],
                record! {"failedVerificationCount"=>better_auth_core::db::DbValue::Null},
            ))
            .await
            .unwrap();
    }
    for n in 0..3 {
        let h = challenge(&t).await;
        let path = match case {
            "otp" => OTP,
            "backup" => BACKUP,
            "mixed" => [TOTP, BACKUP, OTP][n],
            _ => TOTP,
        };
        if path == OTP {
            send(&t, &h).await
        }
        let r = code(&t, &h, path, "bad").await;
        assert_eq!(r.status(), 401, "{}", r.text());
        if case != "disabled" {
            assert_eq!(
                factor(&t).await["failedVerificationCount"].as_i64(),
                Some((n + 1) as i64)
            )
        }
        if case == "reset" && n == 1 {
            ok(&code(&t, &h, TOTP, &current(&setup)).await);
            assert_eq!(
                factor(&t).await["failedVerificationCount"].as_i64(),
                Some(0)
            );
            return;
        }
    }
    let h = challenge(&t).await;
    if case != "disabled" {
        let r = code(&t, &h, BACKUP, setup["backupCodes"][0].as_str().unwrap()).await;
        assert_eq!(r.code(), "ACCOUNT_TEMPORARILY_LOCKED");
        assert_eq!(r.status(), 429);
        if case != "expiry" {
            return;
        }
        t.db()
            .await
            .update(UpdateArgs::new(
                "twoFactor",
                [Where::eq("id", &id)],
                record! {"lockedUntil"=>Utc::now()-Duration::seconds(1)},
            ))
            .await
            .unwrap();
    }
    ok(&code(&t, &h, TOTP, &current(&setup)).await);
}
cases!(lock,
    across_challenges: "separate",
    mixed_factors: "mixed",
    email_otp: "otp",
    backup_codes: "backup",
    reset_on_success: "reset",
    expiry: "expiry",
    disabled: "disabled",
    null_counter: "null",
);

async fn legacy_atomic(case: &str) {
    let i = Inbox::default();
    let mut p = plugin(&i);
    p.max_failed_attempts = 3;
    let mut o = options(p);
    let sqlite = better_auth_adapters::SqliteAdapter::in_memory()
        .unwrap()
        .with_atomic_fallback();
    Box::pin(sqlite.migrate(&o)).await.unwrap();
    o.database = Some(DatabaseOption::Factory(Callback(Arc::new(move |opts| {
        Ok(sqlite.adapter(opts)?)
    }))));
    let t = Box::pin(get_test_instance(o)).await;
    let (setup, _) = enroll(&t).await;
    let backup = setup["backupCodes"][0].as_str().unwrap();
    let first = challenge(&t).await;
    if case == "lock" {
        let second = challenge(&t).await;
        let third = challenge(&t).await;
        let attempts = futures::future::join_all(
            [&first, &second, &third].map(|h| code(&t, h, BACKUP, "wrong")),
        )
        .await;
        assert!(attempts.iter().all(|r| r.status() == 401));
        let record = factor(&t).await;
        assert_eq!(record["failedVerificationCount"].as_i64(), Some(3));
        assert!(record["lockedUntil"].as_date().is_some());
        assert_eq!(
            code(&t, &challenge(&t).await, BACKUP, backup)
                .await
                .status(),
            429
        );
        return;
    }
    let second = if case == OTP {
        send(&t, &first).await;
        first.clone()
    } else {
        challenge(&t).await
    };
    let value = if case == OTP { i.code() } else { backup.into() };
    let (a, b) = tokio::join!(
        code(&t, &first, case, &value),
        code(&t, &second, case, &value)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!((400..500).contains(&if a.is_ok() { b.status() } else { a.status() }));
}
cases!(legacy_atomic,
    fallback_lockout: "lock",
    fallback_email_otp: OTP,
    fallback_backup: BACKUP,
);
