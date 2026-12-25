use super::*;
use better_auth_core::db::{DBFieldAttribute, DbValue};

#[test]
fn legacy_factor_rows_can_share_a_user_id() {
    let schema = TwoFactorPlugin::default().schema().unwrap();
    let fields = &schema["twoFactor"].fields;
    assert_eq!(fields["userId"].index, Some(true));
    assert_ne!(fields["userId"].unique, Some(true));
    assert_eq!(fields["lastTotpStep"].returned, Some(false));
}

async fn rotation(method: &str) {
    let inbox = Inbox::default();
    let mut p = plugin(&inbox);
    p.skip_verification_on_enable = method == "enable";
    let mut o = options(p);
    for key in ["impersonatedBy", "activeOrganizationId", "custom"] {
        o.session
            .model
            .additional_fields
            .insert(key.into(), DBFieldAttribute::string().required(false));
    }
    let t = Box::pin(get_test_instance(o)).await;
    let s = t.sign_in_with_test_user().await;
    let db = internal(&t).await;
    let mut old = db
        .update_session(
            s.token(),
            record! {
                "impersonatedBy"=>"admin", "activeOrganizationId"=>"org", "custom"=>"value"
            },
        )
        .await
        .unwrap()
        .unwrap();
    let mut h = s.headers;
    let pw = json!({"password":t.test_user.password});
    for path in [ENABLE, DISABLE] {
        let mut r = t.post(path, pw.clone()).headers(&h).await;
        let setup = ok(&r);
        if path == ENABLE {
            if method == "totp" {
                r = code(&t, &h, TOTP, &current(&setup)).await;
            } else if method == "otp" {
                send(&t, &h).await;
                r = code(&t, &h, OTP, &inbox.code()).await;
            }
            ok(&r);
        }
        cookie_setter(&mut h, &r);
        let data = ok(&t.get("/get-session").headers(&h).await);
        let token = data["session"]["token"].as_str().unwrap();
        let new = db.find_session(token).await.unwrap().unwrap().session;
        assert_ne!(new.token, old.token);
        assert!(db.find_session(&old.token).await.unwrap().is_none());
        assert_eq!(new.created_at, old.created_at);
        assert_eq!(new.additional_fields["impersonatedBy"], "admin");
        assert_eq!(new.additional_fields["activeOrganizationId"], "org");
        assert_eq!(new.additional_fields["custom"], "value");
        old = new;
    }
}
cases!(rotation,
    enable_disable_session_fields: "enable",
    totp_session_fields: "totp",
    otp_session_fields: "otp",
);

#[tokio::test]
async fn rejected_disable_keeps_the_factor_and_trusted_device() {
    let mut o = options(plugin(&Inbox::default()));
    o.database_hooks.user.update.before =
        Some(AsyncCallback::from_async(|h: HookData| async move {
            if h.data.get("twoFactorEnabled") == Some(&DbValue::Bool(false)) {
                return Err(better_auth::Error::msg("blocked disable"));
            }
            Ok(HookDecision::Continue)
        }));
    let t = Box::pin(get_test_instance(o)).await;
    let (setup, _) = enroll(&t).await;
    let before = factor(&t).await;
    let r = t
        .post(
            BACKUP,
            json!({"code":setup["backupCodes"][0],"trustDevice":true}),
        )
        .headers(&challenge(&t).await)
        .await;
    ok(&r);
    let trusted = cookies(&r);
    let r = t
        .post(DISABLE, json!({"password":t.test_user.password}))
        .headers(&trusted)
        .await;
    assert_eq!(r.status(), 500);
    assert_eq!(factor(&t).await["id"], before["id"]);
    ok(&code(&t, &challenge(&t).await, TOTP, &current(&setup)).await);
    assert!(ok(&t.post("/sign-in/email", creds(&t)).headers(&trusted).await)["token"].is_string());
}

#[tokio::test]
async fn pending_totp_allows_backup_for_otp_user() {
    let mut p = plugin(&Inbox::default());
    p.skip_verification_on_enable = false;
    let t = instance(p).await;
    let (setup, h) = enroll(&t).await;
    ok(&t
        .post(
            ENABLE,
            json!({"password":t.test_user.password,"method":"otp"}),
        )
        .headers(&h)
        .await);
    let h = challenge(&t).await;
    assert_eq!(
        code(&t, &h, TOTP, &current(&setup)).await.code(),
        "TOTP_NOT_ENABLED"
    );
    ok(&code(&t, &h, BACKUP, setup["backupCodes"][0].as_str().unwrap()).await);
}

#[tokio::test]
async fn vetoed_trust_keeps_dont_remember() {
    let mut o = options(plugin(&Inbox::default()));
    o.database_hooks.verification.create.before =
        Some(AsyncCallback::from_async(|h: HookData| async move {
            if h.data["identifier"]
                .as_str()
                .unwrap()
                .starts_with("trust-device-")
            {
                return Ok(HookDecision::Cancel);
            }
            Ok(HookDecision::Continue)
        }));
    let t = Box::pin(get_test_instance(o)).await;
    let (setup, _) = enroll(&t).await;
    let mut data = creds(&t);
    data["rememberMe"] = false.into();
    let pending = t.post("/sign-in/email", data).await;
    let r = t
        .post(
            BACKUP,
            json!({"code":setup["backupCodes"][0],"trustDevice":true}),
        )
        .headers(&cookies(&pending))
        .await;
    ok(&r);
    let marker = &context(&t).await.auth_cookies.dont_remember_token.name;
    assert!(!r.cookies()[marker].value.is_empty());
    assert_eq!(r.cookies()["better-auth.trust_device"].max_age, Some(0));
}

#[tokio::test]
async fn malformed_counters_fail_closed() {
    let t = instance(plugin(&Inbox::default())).await;
    let (setup, _) = enroll(&t).await;
    let id = factor(&t).await["id"].clone();
    for key in ["lastTotpStep", "failedVerificationCount"] {
        let mut fields = record! {"lastTotpStep"=>DbValue::Null};
        fields.insert(key.into(), "corrupt".into());
        t.db()
            .await
            .update(UpdateArgs::new(
                "twoFactor",
                [Where::eq("id", id.clone())],
                fields,
            ))
            .await
            .unwrap();
        assert_eq!(
            code(&t, &challenge(&t).await, TOTP, &current(&setup))
                .await
                .status(),
            500
        );
    }
}
