use super::super::*;
const SEND: &str = "/sign-in/magic-link";
const VERIFY: &str = "/magic-link/verify";
#[tokio::test]
async fn disabled_origin_check_allows_external_callback() {
    let i = Inbox::default();
    let mut o = options(MagicLinkPlugin::new(i.send()));
    o.advanced.disable_origin_check = Some(true);
    let t = Box::pin(get_test_instance(o)).await;
    ok(&t.post(SEND, json!({"email":t.test_user.email})).await);
    let callback = "https://other.example/welcome";
    let r = t
        .get(VERIFY)
        .query("token", &i.code())
        .query("callbackURL", callback)
        .await;
    assert_eq!(r.location(), callback);
}
#[tokio::test]
async fn issue_and_consume() {
    let i = Inbox::default();
    let t = instance(MagicLinkPlugin::new(i.send())).await;
    ok(&t.post(SEND, json!({"email":"other@example.org"})).await);
    assert_eq!(i.len(), 1);
    let code = i.code();
    let data = ok(&t.get(VERIFY).query("token", &code).await);
    assert_eq!(data["user"]["emailVerified"], true);
    assert!(t.get(VERIFY).query("token", &code).await.is_redirect())
}
async fn magic(case: &str) {
    let i = Inbox::default();
    let mut p = MagicLinkPlugin::new(i.send());
    p.disable_sign_up = case == "disabled";
    p.allowed_attempts = match case {
        "three" => Some(3.),
        "unbounded" => Some(f64::INFINITY),
        _ => None,
    };
    if case == "expired" {
        p.expires_in = -1
    }
    if case == "custom" {
        p.generate_token = Some(AsyncCallback::from_async(|_| async { Ok("abc".into()) }))
    }
    p.store_token = match case {
        "hash" => Storage::Hashed,
        "custom_hash" => custom_hash(),
        _ => Storage::Plain,
    };
    let mut opts = options(p);
    if matches!(case, "cross" | "navigate" | "server") || case.starts_with("untrusted") {
        opts.advanced.disable_csrf_check = Some(false);
        opts.advanced.disable_origin_check = Some(false);
    }
    if case == "gate" {
        deny_method(&mut opts, ValidateUserInfoMethod::MagicLink)
    }
    if case == "fields" {
        extra_fields(&mut opts)
    }
    if case == "uuid" {
        opts.advanced.database.generate_id = Some(GenerateId::Uuid)
    }
    if case == "serial" {
        opts.advanced.database.generate_id = Some(GenerateId::Serial)
    }
    let t = Box::pin(get_test_instance(opts)).await;
    let existing = matches!(case, "existing" | "adopt" | "callback" | "uuid" | "serial");
    let email = if existing {
        &t.test_user.email
    } else {
        "new@example.org"
    };
    let b = json!({"email":email,"name":"New","metadata":{"id":77},"callbackURL":"/home?x=1","newUserCallbackURL":"/welcome?x=2","errorCallbackURL":"/failure?x=3"});
    let mut req = t.post(SEND, b.clone());
    if case == "cross" {
        req = req.header("origin", "https://evil.example")
    }
    if case == "navigate" {
        req = req
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
    }
    let r = req.await;
    if matches!(case, "cross" | "navigate") {
        assert_eq!(r.status(), 403);
        assert_eq!(i.len(), 0);
        return;
    }
    ok(&r);
    let m = i.last();
    assert_eq!(m.destination, email);
    assert_eq!(m.metadata["id"], 77);
    let url = m.url.unwrap();
    assert!(url.contains("/magic-link/verify?token="));
    if case == "custom" {
        assert_eq!(m.code, "abc")
    }
    if case == "send" || case == "metadata" || case == "server" {
        assert_eq!(i.len(), 1);
        return;
    }
    if case == "custom_hash" {
        assert!(
            stored(&t, &format!("magic-link:hash:{}", m.code))
                .await
                .is_some()
        )
    }
    if case == "hash" {
        assert!(
            stored(&t, &format!("magic-link:{}", m.code))
                .await
                .is_none()
        )
    }
    if case == "latest" {
        ok(&t.post(SEND, b).await);
        assert_ne!(i.code(), m.code)
    }
    let code = i.code();
    if case == "race" {
        let verify = || t.get(VERIFY).query("token", &code).into_future();
        let (a, b) = tokio::join!(verify(), verify());
        assert_ne!(a.is_ok(), b.is_ok());
        return;
    }
    if matches!(
        case,
        "callback" | "welcome" | "error" | "query" | "disabled" | "gate" | "expired"
    ) {
        let url = if matches!(case, "error" | "query") {
            url.replace(&code, "bogus")
        } else {
            url
        };
        let r = t.get(&url).await;
        assert!(r.is_redirect(), "{}", r.text());
        let expected = match case {
            "callback" => "/home?x=1",
            "welcome" => "/welcome?x=2",
            "gate" => "error=DENIED",
            "disabled" => "error=new_user_signup_disabled",
            "query" => "/failure?x=3&error=INVALID_TOKEN",
            _ => "error=INVALID_TOKEN",
        };
        assert!(r.location().contains(expected), "{}", r.location());
        return;
    }
    if case.starts_with("untrusted") {
        let key = case.strip_prefix("untrusted").unwrap();
        let r = t
            .get(VERIFY)
            .query("token", &code)
            .query(key, "https://evil.example")
            .await;
        assert_eq!(r.status(), 403);
        assert!(stored(&t, &format!("magic-link:{code}")).await.is_some());
        return;
    }
    let r = t.get(VERIFY).query("token", &code).await;
    let data = ok(&r);
    assert_eq!(data["user"]["emailVerified"], true);
    assert_eq!(data["user"]["email"], email);
    assert!(data["token"].is_string());
    if case == "fields" {
        assert_eq!(data["user"]["protected"], "default")
    }
    if existing {
        assert!(!login(&t).await.is_ok())
    } else {
        assert_eq!(data["user"]["name"], "New")
    }
    assert!(
        t.get(VERIFY)
            .query("token", &code)
            .await
            .location()
            .contains("INVALID_TOKEN")
    )
}
cases!(magic,
    send: "send",
    metadata: "metadata",
    verify: "verify",
    gate: "gate",
    replay: "replay",
    ignores_three_attempts: "three",
    ignores_unbounded_attempts: "unbounded",
    expired: "expired",
    error_url: "error",
    signup: "signup",
    existing: "existing",
    adopt: "adopt",
    custom: "custom",
    fields: "fields",
    latest: "latest",
    untrusted_callback: "untrustedcallbackURL",
    untrusted_error: "untrustederrorCallbackURL",
    untrusted_new_user: "untrustednewUserCallbackURL",
    hash: "hash",
    custom_hash_storage: "custom_hash",
    concurrent: "race",
    cross_site: "navigate",
    foreign_origin: "cross",
    no_origin: "server",
    callback: "callback",
    welcome: "welcome",
    error_query: "query",
    disabled_signup: "disabled",
    uuid_ids: "uuid",
    serial_ids: "serial",
);
