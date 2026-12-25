use super::super::*;
const LIST: &str = "/multi-session/list-device-sessions";
#[tokio::test]
async fn list() {
    let t = instance(MultiSessionPlugin::default()).await;
    let r = login(&t).await;
    let mut h = cookies(&r);
    let r = signup(&t, json!({})).await;
    cookie_setter(&mut h, &r);
    assert_eq!(
        ok(&t.get(LIST).headers(&h).await).as_array().unwrap().len(),
        2
    )
}
const ACTIVE: &str = "/multi-session/set-active";
const REVOKE: &str = "/multi-session/revoke";
async fn device(case: &str) {
    let mut o = options(MultiSessionPlugin {
        maximum_sessions: if case == "limit" { 1 } else { 5 },
    });
    let cache = if case.starts_with("cache") {
        o.session.store_session_in_database = Some(true);
        Some(secondary(&mut o))
    } else {
        None
    };
    let t = Box::pin(get_test_instance(o)).await;
    let first = login(&t).await;
    let a = ok(&first)["token"].as_str().unwrap().to_owned();
    let name = format!("better-auth.session_token_multi-{}", a.to_lowercase());
    assert!(first.cookies().contains_key(&name));
    let mut h = cookies(&first);
    if case == "cookie" {
        assert!(first.cookies()[&name].value.contains('.'));
        return;
    }
    if case == "same" {
        let r = t.post("/sign-in/email", creds(&t)).headers(&h).await;
        assert_eq!(r.cookies()[&name].max_age, Some(0));
        assert!(internal(&t).await.find_session(&a).await.unwrap().is_none());
        return;
    }
    let second = t
        .post(
            "/sign-up/email",
            json!({"email":"other@example.com","name":"Second","password":t.test_user.password}),
        )
        .headers(&h)
        .await;
    let b = ok(&second)["token"].as_str().unwrap().to_owned();
    cookie_setter(&mut h, &second);
    if let Some(cache) = cache {
        cache.clear();
    }
    if case == "cache_mixed" {
        let third = signup(&t, json!({"email":"third@example.com"})).await;
        cookie_setter(&mut h, &third);
        let r = t
            .post(REVOKE, json!({"sessionToken":ok(&third)["token"]}))
            .headers(&h)
            .await;
        ok(&r);
        assert_eq!(
            ok(&t.get("/get-session").headers(&cookies(&r)).await)["session"]["token"],
            a
        );
        return;
    }
    match case {
        "current" => assert_eq!(
            ok(&t.get("/get-session").headers(&h).await)["session"]["token"],
            b
        ),
        "cache_list" | "limit" => assert_eq!(
            ok(&t.get(LIST).headers(&h).await).as_array().unwrap().len(),
            if case == "limit" { 1 } else { 2 }
        ),
        "signout" => {
            ok(&t.post("/sign-out", json!({})).headers(&h).await);
            assert!(
                internal(&t)
                    .await
                    .find_sessions(&[a, b], true)
                    .await
                    .unwrap()
                    .is_empty()
            )
        }
        "forged" => {
            let fake = format!("{name}={a}.forged");
            t.post("/sign-out", json!({})).header("cookie", &fake).await;
            assert!(internal(&t).await.find_session(&a).await.unwrap().is_some())
        }
        "revoke" | "cache_revoke" => {
            let r = t.post(REVOKE, json!({"sessionToken":b})).headers(&h).await;
            ok(&r);
            assert_eq!(
                ok(&t.get("/get-session").headers(&cookies(&r)).await)["session"]["token"],
                a
            );
            assert!(internal(&t).await.find_session(&b).await.unwrap().is_none())
        }
        "bound" => {
            let mut h = HeaderMap::new();
            let value = first.cookies()[&name].value.clone();
            h.insert(
                "cookie",
                format!(
                    "better-auth.session_token_multi-{}={value}; better-auth.session_token={value}",
                    b.to_lowercase()
                )
                .parse()
                .unwrap(),
            );
            let body = json!({"sessionToken":b});
            assert_eq!(
                ok(&t.post(ACTIVE, body.clone()).headers(&h).await)["session"]["token"],
                a
            );
            ok(&t.post(REVOKE, body).headers(&h).await);
            assert!(internal(&t).await.find_session(&b).await.unwrap().is_some())
        }
        _ => {
            if case == "only_multi" {
                h.insert(
                    "cookie",
                    format!("{name}={}", first.cookies()[&name].value)
                        .parse()
                        .unwrap(),
                );
            }
            assert_eq!(
                ok(&t.post(ACTIVE, json!({"sessionToken":a})).headers(&h).await)["session"]["token"],
                a
            )
        }
    }
}
cases!(device,
    cache_eviction: "cache_list",
    cache_revoke: "cache_revoke",
    mixed_hits: "cache_mixed",
    cookie_name: "cookie",
    active: "current",
    activate_with_multi_only: "only_multi",
    activate: "activate",
    revoke: "revoke",
    sign_out_all: "signout",
    same_user: "same",
    forged_cookie: "forged",
    binds_to_value: "bound",
    maximum: "limit",
);
