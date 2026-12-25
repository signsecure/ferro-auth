use super::super::*;
#[tokio::test]
async fn username_can_be_null_at_signup_and_cleared() {
    let t = instance(UsernamePlugin::default()).await;
    let r = signup(&t, json!({"username":null})).await;
    assert!(ok(&r)["user"]["username"].is_null());
    let h = cookies(&r);
    for value in [json!("alice"), Value::Null] {
        ok(&t
            .post("/update-user", json!({"username":value}))
            .headers(&h)
            .await);
        assert_eq!(
            ok(&t.get("/get-session").headers(&h).await)["user"]["username"],
            value
        );
    }
}

async fn callback_check(disabled: bool) {
    let mut o = options(UsernamePlugin::default());
    o.advanced.disable_origin_check = Some(disabled);
    let t = Box::pin(get_test_instance(o)).await;
    ok(&signup(&t, json!({"username":"alice"})).await);
    let callback = "https://other.example/home";
    let r = t
        .post(
            SIGN,
            json!({"username":"alice","password":t.test_user.password,"callbackURL":callback}),
        )
        .await;
    if disabled {
        assert_eq!(ok(&r)["url"], callback);
        assert_eq!(r.location(), callback);
    } else {
        assert_eq!(r.status(), 403);
    }
}
cases!(callback_check, callback_check_enabled: false, callback_check_disabled: true);
#[tokio::test]
async fn username_authentication() {
    let t = instance(UsernamePlugin::default()).await;
    let user = ok(&signup(&t, json!({"username":"Foo"})).await);
    assert_eq!(user["user"]["username"], "foo");
    let r = t
        .post(
            "/sign-in/username",
            json!({"username":"FOO","password":t.test_user.password}),
        )
        .await;
    assert_eq!(ok(&r)["user"]["displayUsername"], "Foo");
}
const SIGN: &str = "/sign-in/username";
const AVAILABLE: &str = "/is-username-available";
async fn validate((name, expected): (&str, &str)) {
    let t = instance(UsernamePlugin::default()).await;
    let b = json!({"username":name,"displayUsername":"OtherName"});
    let r = signup(&t, b.clone()).await;
    assert_eq!(r.code(), expected);
    let a = t.post(AVAILABLE, b).await;
    assert_eq!(a.status(), 422);
    assert_eq!(
        a.code(),
        if name.is_empty() {
            "INVALID_USERNAME"
        } else {
            expected
        }
    );
}
cases!(validate,
    invalid: ("In valid","INVALID_USERNAME"),
    short: ("xy","USERNAME_TOO_SHORT"),
    empty: ("","USERNAME_TOO_SHORT"),
    long: ("abc012345678901234567890123456789","USERNAME_TOO_LONG"),
    invalid_symbols: ("a+bc","INVALID_USERNAME"),
);
async fn names(case: &str) {
    let mut plugin = UsernamePlugin {
        immutable_username: case.starts_with("immutable"),
        display_username: !case.starts_with("disabled"),
        ..Default::default()
    };
    if case.contains("normalize") {
        plugin.username_normalization = Arc::new(|s| s.to_lowercase().replace('_', ""))
    }
    if case == "case_sensitive" {
        plugin.username_normalization = Arc::new(str::to_owned)
    }
    if case == "display_normalize" {
        plugin.display_username_normalization = Arc::new(str::to_uppercase)
    }
    if case.contains("validator") {
        plugin.display_username_validator =
            Some(AsyncCallback::from_async(|s: String| async move {
                Ok(s.starts_with('#'))
            }))
    }
    if case.starts_with("custom") {
        plugin.username_validator = Some(AsyncCallback::from_async(|s: String| async move {
            Ok(s.starts_with('@'))
        }))
    }
    let mut opts = options(plugin);
    let verify = matches!(case, "wrong" | "unverified" | "verify_link");
    let links = Arc::new(Mutex::new(String::new()));
    if verify {
        opts.email_and_password.require_email_verification = Some(true);
        opts.email_verification.send_on_sign_up = Some(false);
        opts.email_verification.send_on_sign_in = Some(true);
        let out = links.clone();
        opts.email_verification.send_verification_email =
            Some(AsyncCallback::from_async(move |l: EmailLink| {
                *out.lock().unwrap() = l.url;
                async { Ok(()) }
            }))
    }
    let t = Box::pin(get_test_instance(opts)).await;
    if case == "mapped" {
        let u = internal(&t)
            .await
            .create_user(
                record! {"email"=>"profile@example.org","username"=>"FooBar","name"=>"Profile"},
                UserProvisioningSource {
                    method: ValidateUserInfoMethod::OAuth,
                    oauth: None,
                    sso: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(u.additional_fields["username"], "foobar");
        return;
    }
    let b = match case {
        "display_only" => json!({"displayUsername":"Name Only"}),
        "infer_username" => json!({"displayUsername":"FooBar"}),
        "both" | "display_normalize" => json!({"username":"FooBar","displayUsername":"My Name"}),
        "immutable_first" => json!({}),
        "validator_good" | "validator_update" | "validator_change" => {
            json!({"username":"FooBar","displayUsername":"#User"})
        }
        "validator_bad" | "disabled_validator" => {
            json!({"username":"FooBar","displayUsername":"Bad"})
        }
        "custom_valid" | "custom_login" => json!({"username":"@FooBar"}),
        _ => json!({"username":"FooBar"}),
    };
    let r = signup(&t, b).await;
    if case == "validator_bad" {
        assert_eq!(r.code(), "INVALID_DISPLAY_USERNAME");
        return;
    }
    if case == "custom_invalid" {
        assert_eq!(r.code(), "INVALID_USERNAME");
        return;
    }
    let u = &ok(&r)["user"];
    let h = cookies(&r);
    match case {
        "display_only" => {
            assert!(u["username"].is_null());
            assert_eq!(u["displayUsername"], "Name Only")
        }
        "both" => {
            assert_eq!(u["username"], "foobar");
            assert_eq!(u["displayUsername"], "My Name")
        }
        "display_normalize" => assert_eq!(u["displayUsername"], "MY NAME"),
        "case_sensitive" => assert_eq!(u["username"], "FooBar"),
        "disabled_signup" | "disabled_validator" => {
            assert_eq!(u["username"], "foobar");
            assert!(u.get("displayUsername").is_none())
        }
        "validator_good" => assert_eq!(u["displayUsername"], "#User"),
        "custom_valid" => assert_eq!(u["username"], "@foobar"),
        "duplicate" | "normalize_duplicate" => {
            let name = if case == "duplicate" {
                "FooBar"
            } else {
                "foo_bar"
            };
            let r = signup(&t, json!({"email":"duplicate@example.org","username":name})).await;
            assert_eq!(r.code(), "USERNAME_IS_ALREADY_TAKEN")
        }
        "taken" | "taken_case" | "available" => {
            let name = match case {
                "taken" => "foobar",
                "taken_case" => "FOObar",
                _ => "someone",
            };
            assert_eq!(
                ok(&t.post(AVAILABLE, json!({"username":name})).await)["available"],
                case == "available"
            )
        }
        "update_taken" | "update_case" | "anonymous" => {
            let mut req = t.post(
                "/update-user",
                json!({"username":if case=="update_case"{"FoObAr"}else{"foobar"}}),
            );
            if case != "anonymous" {
                req = req.headers(&t.sign_in_with_test_user().await.headers)
            }
            let r = req.await;
            if case == "anonymous" {
                assert_eq!(r.status(), 401)
            } else {
                assert_eq!(r.code(), "USERNAME_IS_ALREADY_TAKEN")
            }
        }
        "update"
        | "update_both"
        | "same"
        | "immutable_change"
        | "immutable_clear"
        | "immutable_first"
        | "immutable_same"
        | "immutable_display"
        | "immutable_normalize"
        | "validator_update"
        | "validator_change"
        | "disabled_update"
        | "immutable_bearer"
        | "immutable_api"
        | "bearer_same" => {
            let b = match case {
                "immutable_clear" => json!({"username":null}),
                "same" | "immutable_same" | "bearer_same" => json!({"username":"FOOBAR"}),
                "update_both" => json!({"username":"Changed","displayUsername":"Changed Display"}),
                "validator_change" => json!({"displayUsername":"invalid"}),
                "validator_update" | "immutable_display" => json!({"displayUsername":"#New"}),
                "immutable_normalize" => json!({"username":"___"}),
                _ => json!({"username":"Changed"}),
            };
            let token = ok(&r)["token"].as_str().unwrap().to_string();
            if case == "immutable_api" {
                let mut headers = HeaderMap::new();
                headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
                let err = t
                    .call("updateUser", ApiInput::new().headers(headers).body(b))
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.as_api_error().unwrap().code(),
                    Some("USERNAME_IS_IMMUTABLE")
                );
                return;
            }
            let req = t.post("/update-user", b.clone());
            let r = if case.contains("bearer") {
                req.bearer(&token).await
            } else {
                req.headers(&h).await
            };
            if matches!(
                case,
                "immutable_change" | "immutable_bearer" | "immutable_normalize" | "immutable_clear"
            ) {
                assert_eq!(r.code(), "USERNAME_IS_IMMUTABLE");
                return;
            }
            if case == "validator_change" {
                assert_eq!(r.code(), "INVALID_DISPLAY_USERNAME");
                return;
            }
            ok(&r);
            let u = &ok(&t.get("/get-session").headers(&h).await)["user"];
            if let Some(s) = b["username"].as_str() {
                assert_eq!(u["username"], s.to_lowercase())
            }
            if case == "disabled_update" {
                assert!(u.get("displayUsername").is_none())
            }
            if b["displayUsername"].is_string() {
                assert_eq!(u["displayUsername"], b["displayUsername"])
            }
        }
        "signin" | "callback" | "no_callback" | "normalize" | "wrong" | "unverified"
        | "verify_link" | "long" | "custom_login" | "canonical" => {
            let password = match case {
                "wrong" => "wrong".into(),
                "long" => "x".repeat(129),
                _ => t.test_user.password.clone(),
            };
            let name = if case == "normalize" {
                "foo_bar"
            } else {
                "FOOBAR"
            };
            let mut b = json!({"username":name,"password":password});
            if matches!(case, "callback" | "verify_link") {
                b["callbackURL"] = "/home?x=1&y=2".into()
            }
            if case == "canonical" {
                let id = u["id"].as_str().unwrap();
                internal(&t).await.create_account(record!{"userId"=>id,"providerId"=>"other","accountId"=>"external","password"=>"wrong"}).await.unwrap();
            }
            let r = t.post(SIGN, b.clone()).await;
            match case {
                "long" => assert_eq!(r.code(), "PASSWORD_TOO_LONG"),
                "custom_login" => assert_eq!(r.code(), "INVALID_USERNAME"),
                "wrong" => assert_eq!(r.code(), "INVALID_USERNAME_OR_PASSWORD"),
                "unverified" | "verify_link" => {
                    assert_eq!(r.code(), "EMAIL_NOT_VERIFIED");
                    if case == "verify_link" {
                        assert!(links.lock().unwrap().contains("%26y%3D2"))
                    }
                }
                "callback" => {
                    assert_eq!(ok(&r)["redirect"], true);
                    assert_eq!(r.location(), b["callbackURL"].as_str().unwrap())
                }
                _ => {
                    assert_eq!(ok(&r)["redirect"], false);
                    assert_eq!(ok(&r)["user"]["id"], u["id"])
                }
            }
        }
        _ => {
            assert_eq!(u["username"], "foobar");
            assert_eq!(u["displayUsername"], "FooBar")
        }
    }
}
cases!(names,
    signup_with_username: "signup",
    login_username: "signin",
    canonical: "canonical",
    callback: "callback",
    no_callback: "no_callback",
    update: "update",
    duplicate: "duplicate",
    update_taken: "update_taken",
    update_case: "update_case",
    anonymous: "anonymous",
    same: "same",
    update_both: "update_both",
    taken: "taken",
    taken_case: "taken_case",
    available: "available",
    display_unchanged: "display",
    display_only: "display_only",
    infer_username: "infer_username",
    both: "both",
    normalized_login: "normalize",
    case_sensitive: "case_sensitive",
    normalized_duplicate: "normalize_duplicate",
    display_normalize: "display_normalize",
    valid_display: "validator_good",
    invalid_display: "validator_bad",
    inferred_display: "validator_infer",
    update_display: "validator_update",
    invalid_change: "validator_change",
    custom_accept: "custom_valid",
    custom_reject: "custom_invalid",
    custom_login: "custom_login",
    wrong_password_first: "wrong",
    unverified: "unverified",
    immutable_signup: "immutable_signup",
    immutable_change: "immutable_change",
    immutable_clear: "immutable_clear",
    first_assignment: "immutable_first",
    immutable_same: "immutable_same",
    immutable_display: "immutable_display",
    empty_normalized: "immutable_normalize",
    verify_link: "verify_link",
    hidden_signup: "disabled_signup",
    hidden_update: "disabled_update",
    hidden_validator: "disabled_validator",
    long_password: "long",
    mapped_profile: "mapped",
    own_bearer: "bearer_same",
    immutable_bearer: "immutable_bearer",
    immutable_api: "immutable_api",
);
async fn malformed((path, body): (&str, bool)) {
    let t = instance(UsernamePlugin::default()).await;
    let mut req = t.request(http::Method::POST, path);
    if body {
        req = req.body("application/json", "null")
    }
    assert_eq!(req.await.status(), 400)
}
cases!(malformed,
    missing_signup: ("/sign-up/email",false),
    missing_update: ("/update-user",false),
    null_signup: ("/sign-up/email",true),
    null_update: ("/update-user",true),
);

async fn order((post, name, expected): (bool, &str, Option<&str>)) {
    let t = instance(UsernamePlugin {
        validate_after_normalization: post,
        username_normalization: Arc::new(|s| s.replace(' ', "").to_lowercase()),
        ..Default::default()
    })
    .await;
    let b = json!({"username":name});
    let available = t.post(AVAILABLE, b).await;
    let r = signup(&t, json!({"username":"TestUser"})).await;
    ok(&r);
    let sign = t
        .post(
            SIGN,
            json!({"username":name,"password":t.test_user.password}),
        )
        .await;
    if let Some(code) = expected {
        assert_eq!(sign.code(), code);
        assert_eq!(available.code(), code)
    } else {
        assert_eq!(ok(&available)["available"], true);
        assert_eq!(ok(&sign)["user"]["username"], "testuser")
    }
}
cases!(order,
    post_normalized: (true,"Test User",None),
    pre_normalized: (false,"TestUser",None),
    short_after_normalizing: (true,"a b",Some("USERNAME_TOO_SHORT")),
    invalid_before_normalizing: (false,"Test User",Some("INVALID_USERNAME")),
);
async fn bearer_order(first: bool) {
    let mut o = with_test_defaults(
        options(UsernamePlugin {
            immutable_username: true,
            ..Default::default()
        }),
        3000,
    )
    .await;
    o.plugins.clear();
    o.plugins.push(Arc::new(UsernamePlugin {
        immutable_username: true,
        ..Default::default()
    }));
    o.plugins
        .insert(usize::from(!first), Arc::new(BearerPlugin::default()));
    let db = better_auth_adapters::SqliteAdapter::in_memory().unwrap();
    Box::pin(db.migrate(&o)).await.unwrap();
    let auth = better_auth::BetterAuthBuilder::new(o).sqlite(db).build();
    let r=Box::pin(auth.api().call("signUpEmail",ApiInput::new().body(json!({"name":"Test","email":"foo@example.org","password":"abc123456","username":"First"})))).await.unwrap();
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        format!("Bearer {}", r.json()["token"].as_str().unwrap())
            .parse()
            .unwrap(),
    );
    for name in ["FIRST", "other"] {
        let res = Box::pin(
            auth.api().call(
                "updateUser",
                ApiInput::new()
                    .headers(h.clone())
                    .body(json!({"username":name})),
            ),
        )
        .await;
        if name == "FIRST" {
            res.unwrap();
        } else {
            assert_eq!(
                res.unwrap_err().as_api_error().unwrap().code(),
                Some("USERNAME_IS_IMMUTABLE")
            )
        }
    }
}
cases!(bearer_order,
    bearer_before_username: true,
    bearer_after_username: false,
);
