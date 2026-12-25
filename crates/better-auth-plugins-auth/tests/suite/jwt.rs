use super::super::*;
#[tokio::test]
async fn token_accepts_marked_external_session() {
    let mut o = options(JwtPlugin::default());
    let external = Arc::new(Mutex::new(None::<SessionWithUser>));
    let input = external.clone();
    o.hooks.before = Some(AsyncCallback::from_async(move |c: HookEndpointContext| {
        let session = input.lock().unwrap().clone();
        async move {
            if c.path == "/token"
                && let Some(s) = session
            {
                better_auth::api::state::mark_session_outside_store(&s.session.token).await?;
                c.set_session(Some(s));
            }
            Ok(MiddlewareOutcome::Continue)
        }
    }));
    let t = Box::pin(get_test_instance(o)).await;
    let s = t.sign_in_with_test_user().await;
    let mut found = internal(&t)
        .await
        .find_session(s.token())
        .await
        .unwrap()
        .unwrap();
    found.session.token = "external".into();
    *external.lock().unwrap() = Some(found);
    let token = ok(&t.get("/token").await);
    assert_eq!(
        api(&t, "verifyJWT", token).await["payload"]["sub"],
        s.user_id()
    );
}

async fn session_header(reshape: bool) {
    let mut o = options(JwtPlugin::default());
    o.session.cookie_cache.enabled = Some(!reshape);
    if reshape {
        o.hooks.after = Some(AsyncCallback::from_async(
            |c: HookEndpointContext| async move {
                if c.path == "/get-session"
                    && let Some(s) = c.session()
                {
                    return Ok(MiddlewareOutcome::Respond(json!({"id":s.user.id}).into()));
                }
                Ok(MiddlewareOutcome::Continue)
            },
        ));
    }
    let t = Box::pin(get_test_instance(o)).await;
    let response = login(&t).await;
    let s = ok(&response);
    let headers = cookies(&response);
    let user_id = &s["user"]["id"];
    if !reshape {
        assert!(response.cookies().contains_key("better-auth.session_data"));
        internal(&t)
            .await
            .delete_session(s["token"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(t.get("/token").headers(&headers).await.status(), 401);
    }
    let r = t.get("/get-session").headers(&headers).await;
    let data = ok(&r);
    if reshape {
        assert_eq!(data, json!({"id":user_id}));
    } else {
        assert_eq!(&data["user"]["id"], user_id);
    }
    let token = r.header("set-auth-jwt").unwrap();
    assert_eq!(
        &api(&t, "verifyJWT", json!({"token":token})).await["payload"]["sub"],
        user_id
    );
}
cases!(session_header, cookie_cache_header: false, reshaped_header: true);

#[tokio::test]
async fn only_public_keys_are_cacheable() {
    let t = instance(JwtPlugin::default()).await;
    let s = t.sign_in_with_test_user().await;
    let token = t.get("/token").headers(&s.headers).await;
    ok(&token);
    assert!(token.header("cache-control").unwrap().contains("no-store"));
    let keys = t.get("/jwks").await;
    ok(&keys);
    assert!(
        keys.header("cache-control")
            .is_none_or(|v| !v.contains("no-store"))
    );
}
#[tokio::test]
async fn session_and_token() {
    let t = instance(JwtPlugin::default()).await;
    let s = t.sign_in_with_test_user().await;
    let r = t.get("/get-session").headers(&s.headers).await;
    ok(&r);
    let token = r.header("set-auth-jwt").unwrap();
    let key = &ok(&t.get("/jwks").await)["keys"][0];
    assert_eq!(
        jwt::verify_with_key(token, key).unwrap()["sub"],
        s.user_id()
    );
    let data = ok(&t.get("/token").headers(&s.headers).await);
    assert_eq!(
        api(&t, "verifyJWT", data).await["payload"]["sub"],
        s.user_id()
    );
}
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use better_auth_core::context::AuthEndpointContext;
use better_auth_crypto::decode_protected_header as header;
use jwt::{Algorithm, Algorithm::*, SigningOverrides};
async fn algorithm((alg, plain, bits): (Algorithm, bool, usize)) {
    let t = instance(JwtPlugin {
        algorithm: Some(alg),
        disable_private_key_encryption: plain,
        rsa_bits: bits,
        ..Default::default()
    })
    .await;
    let keys = ok(&t.get("/jwks").await);
    let key = &keys["keys"][0];
    assert_eq!(key["alg"], json!(alg));
    assert!(key.get("d").is_none());
    if matches!(alg, RS256 | PS256) {
        assert!(key.get("crv").is_none());
        assert_eq!(
            B64.decode(key["n"].as_str().unwrap()).unwrap().len() * 8,
            bits
        )
    }
    let row = t
        .db()
        .await
        .find_one(FindOneArgs::new(
            "jwks",
            [Where::eq("id", key["kid"].as_str().unwrap())],
        ))
        .await
        .unwrap()
        .unwrap();
    let stored: Value = serde_json::from_str(row["privateKey"].as_str().unwrap()).unwrap();
    assert_eq!(stored.is_object(), plain);
    assert_eq!(row["alg"].as_str(), key["alg"].as_str());
    assert_eq!(row.get("crv").and_then(|v| v.as_str()), key["crv"].as_str());
    let s = t.sign_in_with_test_user().await;
    let token = ok(&t.get("/token").headers(&s.headers).await);
    let r = t.get("/get-session").headers(&s.headers).await;
    for raw in [
        token["token"].as_str().unwrap(),
        r.header("set-auth-jwt").unwrap(),
    ] {
        let data = jwt::verify_with_key(raw, key).unwrap();
        assert_eq!(data["sub"], s.user_id());
        assert_eq!(
            data["exp"].as_i64().unwrap() - data["iat"].as_i64().unwrap(),
            900
        );
        assert_eq!(
            api(&t, "verifyJWT", json!({"token":raw})).await["payload"],
            data
        );
        let mut h = header(raw).unwrap();
        h["alg"] = if alg == ES256 { "ES512" } else { "ES256" }.into();
        let changed = format!(
            "{}.{}",
            B64.encode(h.to_string()),
            raw.split_once('.').unwrap().1
        );
        assert!(api(&t, "verifyJWT", json!({"token":changed})).await["payload"].is_null());
    }
}
cases!(algorithm,
    ed25519: (EdDSA,false,3072),
    ed25519_plain: (EdDSA,true,3072),
    p256: (ES256,false,3072),
    p256_plain: (ES256,true,3072),
    p521: (ES512,false,3072),
    p521_plain: (ES512,true,3072),
    rsa: (RS256,false,3072),
    rsa_plain: (RS256,true,2048),
    pss: (PS256,false,3072),
    pss_plain: (PS256,true,2048),
);
async fn jwt_flow(case: &str) {
    let mut p = JwtPlugin::default();
    if case.starts_with("remote") {
        p.remote_url = Some("https://example.org/public/keys?realm=one".into());
        p.algorithm = Some(ES256)
    }
    if case == "custom_path" {
        p.jwks_path = "/.well-known/jwks.json".into()
    }
    if case == "custom_payload" {
        p.define_payload = Some(AsyncCallback::from_async(|s: SessionWithUser| async move {
            Ok(json!({"mail":s.user.email}))
        }));
        p.get_subject = Some(AsyncCallback::from_async(|_| async {
            Ok("subject".into())
        }))
    }
    if case == "custom_adapter" {
        let rows = Arc::new(Mutex::new(vec![]));
        let list = rows.clone();
        p.get_jwks = Some(AsyncCallback::from_async(move |()| {
            let rows = list.lock().unwrap().clone();
            async move { Ok(rows) }
        }));
        p.create_jwk = Some(AsyncCallback::from_async(
            move |mut r: better_auth_core::db::DbRecord| {
                r.insert("id".into(), "custom".into());
                rows.lock().unwrap().push(r.clone());
                async move { Ok(r) }
            },
        ))
    }
    p.session_cookie_cache = case == "cache";
    p.disable_setting_jwt_header = case == "disable";
    let mut opts = options(p);
    if case == "cache" {
        opts.session.cookie_cache.enabled = Some(true);
        opts.session.cookie_cache.strategy = Some(CookieCacheStrategy::Jwt)
    }
    if case == "additional" {
        extra_fields(&mut opts)
    }
    let t = Box::pin(get_test_instance(opts)).await;
    if case == "custom_path" {
        assert_eq!(t.get("/jwks").await.status(), 404);
        assert_eq!(
            ok(&t.get("/.well-known/jwks.json").await)["keys"][0]["alg"],
            "EdDSA"
        );
        return;
    }
    if case == "client" {
        assert_eq!(
            t.post("/sign-jwt", json!({"payload":{}})).await.status(),
            404
        );
        return;
    }
    if case == "remote_url" {
        assert_eq!(t.get("/jwks").await.status(), 404);
        return;
    }
    if case == "server" {
        let b = api(
            &t,
            "signJWT",
            json!({"payload":{"sub":"123","jti":"unique"}}),
        )
        .await;
        assert_eq!(api(&t, "verifyJWT", b).await["payload"]["jti"], "unique");
        return;
    }
    let r = login(&t).await;
    let h = cookies(&r);
    let token = ok(&r)["token"].as_str().unwrap().to_string();
    if case == "expired" {
        internal(&t)
            .await
            .update_session(
                &token,
                record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
            )
            .await
            .unwrap();
    }
    if case == "revoked" {
        internal(&t).await.delete_session(&token).await.unwrap();
    }
    let session = t.get("/get-session").headers(&h).await;
    let r2 = t.get("/token").headers(&h).await;
    if matches!(case, "expired" | "revoked") {
        assert!(session.header("set-auth-jwt").is_none());
        assert_eq!(r2.status(), 401);
        return;
    }
    if case == "disable" {
        assert!(session.header("set-auth-jwt").is_none());
        ok(&r2);
        return;
    }
    if case == "cache" {
        let cache = r.cookies()["better-auth.session_data"].value.clone();
        assert_eq!(
            header(&cache).unwrap()["typ"],
            "better-auth.session-cache+jwt"
        );
        let ctx = AuthEndpointContext::new(context(&t).await);
        let signer = ctx
            .context
            .session_config
            .cookie_cache_signer
            .as_ref()
            .unwrap();
        assert!(signer.verify(&ctx, &cache).await.unwrap().is_some());
        assert!(
            signer
                .verify(&ctx, session.header("set-auth-jwt").unwrap())
                .await
                .unwrap()
                .is_none()
        );
        assert!(api(&t, "verifyJWT", json!({"token":cache})).await["payload"].is_null());
        return;
    }
    let signed = ok(&r2);
    let payload = api(&t, "verifyJWT", signed.clone()).await;
    assert!(payload["payload"].is_object());
    match case {
        "custom_payload" => {
            assert_eq!(payload["payload"]["mail"], t.test_user.email);
            assert_eq!(payload["payload"]["sub"], "subject")
        }
        "additional" => assert_eq!(payload["payload"]["protected"], "default"),
        "custom_adapter" => assert_eq!(
            header(signed["token"].as_str().unwrap()).unwrap()["kid"],
            "custom"
        ),
        "remote_sign" => assert_eq!(
            header(signed["token"].as_str().unwrap()).unwrap()["alg"],
            "ES256"
        ),
        _ => assert_eq!(payload["payload"]["sub"], ok(&r)["user"]["id"]),
    }
}
cases!(jwt_flow,
    expired: "expired",
    revoked: "revoked",
    custom_payload: "custom_payload",
    additional_fields: "additional",
    custom_path: "custom_path",
    custom_adapter: "custom_adapter",
    disable_header: "disable",
    cache_signer: "cache",
    remote_disables_jwks: "remote_url",
    remote_token: "remote_sign",
    server_sign: "server",
    client_sign_forbidden: "client",
);
async fn invalid_config(case: &str) {
    let mut p = JwtPlugin::default();
    match case {
        "sign" => p.sign = Some(AsyncCallback::from_async(|_| async { Ok("foo".into()) })),
        "remote" => p.remote_url = Some("https://issuer.example".into()),
        "cache" => p.session_cookie_cache = true,
        "bad_url" => {
            p.remote_url = Some("invalid".into());
            p.algorithm = Some(EdDSA)
        }
        _ => p.jwks_path = case.into(),
    }
    let t = Box::pin(get_test_instance_with(
        options(p),
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    ))
    .await;
    assert!(t.auth.context().await.is_err());
}
cases!(invalid_config,
    no_remote_sign: "sign",
    missing_alg: "remote",
    cache_strategy: "cache",
    invalid_url: "bad_url",
    invalid_path: "path",
    invalid_relative: "/a/../b",
    empty_path: "",
);
#[test]
fn expiration() {
    for (v, expected) in [
        (json!(3600), 3600),
        (json!("2024-01-01T00:00:00.500Z"), 1704067200),
        (json!("1h"), 3700),
        (json!("30 minutes"), 1900),
        (json!("1h ago"), -3500),
        (json!("-1h"), -3500),
    ] {
        assert_eq!(jwt::to_exp_jwt(&v, 100).unwrap(), expected)
    }
    for s in ["", "invalid", "abc123"] {
        assert!(jwt::to_exp_jwt(&json!(s), 100).is_err())
    }
}
mod multi_alg;
mod rotation;
mod sign_overrides;

async fn revoke_during_request(refresh: bool) {
    let mut o = options(JwtPlugin::default());
    let token = Arc::new(Mutex::new(None::<String>));
    if refresh {
        o.session.update_age = Some(0);
        let pending = token.clone();
        o.database_hooks.session.update.before =
            Some(AsyncCallback::from_async(move |event: HookData| {
                let token = pending.lock().unwrap().take();
                async move {
                    if let Some(token) = token {
                        event
                            .context
                            .unwrap()
                            .context
                            .require_internal_adapter()?
                            .delete_session(&token)
                            .await?;
                    }
                    Ok(HookDecision::Continue)
                }
            }));
    } else {
        o.hooks.before = Some(AsyncCallback::from_async(
            |c: HookEndpointContext| async move {
                if c.path == "/get-session" {
                    let s = Box::pin(better_auth::api::routes::session::get_session_from_ctx(
                        &c,
                        Default::default(),
                    ))
                    .await
                    .unwrap();
                    c.context
                        .require_internal_adapter()?
                        .delete_session(&s.session.token)
                        .await?;
                }
                Ok(MiddlewareOutcome::Continue)
            },
        ));
    }
    let t = Box::pin(get_test_instance(o)).await;
    let s = t.sign_in_with_test_user().await;
    if refresh {
        internal(&t)
            .await
            .update_session(
                s.token(),
                record! {"expiresAt"=>Utc::now()+Duration::days(2)},
            )
            .await
            .unwrap();
        *token.lock().unwrap() = Some(s.token().into());
    }
    let r = t.get("/get-session").headers(&s.headers).await;
    assert!(r.header("set-auth-jwt").is_none());
    if refresh {
        assert_eq!(r.status(), 401);
    } else {
        assert!(ok(&r).is_null());
    }
    assert!(
        internal(&t)
            .await
            .find_session(s.token())
            .await
            .unwrap()
            .is_none()
    );
}
cases!(revoke_during_request,
    revoked_during_refresh: true,
    revoked_after_before_hook_read: false,
);

#[tokio::test]
async fn first_key_in_transaction() {
    let p = JwtPlugin::default();
    let t = instance(p.clone()).await;
    let c = AuthEndpointContext::new(context(&t).await);
    let run = better_auth_core::context::run_with_transaction(&c.context.adapter, || async {
        p.sign_jwt(&c, json!({"sub":"user"}), SigningOverrides::default())
            .await
    });
    let token = tokio::time::timeout(std::time::Duration::from_secs(10), run)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p.verify_jwt(&c, &token).await.unwrap()["sub"], "user");
}

async fn no_issuer(explicit: bool) {
    use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
    let mut o = options(JwtPlugin {
        issuer: Some(String::new()),
        audience: Some(String::new()),
        ..Default::default()
    });
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let events = warnings.clone();
    o.logger = Some(Logger::new(LoggerOptions {
        log: Some(Arc::new(move |level, s, _| {
            if level == LogLevel::Warn {
                events.lock().unwrap().push(s.to_owned());
            }
        })),
        ..Default::default()
    }));
    let t = Box::pin(get_test_instance(o)).await;
    let payload = if explicit {
        json!({"sub":"u1","iss":"https://other.example","aud":"other"})
    } else {
        json!({"sub":"u1"})
    };
    let signed = api(&t, "signJWT", json!({"payload":payload})).await;
    let verified = api(&t, "verifyJWT", signed).await;
    assert_eq!(verified["payload"].is_object(), explicit);
    let messages = warnings.lock().unwrap();
    assert!(
        messages
            .iter()
            .any(|s| s.contains("verifying a JWT without checking its issuer"))
    );
    assert_eq!(
        messages
            .iter()
            .any(|s| s.contains("signed a JWT without an issuer or audience")),
        !explicit
    );
}
cases!(no_issuer,
    unresolved_rejects_empty_audience: false,
    unresolved_issuer_warning: true,
);

#[tokio::test]
async fn cache_algorithm_comes_from_key() {
    use better_auth_crypto::{JwsAlgorithm, sign_jws};
    let p = JwtPlugin {
        session_cookie_cache: true,
        algorithm: Some(RS256),
        rsa_bits: 2048,
        disable_private_key_encryption: true,
        ..Default::default()
    };
    let mut o = options(p);
    o.session.cookie_cache.enabled = Some(true);
    o.session.cookie_cache.strategy = Some(CookieCacheStrategy::Jwt);
    let t = Box::pin(get_test_instance(o)).await;
    let r = login(&t).await;
    ok(&r);
    let cache = r.cookies()["better-auth.session_data"].value.clone();
    let head = header(&cache).unwrap();
    let id = head["kid"].as_str().unwrap();
    let row = t
        .db()
        .await
        .find_one(FindOneArgs::new("jwks", [Where::eq("id", id)]))
        .await
        .unwrap()
        .unwrap();
    let mut key: Value = serde_json::from_str(row["privateKey"].as_str().unwrap()).unwrap();
    key["kid"] = json!(id);
    let payload: Value =
        serde_json::from_slice(&B64.decode(cache.split('.').nth(1).unwrap()).unwrap()).unwrap();
    let c = AuthEndpointContext::new(context(&t).await);
    let signer = c
        .context
        .session_config
        .cookie_cache_signer
        .as_ref()
        .unwrap();
    for (a, expected) in [(JwsAlgorithm::RS256, true), (JwsAlgorithm::PS256, false)] {
        let token = sign_jws(&payload, &key, a, head["typ"].as_str()).unwrap();
        assert_eq!(signer.verify(&c, &token).await.unwrap().is_some(), expected);
    }
}
