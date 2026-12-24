//! Cookie-cache and session lifecycle cases from cookies.test.ts.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use better_auth_crypto::{cookies::*, *};
use http::{HeaderMap, Request, header::SET_COOKIE};
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

static KEY: LazyLock<SecretKey> = LazyLock::new(|| "better-auth.secret".into());
fn options<'a>() -> CacheOptions<'a> {
    CacheOptions {
        secret: Some(&KEY),
        ..Default::default()
    }
}
fn session() -> Value {
    json!({"id":"s1","token":"session-token","userId":"u1","expiresAt":"2099-01-01T00:00:00.000Z","createdAt":"2026-01-01T01:02:03.000Z","updatedAt":"2026-01-01T01:02:03.000Z"})
}
fn user() -> Value {
    json!({"id":"u1","email":"cache@test.com","emailVerified":true,"name":"Cache User","createdAt":"2026-01-01T01:02:03.000Z","updatedAt":"2026-01-01T01:02:03.000Z"})
}
fn cookies() -> BetterAuthCookies {
    get_cookies(&CookieConfig {
        production: Some(false),
        ..Default::default()
    })
    .unwrap()
}
fn bake(user: &Value, config: &BetterAuthCookies, opts: &CacheOptions<'_>) -> HeaderMap {
    let mut out = HeaderMap::new();
    set_session_cookie(&mut out, "", config, &session(), user, opts).unwrap();
    out
}
fn request(out: &HeaderMap) -> HeaderMap {
    let mut h = HeaderMap::new();
    set_cookie_to_header(&mut h, out);
    h
}
fn lines(out: &HeaderMap) -> String {
    out.get_all(SET_COOKIE)
        .iter()
        .map(|h| h.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(", ")
}
fn token(opts: &CacheOptions<'_>) -> String {
    encode_cookie_cache(&cache_payload(&session(), &user(), opts).unwrap(), opts).unwrap()
}
fn read(opts: &CacheOptions<'_>) -> Value {
    let c = cookies();
    let h = request(&bake(&user(), &c, opts));
    let data = get_cookie_cache(&h, &c.session_data, opts)
        .unwrap()
        .unwrap();
    assert_eq!(data["user"]["email"], "cache@test.com");
    assert_eq!(data["session"]["token"], "session-token");
    data
}
#[test]
fn get_cache() {
    read(&options());
}
#[test]
fn dont_remember() {
    let opts = CacheOptions {
        dont_remember_me: Some(true),
        ..options()
    };
    let c = cookies();
    let response = bake(&user(), &c, &opts);
    let attrs = parse_set_cookie_header(&lines(&response));
    assert!(attrs[&c.session_token.name].max_age.is_none());
    assert!(attrs[&c.session_data.name].max_age.is_none());
    assert_eq!(
        verify_signed_cookie_value(&attrs[&c.dont_remember_token.name].value, &KEY),
        Some("true")
    );
    let mut next = HeaderMap::new();
    set_session_cookie(
        &mut next,
        &request(&response).cookie_header(),
        &c,
        &session(),
        &user(),
        &CacheOptions {
            dont_remember_me: Some(false),
            ..options()
        },
    )
    .unwrap();
    assert_eq!(
        parse_set_cookie_header(&lines(&next))[&c.dont_remember_token.name].max_age,
        Some(0)
    );
}
#[test]
fn invalid_cookie() {
    let wrong = "wrong-secret".into();
    assert!(
        decode_cookie_cache(
            &token(&options()),
            &CacheOptions {
                secret: Some(&wrong),
                ..options()
            }
        )
        .unwrap()
        .is_none()
    );
    assert!(
        get_cookie_cache("", &cookies().session_data, &options())
            .unwrap()
            .is_none()
    );
}
fn missing_secret(strategy: CacheStrategy) {
    let opts = CacheOptions {
        strategy,
        ..Default::default()
    };
    let result = decode_cookie_cache("bad", &opts);
    if std::env::var("BETTER_AUTH_SECRET").is_ok_and(|s| !s.is_empty()) {
        assert!(result.unwrap().is_none())
    } else {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("getCookieCache requires a secret to be provided")
        )
    }
}
#[test]
fn secret_required() {
    missing_secret(CacheStrategy::Compact)
}
fn large_user() -> Value {
    let mut u = user();
    for field in ["customField1", "customField2", "customField3"] {
        u[field] = json!("x".repeat(2000))
    }
    u
}
#[test]
fn large_cookie() {
    let log = |_: &str| panic!("cache should fit");
    let out = bake(
        &large_user(),
        &cookies(),
        &CacheOptions {
            warn: Some(&log),
            ..options()
        },
    );
    assert!(lines(&out).contains("session_data.0="));
}
#[test]
fn sensitive_endpoint() {
    let c = cookies();
    let h = request(&bake(&user(), &c, &options()));
    let mut req = Request::builder()
        .uri("/change-password?disableCookieCache=")
        .body(())
        .unwrap();
    *req.headers_mut() = h;
    assert!(
        get_cookie_cache(&req, &c.session_data, &options())
            .unwrap()
            .is_some()
    );
    let sensitive = CacheOptions {
        disable_cache: true,
        ..options()
    };
    assert!(
        get_cookie_cache(&req, &c.session_data, &sensitive)
            .unwrap()
            .is_none()
    );
}
fn filtered(extra: Value, exclude: &[&str]) -> Value {
    let mut u = user();
    u.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let opts = CacheOptions {
        exclude_user_fields: exclude,
        ..options()
    };
    let data = cache_payload(&session(), &u, &opts).unwrap();
    decode_cookie_cache(&encode_cookie_cache(&data, &opts).unwrap(), &opts)
        .unwrap()
        .unwrap()
        .payload["user"]
        .clone()
}
#[test]
fn exclude_user_field() {
    let u = filtered(json!({"internalNote":"secret"}), &["internalNote"]);
    assert_eq!(u["email"], "cache@test.com");
    assert!(u.get("internalNote").is_none());
}
#[test]
fn multiple_fields() {
    let u = filtered(
        json!({"internalNotes":"secret","adminFlags":true,"publicBio":"bio","preferences":{}}),
        &["internalNotes", "adminFlags"],
    );
    assert_eq!(u["publicBio"], "bio");
    assert!(u["preferences"].is_object());
    assert!(u.get("internalNotes").is_none() && u.get("adminFlags").is_none());
}
#[test]
fn reduce_size() {
    let extra = json!({"largeBio":"x".repeat(9000),"smallField":"small"});
    let u = filtered(extra.clone(), &["largeBio"]);
    assert_eq!(u["smallField"], "small");
    assert!(u.get("largeBio").is_none());
    assert!(u.to_string().len() < filtered(extra, &[]).to_string().len());
}
#[test]
fn filter_session() {
    let mut s = session();
    s["internalSessionData"] = json!("secret");
    let opts = CacheOptions {
        exclude_session_fields: &["internalSessionData"],
        ..options()
    };
    let p = cache_payload(&s, &user(), &opts).unwrap();
    let data = decode_cookie_cache(&encode_cookie_cache(&p, &opts).unwrap(), &opts)
        .unwrap()
        .unwrap()
        .payload;
    assert!(data["session"].get("internalSessionData").is_none());
    assert!(data["session"]["token"].is_string());
}
#[test]
fn unknown_fields() {
    let u = filtered(json!({"knownField":"hidden","unknown":12}), &["knownField"]);
    assert_eq!(u["unknown"], 12);
    assert_eq!(u["email"], "cache@test.com");
    assert!(u.get("knownField").is_none());
    assert!(u["name"].is_string());
}
#[test]
fn jwt() {
    read(&CacheOptions {
        strategy: CacheStrategy::Jwt,
        ..options()
    });
}
#[test]
fn jwe() {
    read(&CacheOptions {
        strategy: CacheStrategy::Jwe,
        ..options()
    });
}
fn ed() -> (Jwk, Jwks) {
    let private = generate_jwk(JwsAlgorithm::EdDSA).unwrap();
    let keys = generate_jwks(std::slice::from_ref(&private)).unwrap();
    (private, keys)
}
fn jwks<'a>(key: &'a Jwk, keys: &'a Jwks) -> CacheOptions<'a> {
    CacheOptions {
        strategy: CacheStrategy::Jwt,
        signing_key: Some(key),
        jwks: Some(keys),
        issuer: Some("https://example.com"),
        ..options()
    }
}
#[test]
fn jwt_with_jwks() {
    let (key, keys) = ed();
    let opts = jwks(&key, &keys);
    let t = token(&opts);
    let h = decode_protected_header(&t).unwrap();
    assert_eq!(h["alg"], "EdDSA");
    assert!(h["kid"].is_string());
    assert_eq!(h["typ"], SESSION_COOKIE_JWT_TYPE);
    let data = decode_cookie_cache(
        &t,
        &CacheOptions {
            secret: None,
            signing_key: None,
            ..opts
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        data.expires_at,
        data.payload["exp"].as_i64().unwrap() * 1000
    );
    let data = data.payload;
    assert_eq!(data["iss"], "https://example.com");
    assert_eq!(data["aud"], SESSION_COOKIE_JWT_AUDIENCE);
    assert_eq!(data["sub"], data["user"]["id"]);
    assert_eq!(data["sid"], data["session"]["token"]);
    assert_eq!(data["user"]["email"], "cache@test.com");
    assert!(verify_session_cookie_jwt_with_jwks(&t, &keys, Some("other"), None).is_none());
    assert!(verify_session_cookie_jwt_with_jwks(&t, &keys, None, Some("other")).is_none());
}
#[test]
fn compact() {
    read(&CacheOptions {
        strategy: CacheStrategy::Compact,
        ..options()
    });
}
#[test]
fn logger() {
    let count = AtomicUsize::new(0);
    let log = |msg: &str| {
        assert!(msg.contains("schema validation"));
        count.fetch_add(1, Ordering::Relaxed);
    };
    let opts = CacheOptions {
        warn: Some(&log),
        ..options()
    };
    read(&opts);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    let mut u = user();
    u["emailVerified"] = Value::Null;
    let t = encode_cookie_cache(&cache_payload(&session(), &u, &opts).unwrap(), &opts).unwrap();
    assert!(decode_cookie_cache(&t, &opts).unwrap().is_none());
    assert_eq!(count.load(Ordering::Relaxed), 1);
}
#[test]
fn invalid_jwt() {
    assert!(
        decode_cookie_cache(
            "invalid.jwt.token",
            &CacheOptions {
                strategy: CacheStrategy::Jwt,
                ..options()
            }
        )
        .unwrap()
        .is_none()
    )
}
#[test]
fn jwt_secret_required() {
    missing_secret(CacheStrategy::Jwt)
}
#[test]
fn reject_plugin_token() {
    let (key, keys) = ed();
    let opts = jwks(&key, &keys);
    let claims = verify_jws(&token(&opts), &key, JwsAlgorithm::EdDSA).unwrap();
    let t = sign_jws(&claims, &key, JwsAlgorithm::EdDSA, Some("JWT")).unwrap();
    assert!(decode_cookie_cache(&t, &opts).unwrap().is_none());
    for field in ["sub", "sid", "iss", "aud"] {
        let mut bad = claims.clone();
        bad[field] = json!("incorrect");
        let t = sign_jws(
            &bad,
            &key,
            JwsAlgorithm::EdDSA,
            Some(SESSION_COOKIE_JWT_TYPE),
        )
        .unwrap();
        assert!(decode_cookie_cache(&t, &opts).unwrap().is_none());
    }
}
#[test]
fn wrong_jwks() {
    let (key, keys) = ed();
    let other = ed().1;
    assert!(
        decode_cookie_cache(&token(&jwks(&key, &keys)), &jwks(&key, &other))
            .unwrap()
            .is_none()
    );
}
#[test]
fn default_compact() {
    let decoded: Value = serde_json::from_slice(&B64.decode(token(&options())).unwrap()).unwrap();
    assert!(decoded["signature"].is_string());
    assert!(decoded["expiresAt"].is_number());
}
fn check_chunked(opts: &CacheOptions<'_>) {
    let c = cookies();
    let u = large_user();
    let response = bake(&u, &c, opts);
    let raw = lines(&response);
    assert!(raw.contains("session_data.0=") && raw.contains("session_data.1="));
    let data = get_cookie_cache(&request(&response), &c.session_data, opts)
        .unwrap()
        .unwrap();
    assert_eq!(data["user"], u);
    assert!(data["session"]["token"].is_string());
}
#[test]
fn chunk_over_4k() {
    check_chunked(&options())
}
#[test]
fn chunk_jwks() {
    let (key, keys) = ed();
    check_chunked(&jwks(&key, &keys))
}
#[test]
fn reconstruct() {
    let mut u = user();
    u["largeField"] = json!("y".repeat(2500));
    let c = cookies();
    let response = bake(&u, &c, &options());
    let h = request(&response);
    let data = get_cookie_cache(&h, &c.session_data, &options())
        .unwrap()
        .unwrap();
    assert_eq!(data["user"]["largeField"], u["largeField"]);
    assert_eq!(
        get_chunked_cookie("a.10=c;a.2=b;a.0=a", "a").unwrap(),
        "abc"
    );
}
#[test]
fn delete_chunks() {
    let c = cookies();
    let response = bake(&large_user(), &c, &options());
    let h = request(&response);
    let mut out = response.clone();
    delete_session_cookie(&mut out, &h.cookie_header(), &c, false, false, None).unwrap();
    let attrs = parse_set_cookie_header(&lines(&out));
    for name in parse_cookies(&h.cookie_header()).keys() {
        assert_eq!(attrs[name].max_age, Some(0));
        assert!(attrs[name].value.is_empty())
    }
    assert!(attrs.contains_key("better-auth.session_data.1"));
}
#[test]
fn single_under_4k() {
    let c = cookies();
    let response = bake(&user(), &c, &options());
    assert!(lines(&response).contains("session_data="));
    assert!(!lines(&response).contains("session_data.0="));
    assert!(
        get_cookie_cache(&request(&response), &c.session_data, &options())
            .unwrap()
            .is_some()
    );
}
#[test]
fn attribute_overhead() {
    let c = get_cookies(&CookieConfig {
        cookie_prefix: Some(format!("better-auth-{}", "x".repeat(80))),
        ..Default::default()
    })
    .unwrap();
    let mut u = user();
    u["entraProfile"] = json!("x".repeat(2500));
    let out = bake(&u, &c, &options());
    assert!(lines(&out).contains("session_data.0="));
    for v in out.get_all(SET_COOKIE) {
        assert!(v.as_bytes().len() <= 4050)
    }
    assert_eq!(
        get_cookie_cache(&request(&out), &c.session_data, &options())
            .unwrap()
            .unwrap()["user"],
        u
    );
}
fn check_oversize(c: &BetterAuthCookies, u: Value) {
    let count = AtomicUsize::new(0);
    let log = |msg: &str| {
        assert!(msg.starts_with("Session cookie is too large to store even after chunking"));
        count.fetch_add(1, Ordering::Relaxed);
    };
    let out = bake(
        &u,
        c,
        &CacheOptions {
            warn: Some(&log),
            ..options()
        },
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    let pairs = parse_cookies(&request(&out).cookie_header());
    assert_eq!(pairs.len(), 1);
    assert_eq!(
        verify_signed_cookie_value(&pairs[&c.session_token.name], &KEY),
        Some("session-token")
    );
}
#[test]
fn too_large() {
    let mut u = user();
    u["blob"] = json!("x".repeat(420000));
    check_oversize(&cookies(), u);
}
#[test]
fn prefix_overflow() {
    let c = get_cookies(&CookieConfig {
        cookie_prefix: Some("x".repeat(4100)),
        ..Default::default()
    })
    .unwrap();
    check_oversize(&c, user());
}
#[test]
fn clean_stale() {
    let c = cookies();
    let mut store = CookieStore::new(&c.session_data, "better-auth.session_data=stale");
    let updates = store.chunk(&"a".repeat(8500)).unwrap();
    assert_eq!(updates.len(), 4);
    assert_eq!(updates[0].attributes.max_age, Some(0));
    let updates = store.chunk("short").unwrap();
    assert_eq!(
        updates
            .iter()
            .filter(|c| c.attributes.max_age == Some(0))
            .count(),
        3
    );
    assert_eq!(store.clean().len(), 1);
    assert!(store.clean().is_empty());
}
fn switch(fresh: bool) {
    let cookie = cookies().account_data;
    let issue = |id: &str| {
        let mut out = HeaderMap::new();
        set_account_cookie(&mut out, "", &cookie, &KEY, &json!({"userId":id})).unwrap();
        out
    };
    let old = request(&issue("first"));
    let mut out = if fresh {
        issue("second")
    } else {
        HeaderMap::new()
    };
    let mut second = user();
    second["id"] = json!("second");
    second["email"] = json!("switch-second@test.com");
    let mut new_session = session();
    new_session["userId"] = json!("second");
    let opts = CacheOptions {
        account_cookie: Some(&cookie),
        bind_account_to_user: true,
        ..options()
    };
    set_session_cookie(
        &mut out,
        &old.cookie_header(),
        &cookies(),
        &new_session,
        &second,
        &opts,
    )
    .unwrap();
    let cache = get_cookie_cache(&request(&out), &cookies().session_data, &opts)
        .unwrap()
        .unwrap();
    assert_eq!(cache["user"]["email"], "switch-second@test.com");
    let attrs = parse_set_cookie_header(&lines(&out));
    if fresh {
        assert_ne!(attrs[&cookie.name].max_age, Some(0));
        assert_eq!(
            get_account_cookie(&request(&out).cookie_header(), &cookie, &KEY).unwrap()["userId"],
            "second"
        );
    } else {
        assert_eq!(attrs[&cookie.name].max_age, Some(0));
        assert!(attrs[&cookie.name].value.is_empty());
    }
}
#[test]
fn keep_fresh_account() {
    switch(true)
}
#[test]
fn expire_stale_account() {
    switch(false)
}
#[test]
fn fresh_snapshot() {
    assert!(
        decode_cookie_cache(&token(&options()), &options())
            .unwrap()
            .is_some()
    )
}
#[test]
fn expired_session() {
    let mut s = session();
    s["expiresAt"] = json!("2000-01-01T00:00:00.000Z");
    for strategy in [
        CacheStrategy::Compact,
        CacheStrategy::Jwt,
        CacheStrategy::Jwe,
    ] {
        let opts = CacheOptions {
            strategy,
            ..options()
        };
        let t = encode_cookie_cache(&cache_payload(&s, &user(), &opts).unwrap(), &opts).unwrap();
        assert!(decode_cookie_cache(&t, &opts).unwrap().is_none());
    }
}
#[test]
fn expired_window() {
    for strategy in [
        CacheStrategy::Compact,
        CacheStrategy::Jwt,
        CacheStrategy::Jwe,
    ] {
        let opts = CacheOptions {
            strategy,
            max_age: Some(-60),
            ..options()
        };
        assert!(decode_cookie_cache(&token(&opts), &opts).unwrap().is_none());
    }
}
#[test]
fn altered_compact_text() {
    let opts = options();
    let mut u = user();
    u["staffLevel"] = Value::Null;
    let t = encode_cookie_cache(&cache_payload(&session(), &u, &opts).unwrap(), &opts).unwrap();
    assert_eq!(
        decode_cookie_cache(&t, &opts).unwrap().unwrap().payload["user"]["staffLevel"],
        Value::Null
    );
    let text = String::from_utf8(B64.decode(t).unwrap()).unwrap();
    for altered in [
        text.replace("\"staffLevel\":null", "\"staffLevel\":1e999"),
        format!(" {text}"),
        text.replace(
            "\"staffLevel\":null",
            "\"staffLevel\":1,\"staffLevel\":null",
        ),
    ] {
        assert!(
            decode_cookie_cache(&B64.encode(altered), &opts)
                .unwrap()
                .is_none()
        );
    }
}
#[test]
fn javascript_compact() {
    let fixture = "eyJzZXNzaW9uIjp7InNlc3Npb24iOnsiaWQiOiJzIiwidG9rZW4iOiJ0b2siLCJ1c2VySWQiOiJ1IiwiZXhwaXJlc0F0IjoiMjA5OS0wMS0wMVQwMDowMDowMC4wMDBaIn0sInVzZXIiOnsiaWQiOiJ1IiwibmFtZSI6IlRlc3QiLCJlbWFpbCI6ImFAYi5jb20iLCJlbWFpbFZlcmlmaWVkIjpmYWxzZX0sInVwZGF0ZWRBdCI6MTcwMDAwMDAwMDAwMCwidmVyc2lvbiI6IjEifSwiZXhwaXJlc0F0Ijo0MTAyNDQ0ODAwMDAwLCJzaWduYXR1cmUiOiJJSzdVM0tMbzRtdWpqMUJDSzFQZDlUM2dPQ0l2d1ZMSjI3b2NnQkxmLVlrIn0";
    let secret = "secret-a-at-least-32-chars-long!!".into();
    assert_eq!(
        decode_cookie_cache(
            fixture,
            &CacheOptions {
                secret: Some(&secret),
                ..options()
            }
        )
        .unwrap()
        .unwrap()
        .payload["user"]["email"],
        "a@b.com"
    );
}
#[test]
fn version_and_rotation() {
    let rotated = build_secret_config(
        &parse_secrets("2:current,1:better-auth.secret").unwrap(),
        "",
    )
    .unwrap()
    .into();
    for strategy in [
        CacheStrategy::Compact,
        CacheStrategy::Jwt,
        CacheStrategy::Jwe,
    ] {
        let opts = CacheOptions {
            strategy,
            version_fn: Some(|_, u| u["id"].as_str().unwrap().into()),
            ..options()
        };
        let t = token(&opts);
        assert_eq!(
            decode_cookie_cache(
                &t,
                &CacheOptions {
                    strategy,
                    secret: Some(&rotated),
                    version: Some("u1".into()),
                    ..Default::default()
                }
            )
            .unwrap()
            .is_some(),
            strategy == CacheStrategy::Jwe
        );
        assert!(
            decode_cookie_cache(
                &t,
                &CacheOptions {
                    strategy,
                    version: Some("v2".into()),
                    ..options()
                }
            )
            .unwrap()
            .is_none()
        );
    }
}
#[test]
fn external_session_is_never_cached() {
    let opts = CacheOptions {
        outside_store: true,
        ..options()
    };
    assert!(bake(&user(), &cookies(), &opts).is_empty());
    assert!(
        decode_cookie_cache(&token(&options()), &opts)
            .unwrap()
            .is_none()
    );
}

#[test]
fn inherit_verified_marker_and_refresh_session_only_cache() {
    let c = cookies();
    let name = &c.dont_remember_token.name;
    let signed = sign_cookie_value("true", &KEY).unwrap();
    for (header, inherited) in [
        (format!("{name}={signed}; {name}=invalid"), true),
        (format!("{name}=invalid; {name}={signed}"), false),
        (
            format!(
                "{name}={}",
                sign_cookie_value("true", &"retired".into()).unwrap()
            ),
            false,
        ),
    ] {
        let mut out = HeaderMap::new();
        let opts = CacheOptions {
            session_expires_in: Some(7200),
            ..options()
        };
        set_session_cookie(&mut out, &header, &c, &session(), &user(), &opts).unwrap();
        let attrs = parse_set_cookie_header(&lines(&out));
        assert_eq!(
            attrs[&c.session_token.name].max_age,
            (!inherited).then_some(7200)
        );
        assert_eq!(
            attrs[&c.session_data.name].max_age,
            (!inherited).then_some(300)
        );
        assert_eq!(attrs.contains_key(name), inherited);
        if inherited {
            assert_eq!(attrs[name].max_age, None);
            assert_eq!(
                get_signed_cookie(&request(&out), name, &KEY).as_deref(),
                Some("true")
            );
            let data = decode_cookie_cache(&attrs[&c.session_data.name].value, &opts)
                .unwrap()
                .unwrap();
            let ttl = data.expires_at - data.payload["updatedAt"].as_i64().unwrap();
            assert!((60000..61000).contains(&ttl));
        }
    }
}

#[test]
fn session_lifetime_and_overrides_apply_only_to_token() {
    let mut c = cookies();
    c.session_token.attributes.max_age = Some(5);
    let mut opts = CacheOptions {
        session_expires_in: Some(7200),
        ..options()
    };
    let attrs = parse_set_cookie_header(&lines(&bake(&user(), &c, &opts)));
    assert_eq!(attrs[&c.session_token.name].max_age, Some(7200));
    assert!(!attrs.contains_key(&c.dont_remember_token.name));
    opts.overrides = Some(CookieAttributes {
        max_age: Some(99),
        path: Some("/app".into()),
        ..Default::default()
    });
    let attrs = parse_set_cookie_header(&lines(&bake(&user(), &c, &opts)));
    assert_eq!(attrs[&c.session_token.name].max_age, Some(99));
    assert_eq!(attrs[&c.session_token.name].path.as_deref(), Some("/app"));
    assert_eq!(attrs[&c.session_data.name].max_age, Some(300));
    assert_eq!(attrs[&c.session_data.name].path.as_deref(), Some("/"));
}

#[test]
fn verified_cache_reports_wire_expiration_and_accepts_owned_version() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<CacheOptions<'static>>();
    for strategy in [
        CacheStrategy::Compact,
        CacheStrategy::Jwt,
        CacheStrategy::Jwe,
    ] {
        let opts = CacheOptions {
            strategy,
            version: Some(format!("v{}", 3)),
            ..options()
        };
        let t = token(&opts);
        let cache = decode_cookie_cache(&t, &opts).unwrap().unwrap();
        assert_eq!(cache.payload["version"], "v3");
        let expected = if strategy == CacheStrategy::Compact {
            let wrapper: Value = serde_json::from_slice(&B64.decode(&t).unwrap()).unwrap();
            wrapper["expiresAt"].as_i64().unwrap()
        } else {
            cache.payload["exp"].as_i64().unwrap() * 1000
        };
        assert_eq!(cache.expires_at, expected);
        let cookie = cookies().session_data;
        let header = format!("{}={t}; {}=invalid", cookie.name, cookie.name);
        assert_eq!(
            get_cookie_cache(&header, &cookie, &opts).unwrap().unwrap(),
            cache.payload
        );
    }
}
