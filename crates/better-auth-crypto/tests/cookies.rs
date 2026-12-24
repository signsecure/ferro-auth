//! Header, configuration, and store cases from cookies.test.ts.
use better_auth_crypto::{SecretKey, build_secret_config, cookies::*, parse_secrets};
use http::{
    HeaderMap, Request,
    header::{COOKIE, SET_COOKIE},
};

fn defaults() -> CookieConfig {
    CookieConfig {
        production: Some(false),
        ..Default::default()
    }
}
fn cookies(config: CookieConfig) -> BetterAuthCookies {
    get_cookies(&config).unwrap()
}
fn token(config: CookieConfig) -> String {
    let c = cookies(config).session_token;
    serialize_set_cookie(&c.name, "value", &c.attributes).unwrap()
}
fn https() -> CookieConfig {
    CookieConfig {
        base_url: Some("https://example.com".into()),
        ..defaults()
    }
}
fn parsed(line: &str) -> CookieAttributes {
    parse_set_cookie_header(line).into_values().next().unwrap()
}
fn headers(cookie: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    if !cookie.is_empty() {
        h.insert(COOKIE, cookie.parse().unwrap());
    }
    h
}
#[test]
fn default_options() {
    assert_eq!(
        token(defaults()),
        "better-auth.session_token=value; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax"
    );
}
#[test]
fn multiple_cookies() {
    let c = cookies(defaults());
    let lines = [c.session_token, c.session_data]
        .map(|c| serialize_set_cookie(&c.name, "v", &c.attributes).unwrap())
        .join(", ");
    assert_eq!(parse_set_cookie_header(&lines).len(), 2);
}
#[test]
fn explicit_secure() {
    assert!(
        token(CookieConfig {
            use_secure_cookies: Some(true),
            ..defaults()
        })
        .contains("; Secure")
    );
    assert!(
        !token(CookieConfig {
            use_secure_cookies: Some(false),
            ..https()
        })
        .contains("Secure")
    );
}
#[test]
fn secure_from_url() {
    assert!(token(https()).starts_with("__Secure-"))
}
#[test]
fn production() {
    assert!(
        token(CookieConfig {
            production: Some(true),
            ..defaults()
        })
        .contains("; Secure")
    )
}
#[test]
fn custom_domain() {
    let line = token(CookieConfig {
        cross_subdomain_cookies: true,
        domain: Some("example.com".into()),
        ..defaults()
    });
    assert!(line.contains("Domain=example.com") && line.contains("SameSite=Lax"));
}
#[test]
fn domain_from_url() {
    assert!(
        token(CookieConfig {
            cross_subdomain_cookies: true,
            ..https()
        })
        .contains("Domain=example.com")
    )
}
#[test]
fn config() {
    let c = cookies(CookieConfig {
        cross_subdomain_cookies: true,
        cookie_prefix: Some("test-prefix".into()),
        use_secure_cookies: Some(true),
        domain: Some("example.com".into()),
        ..https()
    });
    assert_eq!(c.session_token.name, "__Secure-test-prefix.session_token");
    assert_eq!(c.session_token.attributes.secure, Some(true));
    assert_eq!(c.session_data.attributes.same_site.as_deref(), Some("lax"));
    assert_eq!(
        c.session_data.attributes.domain.as_deref(),
        Some("example.com")
    );
}
#[test]
fn priority() {
    assert!(
        get_cookies(&CookieConfig {
            cross_subdomain_cookies: true,
            ..defaults()
        })
        .is_err()
    );
    for (protocol, prod, secure) in [
        ("https", false, true),
        ("http", true, false),
        ("auto", true, true),
        ("auto", false, false),
    ] {
        let cfg = CookieConfig {
            dynamic_protocol: Some(protocol.into()),
            production: Some(prod),
            cross_subdomain_cookies: true,
            ..defaults()
        };
        assert_eq!(cookies(cfg).session_token.attributes.secure, Some(secure));
    }
    let mut cfg = https();
    cfg.default_cookie_attributes.max_age = Some(11);
    cfg.cookies.insert(
        "session_data".into(),
        BetterAuthCookie {
            name: "mine".into(),
            attributes: CookieAttributes {
                max_age: Some(12),
                http_only: Some(false),
                ..Default::default()
            },
        },
    );
    let c = cookies(cfg);
    assert_eq!(c.session_token.attributes.max_age, Some(604800));
    assert_eq!(c.session_data.attributes.max_age, Some(12));
    assert_eq!(c.session_data.name, "__Secure-mine");
    assert_eq!(c.session_data.attributes.http_only, Some(false));
}
#[test]
fn expires_commas() {
    let c = parse_set_cookie_header(
        "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/, b=2; Expires=Thu, 22 Oct 2015 07:28:00 GMT; Path=/",
    );
    assert_eq!(c["a"].value, "1");
    assert_eq!(c["b"].value, "2");
    assert_eq!(
        c["a"].expires.unwrap().to_rfc3339(),
        "2015-10-21T07:28:00+00:00"
    );
    assert_eq!(
        c["b"].expires.unwrap().to_rfc3339(),
        "2015-10-22T07:28:00+00:00"
    );
}
#[test]
fn encoded_value() {
    assert_eq!(
        parsed("token=hello%20world%3Dfoo; Path=/").value,
        "hello world=foo"
    )
}
#[test]
fn expires_then_plain() {
    let c =
        parse_set_cookie_header("session=xyz; Expires=Mon, 01 Jan 2026 00:00:00 GMT, token=abc");
    assert_eq!(c["session"].value, "xyz");
    assert_eq!(c["session"].expires.unwrap().timestamp(), 1767225600);
    assert_eq!(c["token"].value, "abc");
    assert!(c["token"].expires.is_none());
}
#[test]
fn gmt_substring() {
    let a = parsed(
        "session_data=testsessiondata; Path=/; Expires=Mon, 02 Mar 2026 05:42:16 GMT; Max-Age=300; Secure; HttpOnly; SameSite=lax",
    );
    assert_eq!(a.value, "testsessiondata");
    assert_eq!(a.expires.unwrap().to_rfc3339(), "2026-03-02T05:42:16+00:00");
}
fn expires(text: &str) {
    let map = parse_set_cookie_header(&format!("a=1; Expires={text}, b=2"));
    assert_eq!(map["a"].value, "1");
    assert_eq!(map["b"].value, "2");
    assert_eq!(
        map["a"].expires.unwrap().timestamp(),
        if text == "0" { 946684800 } else { 784111777 }
    );
}
#[test]
fn zero() {
    expires("0")
}
#[test]
fn rfc850() {
    expires("Sunday, 06-Nov-94 08:49:37 GMT")
}
#[test]
fn asctime() {
    expires("Sun Nov 6 08:49:37 1994")
}
#[test]
fn mixed_expires() {
    let c = parse_set_cookie_header(
        "a=1; Path=/; HttpOnly, b=2; Expires=Mon, 01 Jan 2026 00:00:00 GMT; Secure, c=3; SameSite=Lax",
    );
    assert_eq!(c.len(), 3);
    assert_eq!(c["b"].expires.unwrap().timestamp(), 1767225600);
    assert_eq!(c["c"].value, "3");
}
#[test]
fn partitioned() {
    let a = parsed("session=xyz; Path=/; Secure; HttpOnly; SameSite=None; Partitioned");
    assert_eq!(a.value, "xyz");
    assert_eq!(a.secure, Some(true));
    assert_eq!(a.http_only, Some(true));
    assert_eq!(a.partitioned, Some(true));
    assert_eq!(a.same_site.as_deref(), Some("none"));
}
#[test]
fn options() {
    let a = to_cookie_options(&parsed(
        "session=xyz; Path=/auth; Expires=Mon, 01 Jan 2026 00:00:00 GMT; Max-Age=300; Secure; HttpOnly; SameSite=None; Partitioned",
    ));
    assert_eq!(
        a,
        CookieAttributes {
            max_age: Some(300),
            path: Some("/auth".into()),
            expires: chrono::DateTime::from_timestamp(1767225600, 0),
            http_only: Some(true),
            secure: Some(true),
            same_site: Some("none".into()),
            partitioned: Some(true),
            ..Default::default()
        }
    );
}
macro_rules! strip {
    ($test:ident,$name:literal,$expected:literal) => {
        #[test]
        fn $test() {
            assert_eq!(strip_secure_cookie_prefix($name), $expected)
        }
    };
}
strip!(secure_prefix, "__Secure-session_token", "session_token");
strip!(host_prefix, "__Host-session_token", "session_token");
strip!(no_prefix, "session_token", "session_token");
strip!(infix, "my__Secure-cookie", "my__Secure-cookie");
strip!(empty_name, "", "");
strip!(secure_only, "__Secure-", "");
strip!(host_only, "__Host-", "");
strip!(nested_prefix, "__Secure-__Host-test", "__Host-test");
strip!(
    dotted,
    "__Secure-better-auth.session_token",
    "better-auth.session_token"
);

fn set(initial: &str, name: &str, value: &str, want: &str) {
    let mut h = headers(initial);
    set_request_cookie(&mut h, name, value);
    assert_eq!(h[COOKIE], want);
}
const TOKEN: &str = "better-auth.session_token";
#[test]
fn write_empty() {
    set("", TOKEN, "abc", "better-auth.session_token=abc")
}
#[test]
fn write_preserves() {
    set(
        "preference=dark; locale=en",
        TOKEN,
        "abc",
        "preference=dark; locale=en; better-auth.session_token=abc",
    )
}
#[test]
fn replace() {
    set(
        "better-auth.session_token=stale; locale=en",
        TOKEN,
        "fresh",
        "better-auth.session_token=fresh; locale=en",
    )
}
#[test]
fn ignore_malformed() {
    set(
        "valid=1; ; =orphan; locale=en",
        TOKEN,
        "abc",
        "valid=1; locale=en; better-auth.session_token=abc",
    )
}
#[test]
fn reserved() {
    set(
        "locale=en",
        "session",
        "foo;bar=baz",
        "locale=en; session=foo%3Bbar%3Dbaz",
    )
}
#[test]
fn encode_quotes() {
    set("", "token", "\"abc\"", "token=%22abc%22")
}
const LINE: &str = "better-auth.session_token=token";
fn check(source: &(impl CookieSource + ?Sized)) {
    assert_eq!(
        get_session_cookie(source, None, None).as_deref(),
        Some("token")
    )
}
#[test]
fn request() {
    check(&Request::builder().header(COOKIE, LINE).body(()).unwrap())
}
#[test]
fn direct() {
    check(&headers(LINE))
}
#[test]
fn readonly() {
    struct ReadOnly(HeaderMap);
    impl CookieSource for ReadOnly {
        fn cookie_header(&self) -> std::borrow::Cow<'_, str> {
            self.0.cookie_header()
        }
    }
    check(&ReadOnly(headers(LINE)));
}
#[test]
fn foreign() {
    struct External;
    impl CookieSource for External {
        fn cookie_header(&self) -> std::borrow::Cow<'_, str> {
            LINE.into()
        }
    }
    check(&External)
}
#[test]
fn production_cookie() {
    check("__Secure-better-auth.session_token=token")
}
macro_rules! lookup {
    ($module:ident,$secure:literal,$sep:literal) => {
        mod $module {
            use super::*;
            fn lookup(prefix: Option<&str>, name: Option<&str>) {
                let cookie = format!(
                    "{}{}{}{}=token-123",
                    $secure,
                    prefix.unwrap_or("better-auth"),
                    $sep,
                    name.unwrap_or("session_token")
                );
                assert_eq!(
                    get_session_cookie(&cookie, prefix, name).as_deref(),
                    Some("token-123")
                );
            }
            #[test]
            fn normal() {
                lookup(None, None)
            }
            #[test]
            fn prefix() {
                lookup(Some("myprefix"), None)
            }
            #[test]
            fn name() {
                lookup(None, Some("my_token"))
            }
            #[test]
            fn both() {
                lookup(Some("myprefix"), Some("my_token"))
            }
        }
    };
}
lookup!(plain_dot, "", ".");
lookup!(secure_dot, "__Secure-", ".");
lookup!(plain_dash, "", "-");
lookup!(secure_dash, "__Secure-", "-");
#[test]
fn prefer_secure() {
    check("better-auth.session_token=stale; __Secure-better-auth.session_token=token")
}
#[test]
fn empty_secure() {
    assert!(
        get_session_cookie(
            "better-auth.session_token=stale; __Secure-better-auth.session_token=",
            None,
            None
        )
        .is_none()
    )
}
#[test]
fn override_prefix() {
    let c = cookies(CookieConfig {
        cookie_prefix: Some("test-prefix".into()),
        ..https()
    });
    assert_eq!(
        get_session_cookie(
            &format!("{}=token", c.session_token.name),
            Some("test-prefix"),
            None
        )
        .unwrap(),
        "token"
    );
}
#[test]
fn override_name() {
    let mut c = https();
    c.cookies.insert(
        "session_token".into(),
        BetterAuthCookie {
            name: "test-session-token".into(),
            ..Default::default()
        },
    );
    assert_eq!(
        get_session_cookie(
            &format!("{}=token", cookies(c).session_token.name),
            Some("test"),
            Some("session-token")
        )
        .unwrap(),
        "token"
    );
}
fn pairs(separator: &str, padding: &str) {
    let s = format!(
        "better-auth.session_token=session-token.signature{padding}{separator}better-auth.session_data=session-data.signature{padding}"
    );
    let p = parse_cookies(&s);
    assert_eq!(p[TOKEN], format!("session-token.signature{padding}"));
    assert_eq!(
        p["better-auth.session_data"],
        format!("session-data.signature{padding}")
    );
}
#[test]
fn parse_pairs() {
    pairs("; ", "")
}
#[test]
fn padded() {
    pairs("; ", "=")
}
#[test]
fn no_space() {
    pairs(";", "")
}
#[test]
fn mixed_separators() {
    assert_eq!(
        parse_cookies("a=1; b=2;c=3;\td=4")
            .into_values()
            .collect::<Vec<_>>(),
        ["1", "2", "3", "4"]
    )
}
#[test]
fn session_no_space() {
    check("preference=dark;better-auth.session_token=token")
}
#[test]
fn chunk_no_space() {
    assert_eq!(
        get_chunked_cookie("data.0=chunkA;data.1=chunkB", "data").unwrap(),
        "chunkAchunkB"
    )
}
fn bad_chunk(s: &str) {
    assert!(
        get_chunked_cookie(
            &format!("better-auth.session_data.{s}=chunk"),
            "better-auth.session_data"
        )
        .is_none()
    )
}
#[test]
fn junk_chunk() {
    bad_chunk("0junk")
}
#[test]
fn nested_chunk() {
    bad_chunk("nested.0")
}
#[test]
fn zero_padded_chunk() {
    bad_chunk("01")
}
#[test]
fn negative_chunk() {
    bad_chunk("-1")
}
#[test]
fn empty() {
    assert!(parse_cookies("").is_empty())
}
#[test]
fn invalid_name() {
    assert_eq!(
        parse_cookies("bad name=v1; ok=v2; bad,name=v3; bad:name=v4"),
        parse_cookies("ok=v2")
    )
}
#[test]
fn invalid_values() {
    assert_eq!(
        parse_cookies("a=ok; b=has\rcr; c=has\"quote; d=has\\slash"),
        parse_cookies("a=ok")
    )
}
#[test]
fn spaces_commas() {
    let c = parse_cookies("a=hello world; b=v1,v2");
    assert_eq!(c["a"], "hello world");
    assert_eq!(c["b"], "v1,v2")
}
#[test]
fn first_equals() {
    assert_eq!(parse_cookies("a=b=c=d")["a"], "b=c=d")
}
#[test]
fn raw_crlf() {
    assert_eq!(
        parse_cookies("a=ok\r; b\r=1; c=v\nv; d=ok"),
        parse_cookies("d=ok")
    )
}
#[test]
fn quoted() {
    assert_eq!(
        parse_cookies("a=\"hello\"; b=plain; c=\"with space\""),
        parse_cookies("a=hello; b=plain; c=with space")
    )
}
fn apply(initial: &str, values: &[&str], want: &str) {
    let mut h = headers(initial);
    apply_set_cookies(&mut h, values.iter().copied());
    assert_eq!(h[COOKIE], want)
}
#[test]
fn merge_empty() {
    apply("", &["a=1; Path=/"], "a=1")
}
#[test]
fn strip_attrs() {
    apply(
        "",
        &["a=1; Path=/; HttpOnly; Secure; Max-Age=3600; SameSite=Lax"],
        "a=1",
    )
}
#[test]
fn merge_many() {
    apply("", &["a=1; Path=/", "b=2; Path=/"], "a=1; b=2")
}
#[test]
fn last_wins() {
    apply("a=old; b=keep", &["a=new; Path=/"], "a=new; b=keep")
}
#[test]
fn reencode() {
    apply(
        "session=safe",
        &["pref=foo%3Bbar=hello; Path=/"],
        "session=safe; pref=foo%3Bbar%3Dhello",
    )
}
#[test]
fn strip_quotes() {
    apply("", &["token=\"abc\"; Path=/"], "token=abc")
}
#[test]
fn expire_attrs() {
    let mut h = HeaderMap::new();
    let mut c = cookies(defaults()).session_token;
    c.attributes.path = Some("/custom".into());
    expire_cookie(&mut h, &c).unwrap();
    let a = parsed(h[SET_COOKIE].to_str().unwrap());
    assert_eq!(a.max_age, Some(0));
    assert_eq!(a.http_only, Some(true));
    assert_eq!(a.path.as_deref(), Some("/custom"));
}
#[test]
fn scrub_collapsed() {
    let mut h = HeaderMap::new();
    h.insert(
        SET_COOKIE,
        "keep=1; Path=/, target=valid; Path=/, target.0=chunk; Path=/"
            .parse()
            .unwrap(),
    );
    let mut c = cookies(defaults()).session_data;
    c.name = "target".into();
    expire_cookie(&mut h, &c).unwrap();
    let entries: Vec<_> = h
        .get_all(SET_COOKIE)
        .iter()
        .map(|s| s.to_str().unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], "keep=1; Path=/");
    assert!(entries[1].starts_with("target=; Max-Age=0; Path=/"));
}
#[test]
fn rotation_signature() {
    let key = SecretKey::from(
        build_secret_config(&parse_secrets("2:new,1:old").unwrap(), "legacy").unwrap(),
    );
    for secret in ["old", "new", "legacy"] {
        let signed = sign_cookie_value("a.b", &secret.into()).unwrap();
        assert_eq!(
            verify_signed_cookie_value(&signed, &key),
            (secret == "new").then_some("a.b")
        );
        assert!(verify_signed_cookie_value(&signed, &"bad".into()).is_none());
    }
}
#[test]
fn prefix_rules() {
    let a = CookieAttributes {
        domain: Some("example.com".into()),
        path: Some("/custom".into()),
        ..Default::default()
    };
    assert_eq!(
        serialize_set_cookie("__Host-a", "=", &a).unwrap(),
        "__Host-a=%3D; Path=/; Secure"
    );
    assert!(serialize_set_cookie("bad name", "123", &a).is_err());
    assert!(
        serialize_set_cookie(
            "a",
            "b",
            &CookieAttributes {
                max_age: Some(34560001),
                ..a
            }
        )
        .is_err()
    );
}

#[test]
fn split_request_headers_survive_updates() {
    let mut h = headers("a=first");
    h.append(COOKIE, LINE.parse().unwrap());
    h.append(COOKIE, "a=second; b=keep".parse().unwrap());
    check(&h);
    assert_eq!(
        h.cookie_header(),
        format!("a=first; {LINE}; a=second; b=keep")
    );
    set_request_cookie(&mut h, TOKEN, "fresh");
    assert_eq!(
        h.cookie_header(),
        format!("a=first; {TOKEN}=fresh; a=second; b=keep")
    );

    h.append(COOKIE, "c=third".parse().unwrap());
    apply_set_cookies(&mut h, ["a=updated; Path=/"]);
    assert_eq!(
        h.cookie_header(),
        format!("a=updated; {TOKEN}=fresh; b=keep; c=third")
    );
}

#[test]
fn opaque_sibling_never_hides_session() {
    let mut h = HeaderMap::new();
    let raw = b"city=Z\xfcrich; better-auth.session_token=token";
    h.append(COOKIE, http::HeaderValue::from_bytes(raw).unwrap());
    check(&h);
    set_request_cookie(&mut h, "x", "1");
    apply_set_cookies(&mut h, ["y=2"]);
    assert!(h[COOKIE].as_bytes().starts_with(raw));
    check(&h);
}

#[test]
fn first_lookup_and_last_bulk_parse() {
    let pairs = "a=first; a=second";
    assert_eq!(get_cookie(pairs, "a").as_deref(), Some("first"));
    assert_eq!(parse_cookies(pairs)["a"], "second");
    assert_eq!(get_chunked_cookie(pairs, "a").as_deref(), Some("first"));
    check(&format!("{LINE}; {TOKEN}=second"));
    let key = "secret".into();
    let signed = sign_cookie_value("valid", &key).unwrap();
    assert!(get_signed_cookie(&format!("a=invalid; a={signed}"), "a", &key).is_none());
    assert_eq!(
        get_signed_cookie(&format!("a={signed}; a=invalid"), "a", &key).as_deref(),
        Some("valid")
    );
}

#[test]
fn empty_signed_cookie_is_invalid() {
    let key = "secret".into();
    assert!(verify_signed_cookie_value(&sign_cookie_value("", &key).unwrap(), &key).is_none());
}

#[test]
fn max_age_uses_decimal_prefix() {
    assert_eq!(parsed("a=1; Max-Age=300.5").max_age, Some(300));
    assert_eq!(parsed("a=1; Max-Age=-20s").max_age, Some(-20));
    assert_eq!(parsed("a=1; Max-Age=+7 days").max_age, Some(7));
    assert_eq!(parsed("a=1; Max-Age=n/a").max_age, None);
}

#[test]
fn owned_factory_and_oauth_state_cleanup() {
    fn owned<T: Send + Sync + 'static>(value: T) -> T {
        value
    }
    let factory = owned(create_cookie_factory(https()).unwrap());
    let state = factory.create(
        "oauth_state",
        CookieAttributes {
            path: Some("/callback".into()),
            ..Default::default()
        },
    );
    assert_eq!(state.name, "__Secure-better-auth.oauth_state");
    let mut h = HeaderMap::new();
    h.append(SET_COOKIE, format!("{}=old", state.name).parse().unwrap());
    delete_session_cookie(&mut h, "", &cookies(https()), false, true, Some(&state)).unwrap();
    let state_lines: Vec<_> = h
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| parse_set_cookie_header(v.to_str().unwrap()).swap_remove(&state.name))
        .collect();
    assert_eq!(state_lines.len(), 1);
    assert_eq!(state_lines[0].max_age, Some(0));
    assert_eq!(state_lines[0].path.as_deref(), Some("/callback"));
    assert_eq!(state_lines[0].secure, Some(true));
}

#[test]
fn expiration_preserves_unrelated_wire_values() {
    let c = cookies(defaults());
    let mut h = HeaderMap::new();
    let untouched = [b"pref=a,b=c; Path=/".as_slice(), b"city=Z\xfcrich; Path=/"];
    for raw in untouched {
        h.append(SET_COOKIE, http::HeaderValue::from_bytes(raw).unwrap());
    }
    h.append(
        SET_COOKIE,
        http::HeaderValue::from_bytes(b"other=\xff; Path=/, better-auth.session_token=stale")
            .unwrap(),
    );
    assert!(has_pending_set_cookie(&h, TOKEN));
    expire_cookie(&mut h, &c.session_token).unwrap();
    for delete in [false, true] {
        if delete {
            delete_session_cookie(&mut h, "", &c, true, false, None).unwrap();
        }
        let values: Vec<_> = h
            .get_all(SET_COOKIE)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect();
        assert_eq!(&values[..2], &untouched);
        assert_eq!(values[2], b"other=\xff; Path=/");
        assert!(!values.iter().any(|v| v.ends_with(b"stale")));
    }
}

#[test]
fn account_oversize_warning() {
    let mut store = CookieStore::account(&cookies(defaults()).account_data, "");
    let warning = std::sync::OnceLock::new();
    let log = |msg: &str| warning.set(msg.to_owned()).unwrap();
    let parts = store
        .chunk_with_logger(&"x".repeat(MAX_COOKIE_SIZE * MAX_COOKIE_CHUNKS), Some(&log))
        .unwrap();
    assert!(parts.is_empty());
    assert!(
        warning
            .get()
            .unwrap()
            .starts_with("Account cookie is too large to store even after chunking")
    );
}
