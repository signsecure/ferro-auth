//! Ported from `api/routes/cookie-cache-fallback.test.ts`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth::cookies::parse_cookies;
use better_auth_core::types::{
    CookieCacheOptions, CookieCacheStrategy, CookieOverride, CrossSubDomainCookies,
};
use better_auth_crypto::{SecretKey, symmetric_encode_jwt};
use chrono::{Duration, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::common::{Browser, empty_instance, headers, instance};

/// See <https://github.com/better-auth/better-auth/issues/11119>.
mod disabled_cookie_cache_fallback {
    use super::*;

    const SECRET: &str = "better-auth-retired-cookie-cache-test-secret";
    const CACHE_MAX_AGE: i64 = 5 * 60;
    const CHUNKS: [&str; 2] = ["custom.session.0", "custom.session.1"];

    fn configure(options: &mut better_auth::BetterAuthOptions) {
        options.secret = Some(SECRET.into());
        for (cookie, name) in [
            ("session_token", "custom.session_token"),
            ("session_data", "custom.session"),
        ] {
            let config = CookieOverride {
                name: Some(name.into()),
                ..Default::default()
            };
            options.advanced.cookies.insert(cookie.into(), config);
        }
    }

    fn retired_cache() -> String {
        let secret = SecretKey::from(SECRET);
        let payload = json!({ "retired": true });
        let token = symmetric_encode_jwt(&payload, &secret, "better-auth-session", 3600).unwrap();
        format!("custom.session={token}; custom.session.0=stale; custom.session.1=chunks")
    }

    async fn ignores_retired_session_data(
        enabled: bool,
        query: Option<(&str, &str)>,
        expected_max_age: i64,
    ) {
        let test = instance(|options| {
            configure(options);
            options.session.cookie_cache = CookieCacheOptions {
                enabled: Some(enabled),
                strategy: Some(CookieCacheStrategy::Compact),
                max_age: Some(CACHE_MAX_AGE),
                ..Default::default()
            };
        })
        .await;
        let browser = Browser::signed_in(&test).await;
        let cookies = browser.headers["cookie"].to_str().unwrap();
        let cookies = format!("{cookies}; {}", retired_cache());

        let mut request = test.get("/get-session").header("cookie", &cookies);
        if let Some((name, value)) = query {
            request = request.query(name, value);
        }
        let response = request.await;
        assert_eq!(
            response.json()["user"]["email"],
            test.test_user.email.as_str()
        );
        let cookies = response.cookies();
        assert_eq!(cookies["custom.session"].max_age, Some(expected_max_age));
        for name in CHUNKS {
            assert_eq!(cookies[name].max_age, Some(0), "{name}");
        }
        assert!(!cookies.contains_key("custom.session_token"));
    }

    #[tokio::test]
    async fn ignores_retired_session_data_when_caching_is_disabled_in_configuration() {
        ignores_retired_session_data(false, None, 0).await;
    }

    #[tokio::test]
    async fn ignores_retired_session_data_when_caching_is_disabled_for_the_request() {
        let query = Some(("disableCookieCache", "true"));
        ignores_retired_session_data(true, query, CACHE_MAX_AGE).await;
    }

    async fn clears_retired_session_data(session_token: &str) {
        let test = empty_instance(|options| {
            configure(options);
            options.session.cookie_cache.enabled = Some(false);
        })
        .await;
        let cookies = retired_cache() + session_token;
        let response = test.get("/get-session").header("cookie", &cookies).await;
        assert_eq!(response.json(), Value::Null);
        let cookies = response.cookies();
        for name in ["custom.session", CHUNKS[0], CHUNKS[1]] {
            assert_eq!(cookies[name].max_age, Some(0), "{name}");
        }
    }

    #[tokio::test]
    async fn clears_retired_session_data_when_session_token_is_missing() {
        clears_retired_session_data("").await;
    }

    #[tokio::test]
    async fn clears_retired_session_data_when_session_token_is_invalid() {
        clears_retired_session_data("; custom.session_token=invalid").await;
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9233>.
///
/// When cross-subdomain cookies are enabled on a live deployment, the browser
/// ends up with two `session_data` cookies of different scopes, and sends the
/// older one first. When that fails to verify, the session token decides.
mod cookie_cache_hmac_verification_failure_fallback {
    use super::*;

    fn enabled(strategy: Option<CookieCacheStrategy>, max_age: Option<i64>) -> CookieCacheOptions {
        CookieCacheOptions {
            enabled: Some(true),
            strategy,
            max_age,
            ..Default::default()
        }
    }

    fn encode(value: &Value) -> String {
        STANDARD.encode(value.to_string())
    }

    fn unsigned_cache(id: &str, age: Duration, left: Duration) -> String {
        let now = Utc::now();
        encode(&json!({
            "session": {
                "session": { "token": id, "userId": id },
                "user": { "id": id, "email": format!("{id}@example.com") },
                "updatedAt": (now - age).timestamp_millis(),
            },
            "expiresAt": (now + left).timestamp_millis(),
            "signature": "invalid-signature-that-will-fail-hmac-verification",
        }))
    }

    fn fake_cache() -> String {
        unsigned_cache("fake", Duration::zero(), Duration::minutes(5))
    }

    struct Fallback {
        restored: Value,
        set_cookie: String,
        email: String,
    }

    /// Signs in, then sends `session_data` with the valid session token.
    async fn fall_back(cache: CookieCacheOptions, session_data: &str) -> Fallback {
        let test = instance(|options| options.session.cookie_cache = cache).await;
        let mut browser = Browser::signed_in(&test).await;
        let email = test.test_user.email.clone();
        assert_eq!(browser.session().await["user"]["email"], email.as_str());

        let cookies = parse_cookies(browser.headers["cookie"].to_str().unwrap());
        let token = &cookies["better-auth.session_token"];
        let cookies =
            format!("better-auth.session_data={session_data}; better-auth.session_token={token}");
        let response = test.get("/get-session").header("cookie", &cookies).await;
        Fallback {
            restored: response.json(),
            set_cookie: response.set_cookie(),
            email,
        }
    }

    async fn assert_falls_back(cache: CookieCacheOptions, session_data: &str) {
        let result = fall_back(cache, session_data).await;
        assert_eq!(result.restored["user"]["email"], result.email.as_str());
    }

    const COMPACT: Option<CookieCacheStrategy> = Some(CookieCacheStrategy::Compact);

    #[tokio::test]
    async fn should_fall_through_to_session_token_db_validation_when_session_data_hmac_fails() {
        assert_falls_back(enabled(COMPACT, None), &fake_cache()).await;
    }

    #[tokio::test]
    async fn should_expire_malformed_compact_session_data_and_fall_through() {
        let result = fall_back(enabled(COMPACT, None), &STANDARD.encode("not-json")).await;
        assert_eq!(result.restored["user"]["email"], result.email.as_str());
        let cookies = result.set_cookie;
        assert!(cookies.contains("better-auth.session_data="), "{cookies}");
        assert!(cookies.contains("Max-Age=0"), "{cookies}");
    }

    /// Not part of the upstream suite: the chunks would otherwise stay behind
    /// and mix with those of the next cache.
    #[tokio::test]
    async fn should_expire_every_chunk_of_malformed_session_data() {
        for (strategy, data) in [
            (CookieCacheStrategy::Compact, STANDARD.encode("not-json")),
            (CookieCacheStrategy::Jwt, "invalid.jwt.token".into()),
            (CookieCacheStrategy::Jwe, "invalid.jwe.token.a.b".into()),
        ] {
            let cache = enabled(Some(strategy), None);
            let test = instance(|options| options.session.cookie_cache = cache).await;
            let browser = Browser::signed_in(&test).await;
            let token = browser.cookie("better-auth.session_token").unwrap();
            let (first, second) = data.split_at(5);
            let sent = format!(
                "better-auth.session_token={token}; better-auth.session_data.0={first}; better-auth.session_data.1={second}"
            );
            let response = test.get("/get-session").header("cookie", &sent).await;
            assert!(response.json()["user"].is_object());
            let cookies = response.cookies();
            for name in ["better-auth.session_data.0", "better-auth.session_data.1"] {
                assert_eq!(cookies[name].max_age, Some(0), "{strategy:?} {name}");
            }
            // The new cache fits in one cookie.
            assert!(!cookies["better-auth.session_data"].value.is_empty());

            // Without a refresh, no new cache is written that clears them.
            let request = test.get("/get-session").header("cookie", &sent);
            let response = request.query("disableRefresh", "true").await;
            assert!(response.json()["user"].is_object());
            let cookies = response.cookies();
            for name in ["", ".0", ".1"] {
                let name = format!("better-auth.session_data{name}");
                assert_eq!(cookies[&name].max_age, Some(0), "{strategy:?} {name}");
            }
        }
    }

    #[tokio::test]
    async fn should_still_return_null_when_both_session_data_and_session_token_are_invalid() {
        let test = instance(|options| options.session.cookie_cache = enabled(COMPACT, None)).await;
        Browser::signed_in(&test).await;
        let cookies = format!(
            "better-auth.session_data={}; better-auth.session_token=invalid-token.invalid-signature",
            fake_cache()
        );
        let response = test.get("/get-session").header("cookie", &cookies).await;
        assert_eq!(response.json(), Value::Null);
    }

    #[tokio::test]
    async fn should_work_with_jwt_strategy_when_hmac_verification_fails() {
        let cache = enabled(Some(CookieCacheStrategy::Jwt), None);
        assert_falls_back(cache, "invalid.jwt.token").await;
    }

    #[tokio::test]
    async fn should_work_with_jwe_strategy_when_decryption_fails() {
        let cache = enabled(Some(CookieCacheStrategy::Jwe), None);
        assert_falls_back(cache, "invalid.jwe.token.here.test").await;
    }

    #[tokio::test]
    async fn should_handle_cross_subdomain_cookie_migration_without_silent_logout() {
        let test = instance(|options| {
            options.base_url = Some("https://www.app.example.com".into());
            options.session.cookie_cache = enabled(None, Some(10));
            options.advanced.cross_sub_domain_cookies = Some(CrossSubDomainCookies {
                enabled: true,
                domain: Some(".example.com".into()),
                ..Default::default()
            });
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        assert_ne!(browser.session().await, Value::Null);
        let cookies = parse_cookies(browser.headers["cookie"].to_str().unwrap());
        let token = &cookies["__Secure-better-auth.session_token"];

        let now = Utc::now();
        let date = |seconds| {
            let date = now + Duration::seconds(seconds);
            date.to_rfc3339_opts(SecondsFormat::Millis, true)
        };
        let stale = encode(&json!({
            "session": {
                "session": {
                    "token": "old-session-token",
                    "userId": "old-user-id",
                    "expiresAt": date(-1),
                    "createdAt": date(0),
                    "updatedAt": date(0),
                },
                "user": {
                    "id": "old-user-id",
                    "email": test.test_user.email,
                    "name": test.test_user.name,
                    "emailVerified": false,
                    "createdAt": date(0),
                    "updatedAt": date(0),
                },
                "updatedAt": now.timestamp_millis() - 60_000,
            },
            "expiresAt": now.timestamp_millis() - 1000,
            "signature": "stale-signature-from-old-domain-cookie",
        }));
        // The older cookie comes first, as browsers send it.
        let cookies = format!(
            "__Secure-better-auth.session_data={stale}; __Secure-better-auth.session_token={token}"
        );
        let sent = headers([("cookie", cookies.as_str())]);
        let session = test.get("/get-session").headers(&sent).await.json();
        assert_eq!(session["user"]["email"], test.test_user.email.as_str());
    }

    #[tokio::test]
    async fn should_work_during_cookie_cache_window_even_with_stale_session_data() {
        let stale = unsigned_cache("stale", Duration::hours(1), Duration::seconds(-1));
        assert_falls_back(enabled(None, Some(60)), &stale).await;
    }
}
