//! Ported from `api/rate-limiter/rate-limiter.test.ts`.
//!
//! Upstream moves a fake clock. Here time passes for real where counters are
//! in memory, with short windows, and rows in the database are moved into the
//! past.

use std::sync::Arc;
use std::time::Duration;

use better_auth::BetterAuthOptions;
use better_auth::test_utils::{TestConfig, TestInstance, TestResponse, get_test_instance_with};
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{AdapterAction, CreateArgs, UpdateArgs, Where};
use better_auth_core::env::{Env, LogLevel};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, CustomRateLimitRule, RateLimitRule, RateLimitStorageKind,
};
use better_auth_utils::create_rate_limit_key;
use better_auth_utils::ip::{NormalizeIpOptions, normalize_ip};
use chrono::Utc;
use serde_json::json;
use tokio::sync::Notify;
use tokio::time::sleep;

use crate::common::{
    Browser, Logs, Tasks, TestStorage, Watch, empty_instance, instance, options, rows,
};

const SIGN_IN: &str = "/sign-in/email";

fn rule(window: u64, max: u64) -> CustomRateLimitRule {
    CustomRateLimitRule::Rule(RateLimitRule { window, max })
}

/// Enables rate limits with custom rules.
fn limit<const N: usize>(options: &mut BetterAuthOptions, rules: [(&str, CustomRateLimitRule); N]) {
    options.rate_limit.enabled = Some(true);
    options.rate_limit.custom_rules = rules
        .into_iter()
        .map(|(path, rule)| (path.to_owned(), rule))
        .collect();
}

fn limit_all(options: &mut BetterAuthOptions, window: u64, max: u64) {
    limit(options, []);
    options.rate_limit.window = Some(window);
    options.rate_limit.max = Some(max);
}

async fn sign_in(test: &TestInstance) -> TestResponse {
    let user = &test.test_user;
    let body = json!({ "email": user.email, "password": user.password });
    test.post(SIGN_IN, body).await
}

/// Signs in several times and checks that only the first requests pass.
async fn assert_limited_after(test: &TestInstance, allowed: usize, requests: usize) {
    for i in 0..requests {
        let expected = if i < allowed { 200 } else { 429 };
        assert_eq!(sign_in(test).await.status(), expected, "request {i}");
    }
}

mod limits {
    use super::*;

    async fn limited() -> TestInstance {
        instance(|options| limit_all(options, 10, 20)).await
    }

    /// See <https://github.com/better-auth/better-auth/issues/11463>.
    #[tokio::test]
    async fn should_send_json_content_type_for_rate_limit_responses() {
        let test = empty_instance(|options| limit_all(options, 10, 1)).await;
        let request = || {
            let request = test.get("/get-session");
            request
                .header("x-forwarded-for", "203.0.113.114")
                .into_future()
        };
        assert_eq!(request().await.status(), 200);
        let limited = request().await;
        assert_eq!(limited.status(), 429);
        assert_eq!(limited.header("content-type"), Some("application/json"));
        assert!(limited.header("x-retry-after").is_some());
        let message = "Too many requests. Please try again later.";
        assert_eq!(limited.json(), json!({ "message": message }));
    }

    #[tokio::test]
    async fn should_return_429_after_3_request_for_sign_in() {
        assert_limited_after(&limited().await, 3, 5).await;
    }

    #[tokio::test]
    async fn should_reset_the_limit_after_the_window_period() {
        let test = instance(|options| limit(options, [(SIGN_IN, rule(2, 3))])).await;
        assert_limited_after(&test, 3, 5).await;
        sleep(Duration::from_millis(2100)).await;
        assert_limited_after(&test, 3, 5).await;
    }

    #[tokio::test]
    async fn should_respond_the_correct_retry_after_header() {
        let test = limited().await;
        assert_limited_after(&test, 3, 3).await;
        sleep(Duration::from_millis(1100)).await;
        assert_eq!(sign_in(&test).await.header("x-retry-after"), Some("9"));
    }

    #[tokio::test]
    async fn should_rate_limit_based_on_the_path() {
        let test = limited().await;
        assert_limited_after(&test, 3, 4).await;
        Browser::new(&test)
            .sign_up("new-test@email.com", "test")
            .await;
    }

    #[tokio::test]
    async fn non_special_rules_limits() {
        let test = limited().await;
        for i in 0..25 {
            let expected = if i >= 20 { 429 } else { 200 };
            assert_eq!(test.get("/get-session").await.status(), expected, "{i}");
        }
    }

    #[tokio::test]
    async fn query_params_should_be_ignored() {
        let test = limited().await;
        for i in 0..25 {
            let request = test.get("/list-sessions");
            let response = request.query("test-query", &i.to_string()).await;
            let expected = if i >= 20 { 429 } else { 401 };
            assert_eq!(response.status(), expected, "{i}");
        }
    }
}

/// Moves the counters in the database into the past.
async fn pass_millis(test: &TestInstance, millis: i64) {
    for row in rows(test, "rateLimit", vec![]).await {
        let at = row["lastRequest"].as_i64().unwrap() - millis;
        let key = Where::eq("key", row["key"].clone());
        let update = UpdateArgs::new("rateLimit", vec![key], record! { "lastRequest" => at });
        test.db().await.update(update).await.unwrap();
    }
}

mod atomic_concurrent_enforcement {
    use super::*;

    const WINDOW: u64 = 2;

    async fn limited(storage: RateLimitStorageKind) -> TestInstance {
        instance(|options| {
            limit(options, [(SIGN_IN, rule(WINDOW, 1))]);
            options.rate_limit.storage = Some(storage);
        })
        .await
    }

    /// Lets time pass, wherever the counters are.
    async fn wait(test: &TestInstance, storage: RateLimitStorageKind, millis: u64) {
        if storage == RateLimitStorageKind::Database {
            pass_millis(test, i64::try_from(millis).unwrap()).await;
        } else {
            sleep(Duration::from_millis(millis)).await;
        }
    }

    async fn lets_exactly_one_of_two_simultaneous_requests_through(storage: RateLimitStorageKind) {
        let test = limited(storage).await;
        let (a, b) = tokio::join!(sign_in(&test), sign_in(&test));
        let mut statuses = [a.status(), b.status()];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 429]);
    }

    async fn resets_after(storage: RateLimitStorageKind, millis: u64) {
        let test = limited(storage).await;
        assert_limited_after(&test, 1, 2).await;
        wait(&test, storage, millis).await;
        assert_eq!(sign_in(&test).await.status(), 200);
    }

    macro_rules! with_storage {
        ($($module:ident => $storage:ident),*) => {$(
            mod $module {
                use super::*;

                #[tokio::test]
                async fn lets_exactly_one_of_two_simultaneous_requests_through() {
                    let storage = RateLimitStorageKind::$storage;
                    super::lets_exactly_one_of_two_simultaneous_requests_through(storage).await;
                }

                #[tokio::test]
                async fn resets_the_count_once_the_window_elapses() {
                    resets_after(RateLimitStorageKind::$storage, WINDOW * 1000 + 100).await;
                }

                #[tokio::test]
                async fn resets_the_count_at_the_exact_window_boundary() {
                    resets_after(RateLimitStorageKind::$storage, WINDOW * 1000).await;
                }
            }
        )*};
    }

    with_storage!(memory => Memory, database => Database);
}

/// Stores a counter that was last used some seconds ago.
async fn count_one(test: &TestInstance, path: &str, seconds_ago: i64) -> String {
    let key = create_rate_limit_key("127.0.0.1", path);
    let at = Utc::now().timestamp_millis() - seconds_ago * 1000;
    let row = record! { "key" => key.as_str(), "count" => 1, "lastRequest" => at };
    let database = test.db().await;
    database
        .create(CreateArgs::new("rateLimit", row))
        .await
        .unwrap();
    key
}

async fn has_counter(test: &TestInstance, key: &str) -> bool {
    !rows(test, "rateLimit", vec![Where::eq("key", key)])
        .await
        .is_empty()
}

mod database_rate_limit_pruning {
    use super::*;

    #[tokio::test]
    async fn keeps_active_rows_from_longer_configured_windows() {
        let tasks = Tasks::default();
        let test = instance(|options| {
            limit(options, [("/get-session", rule(120, 10))]);
            options.rate_limit.storage = Some(RateLimitStorageKind::Database);
            tasks.collect(options);
        })
        .await;
        let long = count_one(&test, "/get-session", 90).await;
        count_one(&test, SIGN_IN, 11).await;
        assert_eq!(sign_in(&test).await.status(), 200);
        tasks.finish().await;
        assert!(has_counter(&test, &long).await);
    }

    #[tokio::test]
    async fn prunes_stale_rows_using_the_longest_observed_dynamic_window() {
        let tasks = Tasks::default();
        let dynamic = CustomRateLimitRule::Dynamic(AsyncCallback::from_async(|_| async {
            Ok(Some(RateLimitRule {
                window: 120,
                max: 10,
            }))
        }));
        let test = instance(|options| {
            limit(options, [(SIGN_IN, dynamic)]);
            options.rate_limit.storage = Some(RateLimitStorageKind::Database);
            tasks.collect(options);
        })
        .await;
        let active = count_one(&test, "/dynamic-active", 90).await;
        let stale = count_one(&test, "/dynamic-stale", 130).await;
        count_one(&test, SIGN_IN, 130).await;
        assert_eq!(sign_in(&test).await.status(), 200);
        tasks.finish().await;
        assert!(has_counter(&test, &active).await);
        assert!(!has_counter(&test, &stale).await);
    }

    /// See <https://github.com/better-auth/better-auth/issues/10618>.
    #[tokio::test]
    async fn awaits_expired_row_cleanup_when_no_background_handler_is_configured() {
        let watch = Watch::default();
        let test = empty_instance(|options| {
            limit_all(options, 10, 20);
            options.rate_limit.storage = Some(RateLimitStorageKind::Database);
            options.database = Some(watch.memory());
        })
        .await;
        count_one(&test, "/get-session", 11).await;
        let resume = Arc::new(Notify::new());
        *watch.pause.lock().unwrap() = Some((AdapterAction::DeleteMany, resume.clone()));

        let mut request = test.get("/get-session").into_future();
        let settled = tokio::time::timeout(Duration::from_millis(100), &mut request).await;
        assert!(settled.is_err(), "the cleanup was not awaited");
        assert_eq!(watch.count(AdapterAction::DeleteMany, "rateLimit"), 1);
        resume.notify_one();
        assert_eq!(request.await.status(), 200);
    }
}

/// Some drivers return 64-bit integers as text. See
/// <https://github.com/better-auth/better-auth/issues/11519>.
#[tokio::test]
async fn should_respond_with_the_remaining_seconds_when_last_request_is_text() {
    let mut watch = Watch::default();
    watch.rewrite = Some(|model, row| {
        if model == "rateLimit" {
            let text = row["lastRequest"].as_i64().unwrap().to_string();
            row.insert("lastRequest".into(), DbValue::String(text));
        }
    });
    let test = instance(|options| {
        limit(options, [(SIGN_IN, rule(60, 1))]);
        options.rate_limit.storage = Some(RateLimitStorageKind::Database);
        options.database = Some(watch.memory());
    })
    .await;
    assert_eq!(sign_in(&test).await.status(), 200);
    let row = &rows(&test, "rateLimit", vec![]).await[0];
    let last: i64 = row["lastRequest"].as_str().unwrap().parse().unwrap();
    let key = Where::eq("key", row["key"].clone());
    let earlier = record! { "lastRequest" => last - 1001 };
    let update = UpdateArgs::new("rateLimit", vec![key], earlier);
    test.db().await.update(update).await.unwrap();

    let blocked = sign_in(&test).await;
    assert_eq!(blocked.status(), 429);
    assert_eq!(blocked.header("x-retry-after"), Some("59"));
}

/// Our counters are plain numbers, as the storage decides how it counts.
#[tokio::test]
async fn should_use_custom_storage() {
    let storage = TestStorage::new();
    let test = instance(|options| {
        limit(options, []);
        options.secondary_storage = Some(Arc::new(storage.clone()));
    })
    .await;
    assert_eq!(test.get("/get-session").await.status(), 200);
    assert_eq!(storage.len(), 3);
    let key = "127.0.0.1|/sign-in/email";
    for i in 0..4 {
        let expected = if i >= 3 { 429 } else { 200 };
        assert_eq!(sign_in(&test).await.status(), expected);
        assert_eq!(storage.value(key).unwrap(), (i + 1).to_string());
        let ttls = storage.ttls.all().into_iter().rev();
        let ttl = ttls.into_iter().find(|(name, _)| name == key).unwrap().1;
        assert_eq!(ttl, Some(10));
    }
}

mod custom_rules {
    use super::*;

    async fn with_rules() -> TestInstance {
        instance(|options| {
            let rules = [
                ("/sign-in/*", rule(10, 2)),
                ("/sign-up/email", rule(10, 3)),
                ("/get-session", CustomRateLimitRule::Disabled),
            ];
            limit(options, rules);
            options.rate_limit.storage = Some(RateLimitStorageKind::Database);
        })
        .await
    }

    #[tokio::test]
    async fn should_use_custom_rules() {
        let test = with_rules().await;
        assert_limited_after(&test, 2, 4).await;
        for i in 0..5 {
            let body = json!({
                "email": format!("{i}@test.com"),
                "password": test.test_user.password,
                "name": "test",
            });
            let expected = if i >= 3 { 429 } else { 200 };
            assert_eq!(test.post("/sign-up/email", body).await.status(), expected);
        }
    }

    #[tokio::test]
    async fn should_use_default_rules_if_custom_rules_are_not_defined() {
        let test = with_rules().await;
        for i in 0..5 {
            assert_eq!(test.get("/list-sessions").await.status(), 401, "{i}");
        }
        let counters = rows(&test, "rateLimit", vec![]).await;
        assert_eq!(counters[0]["count"], DbValue::Integer(5));
    }

    #[tokio::test]
    async fn should_not_rate_limit_if_custom_rule_is_false() {
        let test = with_rules().await;
        for i in 0..110 {
            assert_eq!(test.get("/get-session").await.status(), 200, "{i}");
        }
        assert!(rows(&test, "rateLimit", vec![]).await.is_empty());
    }
}

async fn in_env(node_env: &str, change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
    let options = options(|options| {
        limit_all(options, 10, 3);
        change(options);
    });
    let config = TestConfig {
        env: Some(Env::from_vars([("NODE_ENV", node_env)])),
        ..Default::default()
    };
    get_test_instance_with(options, config).await
}

mod development_and_test_environment {
    use super::*;

    async fn limits_localhost(node_env: &str) {
        let storage = TestStorage::new();
        let test = in_env(node_env, |options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        assert_limited_after(&test, 3, 4).await;
        let keys = storage.keys().into_iter();
        let keys: Vec<_> = keys.filter(|key| key.ends_with(SIGN_IN)).collect();
        assert_eq!(keys, ["127.0.0.1|/sign-in/email"]);
    }

    #[tokio::test]
    async fn should_work_in_development_environment() {
        limits_localhost("development").await;
    }

    #[tokio::test]
    async fn should_work_in_test_environment() {
        limits_localhost("test").await;
    }
}

mod missing_client_ip_warning {
    use super::*;

    const WARNING: &str = "Rate limiting could not determine a client IP and is falling back to a single shared per-path bucket. Ensure your runtime forwards a trusted client IP header, then set `advanced.ipAddress.ipAddressHeaders` or `advanced.ipAddress.trustedProxies` so the address can be resolved.";

    #[tokio::test]
    async fn should_point_users_to_the_options_when_no_client_ip_is_available() {
        let logs = Logs::new();
        let test = in_env("production", |options| {
            options.logger = Some(logs.logger_at(Some(LogLevel::Warn)));
        })
        .await;
        assert_ne!(test.get("/get-session").await.status(), 429);
        assert_eq!(logs.warnings(), [WARNING]);
        assert_eq!(logs.len(), 1);
    }

    #[tokio::test]
    async fn should_not_warn_for_paths_whose_custom_rule_disables_rate_limiting() {
        let logs = Logs::new();
        let test = in_env("production", |options| {
            limit(options, [("/get-session", CustomRateLimitRule::Disabled)]);
            options.logger = Some(logs.logger_at(Some(LogLevel::Warn)));
        })
        .await;
        test.get("/get-session").await;
        assert!(logs.is_empty(), "{:?}", logs.all());
        test.get("/ok").await;
        assert_eq!(logs.warnings(), [WARNING]);
        assert_eq!(logs.len(), 1);
    }

    #[tokio::test]
    async fn should_fail_closed_and_still_enforce_the_limit_when_no_client_ip_is_available() {
        let test = in_env("production", |_| {}).await;
        for i in 0..6 {
            let expected = if i >= 3 { 429 } else { 200 };
            assert_eq!(test.get("/get-session").await.status(), expected, "{i}");
        }
    }
}

mod forwarded_ip_chains {
    use super::*;

    /// Signs in with addresses that change where clients control them.
    async fn assert_limited(test: &TestInstance, chain: impl Fn(usize) -> String) {
        let user = &test.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        for i in 0..4 {
            let request = test.post(SIGN_IN, body.clone());
            let response = request.header("x-forwarded-for", &chain(i + 20)).await;
            let expected = if i >= 3 { 429 } else { 200 };
            assert_eq!(response.status(), expected, "{i}");
        }
    }

    #[tokio::test]
    async fn should_not_key_limits_by_untrusted_forwarded_chain_entries() {
        let storage = TestStorage::new();
        let test = in_env("production", |options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        assert_limited(&test, |i| format!("198.51.100.{i}, 10.0.0.5")).await;
        assert!(storage.value("no-trusted-ip|/sign-in/email").is_some());
    }

    #[tokio::test]
    async fn should_key_the_real_client_when_trusted_proxies_are_configured() {
        let storage = TestStorage::new();
        let test = in_env("production", |options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
            options.advanced.ip_address.trusted_proxies = Some(vec!["10.0.0.0/8".into()]);
        })
        .await;
        let chain = |i| format!("203.0.113.{i}, 198.51.100.10, 10.0.0.5");
        assert_limited(&test, chain).await;
        assert!(storage.value("198.51.100.10|/sign-in/email").is_some());
        assert!(storage.value("no-trusted-ip|/sign-in/email").is_none());
    }
}

mod ipv6_address_normalization_and_rate_limiting {
    use super::*;

    fn normalize(ip: &str) -> String {
        normalize_ip(ip, NormalizeIpOptions::default())
    }

    fn normalize_64(ip: &str) -> String {
        let ipv6_subnet = Some(64);
        normalize_ip(ip, NormalizeIpOptions { ipv6_subnet })
    }

    #[test]
    fn should_normalize_ipv6_addresses_to_canonical_form() {
        for ip in [
            "2001:db8::1",
            "2001:DB8::1",
            "2001:0db8::1",
            "2001:db8:0::1",
            "2001:0db8:0:0:0:0:0:1",
        ] {
            assert_eq!(normalize(ip), "2001:0db8:0000:0000:0000:0000:0000:0000");
        }
    }

    #[test]
    fn should_convert_ipv4_mapped_ipv6_to_ipv4() {
        for ip in ["::ffff:192.0.2.1", "::FFFF:192.0.2.1", "::ffff:c000:0201"] {
            assert_eq!(normalize(ip), "192.0.2.1");
        }
    }

    #[test]
    fn should_support_ipv6_subnet_rate_limiting() {
        for ip in [
            "2001:db8:abcd:1234:0000:0000:0000:0001",
            "2001:db8:abcd:1234:1111:2222:3333:4444",
            "2001:db8:abcd:1234:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(normalize_64(ip), "2001:0db8:abcd:1234:0000:0000:0000:0000");
        }
    }

    #[test]
    fn should_rate_limit_different_ipv6_subnets_separately() {
        let of = |subnet: u16, host: u8| normalize_64(&format!("2001:db8:abcd:{subnet}::{host}"));
        assert_eq!(of(1111, 1), of(1111, 2));
        assert_eq!(of(2222, 1), of(2222, 2));
        assert_ne!(of(1111, 1), of(2222, 1));
    }

    #[test]
    fn should_handle_localhost_ipv6_addresses() {
        assert_eq!(normalize("::1"), "0000:0000:0000:0000:0000:0000:0000:0000");
    }

    #[test]
    fn should_handle_link_local_ipv6_addresses() {
        assert_eq!(
            normalize("fe80::1"),
            "fe80:0000:0000:0000:0000:0000:0000:0000"
        );
    }

    #[test]
    fn ipv6_subnet_should_not_affect_ipv4_addresses() {
        assert_eq!(normalize_64("192.168.1.1"), "192.168.1.1");
    }
}
