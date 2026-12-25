//! Ported from `api/routes/session-api.test.ts`.
//!
//! The JWT, organization, and admin plugins are not part of this crate.
//! Stand-ins sign the cookie cache with published keys, and add the session
//! fields that only those plugins may set.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::api::routes::session::{
    GetSessionOptions, fresh_session_middleware, get_authoritative_session_from_ctx,
    get_session_from_ctx,
};
use better_auth::cookies::{parse_cookies, set_request_cookie};
use better_auth::test_utils::{
    TestConfig, TestDatabase, TestInstance, TestResponse, get_test_instance_with, session_setter,
};
use better_auth_core::context::{AuthEndpointContext, RequestStateStore, run_with_request_state};
use better_auth_core::db::adapter::{AdapterAction, UpdateArgs, Where};
use better_auth_core::db::schema::{OnDelete, PluginTableSchema};
use better_auth_core::db::{DBFieldAttribute, Session, User};
use better_auth_core::error::Error;
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, CookieCacheOptions, CookieCacheStrategy, CookieCacheVersion, HookData,
    HookDecision, HttpMethod, Plugin, RefreshCacheOption,
};
use better_auth_crypto::{sign_jwt, verify_jwt};
use chrono::{DateTime, Duration, Utc};
use futures::future::join_all;
use http::header::SET_COOKIE;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};

use crate::common::{
    Browser, TestPlugin, TestStorage, Watch, api_error, assert_matches, endpoint_with, headers,
    instance, options, pass, pass_in_cookie_cache, revoke_session, rows, stateless_instance,
    update_user, watched_instance,
};

const EMAIL: &str = "test@test.com";
const PASSWORD: &str = "test123456";
const TOKEN_COOKIE: &str = "better-auth.session_token";
const CACHE_COOKIE: &str = "better-auth.session_data";
const WEEK: i64 = 60 * 60 * 24 * 7;

fn max_age(response: &TestResponse, cookie: &str) -> Option<i64> {
    response
        .cookies()
        .get(cookie)
        .and_then(|cookie| cookie.max_age)
}

fn token(session: &Value) -> &str {
    session["session"]["token"]
        .as_str()
        .expect("there is a session")
}

fn expires_at(session: &Value) -> DateTime<Utc> {
    session["session"]["expiresAt"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Checks a date, allowing for the time the test takes.
#[track_caller]
fn assert_expires(session: &Value, expected: DateTime<Utc>) {
    let difference = expires_at(session) - expected;
    assert!(difference.abs() < Duration::seconds(5), "{difference}");
}

fn in_seconds(seconds: i64) -> DateTime<Utc> {
    Utc::now() + Duration::seconds(seconds)
}

fn cache(strategy: CookieCacheStrategy) -> CookieCacheOptions {
    CookieCacheOptions {
        enabled: Some(true),
        strategy: Some(strategy),
        ..Default::default()
    }
}

fn cached(strategy: CookieCacheStrategy) -> impl FnOnce(&mut BetterAuthOptions) {
    move |options| options.session.cookie_cache = cache(strategy)
}

/// Every session has this field, but never returns it.
fn add_hidden_field(options: &mut BetterAuthOptions) {
    let hidden = DBFieldAttribute::string()
        .returned(false)
        .default_value("sensitive-data");
    let fields = &mut options.session.model.additional_fields;
    fields.insert("sensitiveData".into(), hidden);
}

/// How often sessions were looked up in the database.
fn lookups(watch: &Watch) -> usize {
    watch.count(AdapterAction::FindOne, "session") + watch.count(AdapterAction::FindMany, "session")
}

mod session {
    use super::*;

    async fn assert_signs_in() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::new(&test);
        let response = browser.sign_in(EMAIL, PASSWORD).await;
        let cookie = &response.cookies()[TOKEN_COOKIE];
        assert!(!cookie.value.is_empty());
        assert_eq!(cookie.max_age, Some(WEEK));
        assert_eq!(cookie.path.as_deref(), Some("/"));
        assert!(
            cookie
                .same_site
                .as_ref()
                .unwrap()
                .eq_ignore_ascii_case("lax")
        );
        assert_eq!(cookie.http_only, Some(true));
        assert!(expires_at(&browser.session().await) > in_seconds(WEEK - 60 * 60 * 24));
    }

    #[tokio::test]
    async fn should_set_cookies_correctly_on_sign_in() {
        assert_signs_in().await;
    }

    #[tokio::test]
    async fn should_return_null_when_not_authenticated() {
        let test = instance(|_| {}).await;
        assert_eq!(test.get("/get-session").await.json(), Value::Null);
    }

    /// See <https://github.com/better-auth/better-auth/issues/11327>.
    #[tokio::test]
    async fn should_keep_the_store_failure_as_a_server_only_cause() {
        let watch = Watch::default();
        let test = watched_instance(&watch, |_| {}).await;
        let user = test.sign_in_with_test_user().await;
        watch.fail(|_, model| (model == "session").then(|| Error::msg("Private store details")));

        let input = ApiInput::new().headers(user.headers.clone());
        let error = api_error(test.call("getSession", input).await);
        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.code(), Some("FAILED_TO_GET_SESSION"));
        assert_eq!(error.message(), "Failed to get session");
        assert_eq!(error.cause.unwrap().to_string(), "Private store details");

        let response = test.get("/get-session").headers(&user.headers).await;
        assert_eq!(response.status(), 500);
        let expected =
            json!({ "code": "FAILED_TO_GET_SESSION", "message": "Failed to get session" });
        assert_eq!(response.json(), expected);
    }

    fn fresh_check(id: &str) -> Arc<dyn Plugin> {
        let check = endpoint_with(
            "/fresh-session-check",
            HttpMethod::Get,
            vec![fresh_session_middleware()],
            |_| async { Ok(json!({ "status": true })) },
        );
        TestPlugin::new(id)
            .endpoint("freshSessionCheck", check)
            .build()
    }

    /// Asks for a path with a session that was created long ago, but updated
    /// just now.
    async fn assert_requires_fresh_session(path: &str) {
        let test = instance(|options| {
            options.session.fresh_age = Some(60);
            options.plugins = vec![fresh_check("fresh-session-test")];
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        assert_eq!(browser.get(path).await.status(), 200);
        let id = browser.session().await["session"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let changes = record! { "createdAt" => in_seconds(-5 * 60), "updatedAt" => Utc::now() };
        let update = UpdateArgs::new("session", vec![Where::eq("id", id)], changes);
        test.db().await.update(update).await.unwrap();
        let response = browser.get(path).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.code(), "SESSION_NOT_FRESH");
    }

    #[tokio::test]
    async fn should_require_a_fresh_session_based_on_session_creation_time() {
        assert_requires_fresh_session("/fresh-session-check").await;
    }

    #[tokio::test]
    async fn should_require_a_fresh_session_to_list_sessions() {
        assert_requires_fresh_session("/list-sessions").await;
    }

    /// See <https://github.com/better-auth/better-auth/issues/10716>.
    #[tokio::test]
    async fn gets_the_session_when_a_user_field_references_an_app_table() {
        let config = TestConfig {
            database: TestDatabase::FromOptions,
            ..Default::default()
        };
        let options = options(|options| {
            options.database = Some(Watch::default().memory());
            let role = DBFieldAttribute::string().required(false);
            let role = role.references("roles", "id", OnDelete::Cascade);
            options
                .user
                .model
                .additional_fields
                .insert("roleId".into(), role);
        });
        let test = get_test_instance_with(options, config).await;
        let user = test.sign_in_with_test_user().await;
        let session = test
            .call("getSession", ApiInput::new().headers(user.headers))
            .await;
        assert!(session.unwrap().json()["session"]["id"].is_string());
    }

    #[tokio::test]
    async fn should_update_the_session_every_time_when_set_to_0() {
        let test = instance(|options| options.session.update_age = Some(0)).await;
        let mut browser = Browser::signed_in(&test).await;
        browser.session().await;
        pass(&test, 60 * 5).await;
        assert_expires(&browser.session().await, in_seconds(WEEK));
    }

    #[tokio::test]
    async fn should_handle_dont_remember_me_option() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::new(&test);
        let body = json!({ "email": EMAIL, "password": PASSWORD, "rememberMe": false });
        assert!(browser.post("/sign-in/email", body).await.is_ok());
        for _ in 0..2 {
            assert!(expires_at(&browser.session().await) <= in_seconds(60 * 60 * 24));
        }
    }

    #[tokio::test]
    async fn should_set_cookies_correctly_on_sign_in_after_changing_config() {
        assert_signs_in().await;
    }

    /// Upstream does not check the session after signing out.
    #[tokio::test]
    async fn should_clear_session_on_sign_out() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        assert_ne!(browser.session().await, Value::Null);
        browser.post("/sign-out", json!({})).await;
        assert_eq!(browser.session().await, Value::Null);
    }

    #[tokio::test]
    async fn should_list_sessions() {
        let test = instance(|_| {}).await;
        let mut headers = HeaderMap::new();
        for _ in 0..2 {
            let response = Browser::new(&test).sign_in(EMAIL, PASSWORD).await;
            session_setter(&mut headers, &response);
        }
        let sessions = test.get("/list-sessions").headers(&headers).await.json();
        assert!(sessions.as_array().unwrap().len() > 1);
    }

    #[tokio::test]
    async fn should_revoke_session() {
        let test = instance(|_| {}).await;
        let mut first = Browser::signed_in(&test).await;
        let mut second = Browser::signed_in(&test).await;
        let session = first.session().await;
        let headers = first.headers.clone();
        first
            .post("/revoke-session", json!({ "token": token(&session) }))
            .await;
        let session = test.get("/get-session").headers(&headers).await;
        assert_eq!(session.json(), Value::Null);
        let response = second.post("/revoke-sessions", json!({})).await;
        assert_eq!(response.json()["status"], true);
    }

    #[tokio::test]
    async fn should_return_session_headers() {
        let test = instance(|_| {}).await;
        let body = json!({ "email": EMAIL, "password": PASSWORD });
        let signed_in = test
            .call("signInEmail", ApiInput::new().body(body))
            .await
            .unwrap();
        let cookie = signed_in.headers.get(SET_COOKIE).unwrap().to_str().unwrap();
        let input = || ApiInput::new().headers(headers([("cookie", cookie)]));
        let session = test.call("getSession", input()).await.unwrap();
        assert!(session.headers.contains_key("cache-control"));
        assert!(session.json()["user"].is_object());
        assert!(session.json()["session"].is_object());
        assert!(session.json().get("headers").is_none());
        let response = test
            .auth
            .api()
            .respond("getSession", input())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// See <https://github.com/better-auth/better-auth/issues/9609>.
    #[tokio::test]
    async fn should_not_exceed_the_400_day_browser_max_age_ceiling_on_session_refresh() {
        const CEILING: i64 = 400 * 24 * 60 * 60;
        let test = instance(|options| {
            options.session.expires_in = Some(CEILING);
            options.session.update_age = Some(30);
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        pass(&test, 31).await;
        let refreshed = browser.get("/get-session").await;
        assert!(max_age(&refreshed, TOKEN_COOKIE).expect("it is refreshed") <= CEILING);
    }
}

fn short_session(options: &mut BetterAuthOptions) {
    options.session.update_age = Some(60);
    options.session.expires_in = Some(120);
}

mod session_refresh_and_expiration {
    use super::*;

    /// Checks when a session expires after some time, counted from the start.
    async fn assert_expiration(elapsed: i64, expires_after: i64, cookie: Option<i64>) {
        let test = instance(short_session).await;
        let mut browser = Browser::signed_in(&test).await;
        pass(&test, elapsed).await;
        let response = browser.get("/get-session").await;
        assert_eq!(max_age(&response, TOKEN_COOKIE), cookie);
        assert_expires(&response.json(), in_seconds(expires_after - elapsed));
    }

    #[tokio::test]
    async fn returns_the_expected_session_expiration_after_0_seconds() {
        assert_expiration(0, 120, None).await;
    }

    /// Upstream stops the clock at 59 seconds. Here it goes on.
    #[tokio::test]
    async fn returns_the_expected_session_expiration_shortly_before_60_seconds() {
        assert_expiration(50, 120, None).await;
    }

    #[tokio::test]
    async fn returns_the_expected_session_expiration_after_60_seconds() {
        assert_expiration(60, 180, Some(120)).await;
    }

    #[tokio::test]
    async fn returns_the_expected_session_expiration_after_61_seconds() {
        assert_expiration(61, 181, Some(120)).await;
    }

    #[tokio::test]
    async fn persists_successive_session_refreshes_beyond_the_original_expiration() {
        let test = instance(short_session).await;
        let mut browser = Browser::signed_in(&test).await;
        let initial = browser.session().await;
        assert_expires(&initial, in_seconds(120));
        for elapsed in [60, 80, 100] {
            pass(&test, elapsed).await;
            let response = browser.get("/get-session").await;
            assert_eq!(max_age(&response, TOKEN_COOKIE), Some(120));
            assert_eq!(response.json()["session"]["id"], initial["session"]["id"]);
            assert_expires(&response.json(), in_seconds(120));
        }
        pass(&test, 121).await;
        let response = browser.get("/get-session").await;
        assert_eq!(max_age(&response, TOKEN_COOKIE), Some(0));
        assert_eq!(response.json(), Value::Null);
    }

    #[tokio::test]
    async fn clears_an_expired_session_without_refreshing_it() {
        let test = instance(short_session).await;
        let mut browser = Browser::signed_in(&test).await;
        pass(&test, 121).await;
        let response = browser.get("/get-session").await;
        assert_eq!(max_age(&response, TOKEN_COOKIE), Some(0));
        assert_eq!(response.json(), Value::Null);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11466>.
mod dont_remember_me_marker_on_a_later_session_cookie {
    use super::*;

    const MARKER: &str = "better-auth.dont_remember";

    async fn sign_in_without_remember_me(test: &TestInstance) -> Browser<'_> {
        let mut browser = Browser::new(test);
        let body = json!({ "email": EMAIL, "password": PASSWORD, "rememberMe": false });
        browser.post("/sign-in/email", body).await;
        assert!(browser.cookie(MARKER).is_some());
        browser
    }

    #[tokio::test]
    async fn clears_the_marker_when_a_later_sign_in_is_remembered() {
        let test = instance(short_session).await;
        let mut browser = sign_in_without_remember_me(&test).await;
        let response = browser.sign_in(EMAIL, PASSWORD).await;
        assert_eq!(max_age(&response, TOKEN_COOKIE), Some(120));
        assert_eq!(max_age(&response, MARKER), Some(0));
        pass(&test, 61).await;
        assert_expires(&browser.session().await, in_seconds(120));
    }

    #[tokio::test]
    async fn keeps_the_marker_when_the_session_cookie_is_reissued_without_a_new_choice() {
        let test = instance(short_session).await;
        let mut browser = sign_in_without_remember_me(&test).await;
        let initial = browser.session().await;
        let marker = parse_cookies(browser.headers["cookie"].to_str().unwrap())[MARKER].clone();
        let response = browser
            .post("/update-user", json!({ "name": "Updated Name" }))
            .await;
        let cookies = response.cookies();
        assert_eq!(cookies[TOKEN_COOKIE].max_age, None);
        assert_eq!(cookies[MARKER].value, marker);
        pass(&test, 61).await;
        let session = browser.session().await;
        assert_eq!(
            expires_at(&session),
            expires_at(&initial) - Duration::seconds(61)
        );
    }
}

/// See <https://github.com/better-auth/better-auth/issues/12301>.
mod revoke_session_when_the_session_is_not_deleted {
    use super::*;

    /// Revokes a session from another device. Returns the response, and what
    /// is left of the session.
    async fn revoke(test: &TestInstance, before_revoke: impl FnOnce()) -> (TestResponse, Value) {
        let mut acting = Browser::signed_in(test).await;
        let mut target = Browser::signed_in(test).await;
        let session = target.session().await;
        before_revoke();
        let response = acting
            .post("/revoke-session", json!({ "token": token(&session) }))
            .await;
        (response, target.session().await)
    }

    #[tokio::test]
    async fn does_not_report_success_when_a_delete_before_hook_vetoes_the_deletion() {
        let test = instance(|options| {
            let veto = |_: HookData| async { Ok(HookDecision::Cancel) };
            options.database_hooks.session.delete.before = Some(AsyncCallback::from_async(veto));
        })
        .await;
        let (response, remaining) = revoke(&test, || {}).await;
        assert_ne!(remaining, Value::Null);
        assert_ne!(response.json()["status"], true);
    }

    #[tokio::test]
    async fn does_not_report_success_when_the_session_lookup_before_the_delete_fails() {
        let watch = Watch::default();
        let test = watched_instance(&watch, |_| {}).await;
        let failed = Arc::new(AtomicUsize::new(0));
        let (response, remaining) = revoke(&test, || {
            let (lookups, failed) = (AtomicUsize::new(0), failed.clone());
            watch.fail(move |action, model| {
                let is_lookup = matches!(action, AdapterAction::FindOne | AdapterAction::FindMany);
                // After those of the current session, and of the one to revoke.
                let fails =
                    is_lookup && model == "session" && lookups.fetch_add(1, Ordering::Relaxed) == 2;
                fails.then(|| {
                    failed.fetch_add(1, Ordering::Relaxed);
                    Error::msg("database read timed out")
                })
            });
        })
        .await;
        assert_eq!(failed.load(Ordering::Relaxed), 1);
        assert_ne!(remaining, Value::Null);
        assert_ne!(response.json()["status"], true);
    }

    #[tokio::test]
    async fn reports_success_and_ends_the_session_when_the_deletion_succeeds() {
        let test = instance(|_| {}).await;
        let (response, remaining) = revoke(&test, || {}).await;
        assert_eq!(response.json()["status"], true);
        assert_eq!(remaining, Value::Null);
    }
}

mod session_storage {
    use super::*;

    /// An instance with an empty secondary storage, and a new session.
    async fn stored() -> (TestInstance, TestStorage) {
        let storage = TestStorage::new();
        let test = instance(|options| options.secondary_storage = Some(Arc::new(storage.clone())));
        let test = test.await;
        storage.clear();
        (test, storage)
    }

    #[tokio::test]
    async fn should_store_session_in_secondary_storage() {
        let (test, storage) = stored().await;
        let mut browser = Browser::signed_in(&test).await;
        // The session, and the active sessions of the user.
        assert_eq!(storage.len(), 2);
        let session = browser.session().await;
        for field in ["userId", "token", "expiresAt", "ipAddress", "userAgent"] {
            assert!(session["session"][field].is_string(), "{field}");
        }
        for field in ["id", "createdAt", "updatedAt"] {
            assert!(session["user"][field].is_string(), "{field}");
        }
        let user = json!({
            "name": "test user",
            "email": EMAIL,
            "emailVerified": false,
            "image": null,
        });
        assert_matches(&session["user"], &user);
    }

    #[tokio::test]
    async fn should_list_sessions() {
        let (test, _) = stored().await;
        let sessions = Browser::signed_in(&test)
            .await
            .get("/list-sessions")
            .await
            .json();
        assert_eq!(sessions.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn revoke_session_and_list_sessions() {
        let (test, storage) = stored().await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        let user_id = session["session"]["userId"].as_str().unwrap();
        let active = storage
            .value(&format!("active-sessions-{user_id}"))
            .unwrap();
        let active: Value = serde_json::from_str(&active).unwrap();
        assert_eq!(active.as_array().unwrap().len(), 1);
        let headers = browser.headers.clone();
        let response = browser
            .post("/revoke-session", json!({ "token": token(&session) }))
            .await;
        assert_eq!(response.json()["status"], true);
        assert_eq!(
            test.get("/list-sessions").headers(&headers).await.status(),
            401
        );
        assert_eq!(storage.keys(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn should_revoke_session() {
        let (test, _) = stored().await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        let headers = browser.headers.clone();
        browser
            .post("/revoke-session", json!({ "token": token(&session) }))
            .await;
        let session = test.get("/get-session").headers(&headers).await;
        assert_eq!(session.json(), Value::Null);
    }
}

/// A signed in browser whose session is cached for five minutes.
struct Cached {
    test: TestInstance,
    watch: Watch,
    headers: HeaderMap,
}

impl Cached {
    async fn new(strategy: CookieCacheStrategy, refresh: RefreshCacheOption) -> Self {
        let watch = Watch::default();
        let mut options = options(|options| {
            add_hidden_field(options);
            options.session.cookie_cache = CookieCacheOptions {
                max_age: Some(300),
                refresh_cache: Some(refresh),
                ..cache(strategy)
            };
        });
        options.database = Some(match strategy {
            CookieCacheStrategy::Compact => watch.memory(),
            _ => watch.sqlite(&options).await,
        });
        let config = TestConfig {
            database: TestDatabase::FromOptions,
            ..Default::default()
        };
        let test = get_test_instance_with(options, config).await;
        let headers = Browser::signed_in(&test).await.headers;
        watch.queries.clear();
        Self {
            test,
            watch,
            headers,
        }
    }

    async fn never_refreshed(strategy: CookieCacheStrategy) -> Self {
        Self::new(strategy, RefreshCacheOption::Enabled(false)).await
    }

    fn browser(&self) -> Browser<'_> {
        Browser::with(&self.test, self.headers.clone())
    }

    async fn serves_cached_sessions(self) {
        let session = self.browser().session().await;
        assert!(session["session"].is_object());
        assert!(session["session"].get("sensitiveData").is_none());
        assert!(self.watch.queries.is_empty());
    }

    async fn reads_fresh_user_data_when_bypassed(self) {
        let mut browser = self.browser();
        let cached = browser.session().await;
        assert_eq!(cached["user"]["emailVerified"], false);
        let id = cached["user"]["id"].as_str().unwrap();
        update_user(&self.test, id, record! { "emailVerified" => true }).await;
        self.watch.queries.clear();
        let session = browser.get("/get-session?disableCookieCache=true").await;
        assert_eq!(session.json()["user"]["emailVerified"], true);
        assert_eq!(lookups(&self.watch), 1);
    }

    async fn refreshes_an_expired_cache(self) {
        let mut browser = self.browser();
        browser.session().await;
        assert!(self.watch.queries.is_empty());
        pass_in_cookie_cache(&self.test, &mut browser.headers, 301).await;
        let refreshed = browser.session().await;
        assert!(refreshed["session"].is_object());
        assert_eq!(lookups(&self.watch), 1);
        assert_eq!(browser.session().await, refreshed);
        assert_eq!(lookups(&self.watch), 1);
    }
}

/// Reads the session several times at once.
async fn concurrent_sessions(test: &TestInstance, headers: &HeaderMap) {
    let requests = (0..5).map(|_| async { test.get("/get-session").headers(headers).await });
    for response in join_all(requests).await {
        assert_eq!(response.json()["user"]["email"], EMAIL);
    }
}

mod cookie_cache {
    use super::*;

    const COMPACT: CookieCacheStrategy = CookieCacheStrategy::Compact;

    #[tokio::test]
    async fn serves_cached_sessions_without_querying_the_database() {
        Cached::never_refreshed(COMPACT)
            .await
            .serves_cached_sessions()
            .await;
    }

    #[tokio::test]
    async fn reads_fresh_user_data_when_cookie_caching_is_bypassed() {
        let cached = Cached::never_refreshed(COMPACT).await;
        cached.reads_fresh_user_data_when_bypassed().await;
    }

    #[tokio::test]
    async fn refreshes_expired_cache_and_reuses_the_replacement_cookie() {
        Cached::never_refreshed(COMPACT)
            .await
            .refreshes_an_expired_cache()
            .await;
    }

    /// See <https://github.com/better-auth/better-auth/issues/11690>.
    async fn stops_serving_the_cached_session_after(path: &str) {
        let cached = Cached::never_refreshed(COMPACT).await;
        let mut browser = cached.browser();
        let session = browser.session().await;
        browser
            .post(path, json!({ "token": token(&session) }))
            .await;
        assert_eq!(browser.session().await, Value::Null);
    }

    #[tokio::test]
    async fn stops_serving_the_cached_session_of_the_caller_after_revoke_session() {
        stops_serving_the_cached_session_after("/revoke-session").await;
    }

    #[tokio::test]
    async fn stops_serving_the_cached_session_of_the_caller_after_revoke_sessions() {
        stops_serving_the_cached_session_after("/revoke-sessions").await;
    }
}

mod cookie_cache_with_jwt_strategy {
    use super::*;

    async fn signed_in() -> (Cached, String) {
        let cached = Cached::never_refreshed(CookieCacheStrategy::Jwt).await;
        let context = cached.test.auth.context().await.unwrap();
        (cached, context.secret.0.clone())
    }

    fn cached_token(headers: &HeaderMap) -> String {
        parse_cookies(headers["cookie"].to_str().unwrap())[CACHE_COOKIE].clone()
    }

    #[tokio::test]
    async fn should_cache_cookies_with_jwt_strategy() {
        let (cached, secret) = signed_in().await;
        assert!(verify_jwt(&cached_token(&cached.headers), &secret).is_some());
        cached.serves_cached_sessions().await;
    }

    #[tokio::test]
    async fn should_not_allow_tampering_with_the_cookie() {
        let (cached, secret) = signed_in().await;
        let mut payload = verify_jwt(&cached_token(&cached.headers), &secret).unwrap();
        payload["user"]["id"] = "tampered-id".into();
        let forged = sign_jwt(&payload, "tampered-secret", 3600).unwrap();
        let mut browser = cached.browser();
        set_request_cookie(&mut browser.headers, CACHE_COOKIE, &forged);
        // The session token decides, and the forged data is not used.
        let session = browser.session().await;
        assert_ne!(session["user"]["id"], "tampered-id");
        assert_eq!(session["user"]["email"], EMAIL);
    }

    #[tokio::test]
    async fn should_have_max_age_expiry() {
        let (cached, secret) = signed_in().await;
        let payload = verify_jwt(&cached_token(&cached.headers), &secret).unwrap();
        let left = payload["exp"].as_i64().unwrap() - Utc::now().timestamp();
        assert!((290..=300).contains(&left), "{left}");
    }

    #[tokio::test]
    async fn should_handle_multiple_concurrent_requests_with_jwt_cache() {
        let (cached, _) = signed_in().await;
        concurrent_sessions(&cached.test, &cached.headers).await;
    }
}

mod cookie_cache_with_jwt_strategy_backed_by_jwks {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use better_auth_core::error::Result;
    use better_auth_core::types::{
        AuthContext, CookieCachePayload, CookieCacheSigner, PluginInit, VerifiedCookieCache,
    };
    use better_auth_crypto::cookies::{
        CacheOptions, CacheStrategy, SESSION_COOKIE_JWT_AUDIENCE, SESSION_COOKIE_JWT_TYPE,
        decode_cookie_cache, encode_cookie_cache, verify_session_cookie_jwt_with_jwks,
    };
    use better_auth_crypto::{Jwk, Jwks, JwsAlgorithm, decode_protected_header, generate_jwk};

    use super::*;

    /// What the JWT plugin does with `sessionCookieCache`.
    #[derive(Clone, Default)]
    struct Keys(Arc<Mutex<Vec<Jwk>>>);

    impl Keys {
        /// Signs with a new key from now on. The older ones still verify.
        fn rotate(&self) {
            let mut keys = self.0.lock().unwrap();
            let mut key = generate_jwk(JwsAlgorithm::EdDSA).unwrap();
            key["kid"] = format!("key-{}", keys.len()).into();
            key["alg"] = "EdDSA".into();
            keys.push(key);
        }

        fn public(&self) -> Jwks {
            let mut keys = self.0.lock().unwrap().clone();
            for key in &mut keys {
                key.as_object_mut().unwrap().shift_remove("d");
            }
            Jwks { keys }
        }

        fn verify(&self, token: &str) -> Option<Value> {
            verify_session_cookie_jwt_with_jwks(token, &self.public(), None, None)
        }

        fn plugin(&self) -> Arc<dyn Plugin> {
            self.rotate();
            let keys = self.clone();
            let init = move |_: &AuthContext| {
                let keys = keys.clone();
                Ok(PluginInit {
                    context: Some(Box::new(|context| {
                        context.session_config.cookie_cache_signer = Some(Arc::new(keys));
                    })),
                    options: None,
                })
            };
            TestPlugin::new("jwt").init(init).build()
        }
    }

    #[async_trait]
    impl CookieCacheSigner for Keys {
        async fn sign(
            &self,
            _: &AuthEndpointContext,
            payload: &CookieCachePayload,
            expires_in: i64,
        ) -> Result<String> {
            let key = self.0.lock().unwrap().last().unwrap().clone();
            let options = CacheOptions {
                strategy: CacheStrategy::Jwt,
                signing_key: Some(&key),
                max_age: Some(expires_in),
                ..Default::default()
            };
            let payload = serde_json::to_value(payload)?;
            encode_cookie_cache(&payload, &options).map_err(Error::other)
        }

        async fn verify(
            &self,
            _: &AuthEndpointContext,
            token: &str,
        ) -> Result<Option<VerifiedCookieCache>> {
            let jwks = self.public();
            let options = CacheOptions {
                strategy: CacheStrategy::Jwt,
                jwks: Some(&jwks),
                ..Default::default()
            };
            let decoded = decode_cookie_cache(token, &options).map_err(Error::other)?;
            Ok(decoded.map(|decoded| VerifiedCookieCache {
                payload: serde_json::from_value(decoded.payload).unwrap(),
                expires_at: decoded.expires_at,
            }))
        }
    }

    struct Setup {
        test: TestInstance,
        watch: Watch,
        keys: Keys,
    }

    impl Setup {
        async fn new() -> Self {
            let (watch, keys) = (Watch::default(), Keys::default());
            let test = watched_instance(&watch, |options| {
                add_hidden_field(options);
                options.session.cookie_cache = CookieCacheOptions {
                    refresh_cache: Some(RefreshCacheOption::Enabled(false)),
                    ..cache(CookieCacheStrategy::Jwt)
                };
                options.plugins = vec![keys.plugin()];
            })
            .await;
            Self { test, watch, keys }
        }

        async fn signed_in(&self) -> (Browser<'_>, String) {
            let browser = Browser::signed_in(&self.test).await;
            let token = browser.cookie(CACHE_COOKIE).unwrap();
            self.watch.queries.clear();
            (browser, token)
        }
    }

    #[tokio::test]
    async fn should_cache_cookies_with_jwks_backed_jwt_strategy() {
        let setup = Setup::new().await;
        let (mut browser, cache) = setup.signed_in().await;
        let session = browser.session().await;
        let header = decode_protected_header(&cache).unwrap();
        assert!(header["kid"].is_string());
        assert_eq!(header["typ"], SESSION_COOKIE_JWT_TYPE);
        let payload = setup.keys.verify(&cache).unwrap();
        assert!(payload["session"].is_object());
        assert!(payload["iss"].is_string());
        assert_eq!(payload["aud"], SESSION_COOKIE_JWT_AUDIENCE);
        assert_eq!(payload["sub"], session["user"]["id"]);
        assert_eq!(payload["sid"], session["session"]["token"]);
        assert!(session["session"].get("sensitiveData").is_none());
        assert!(setup.watch.queries.is_empty());
    }

    #[tokio::test]
    async fn should_ignore_a_jwks_cookie_cache_from_a_different_session_token() {
        let setup = Setup::new().await;
        let (mut first, cache) = setup.signed_in().await;
        let (mut second, _) = setup.signed_in().await;
        let (first, expected) = (first.session().await, second.session().await);
        set_request_cookie(&mut second.headers, CACHE_COOKIE, &cache);
        let mixed = second.session().await;
        assert_eq!(token(&mixed), token(&expected));
        assert_ne!(token(&mixed), token(&first));
    }

    #[tokio::test]
    async fn should_not_allow_tampering_with_the_cookie_in_jwks_mode() {
        let setup = Setup::new().await;
        let (mut browser, cache) = setup.signed_in().await;
        let mut payload = setup.keys.verify(&cache).unwrap();
        payload["user"]["id"] = "tampered-id".into();
        let forged = sign_jwt(&payload, "tampered-secret", 3600).unwrap();
        set_request_cookie(&mut browser.headers, CACHE_COOKIE, &forged);
        let session = browser.session().await;
        assert_ne!(session["user"]["id"], "tampered-id");
        assert_eq!(session["user"]["email"], EMAIL);
    }

    #[tokio::test]
    async fn should_reject_a_secret_signed_cookie_cache_and_fall_back_to_the_database() {
        let setup = Setup::new().await;
        let (mut browser, cache) = setup.signed_in().await;
        let payload = setup.keys.verify(&cache).unwrap();
        let claims = json!({
            "session": payload["session"],
            "user": payload["user"],
            "updatedAt": Utc::now().timestamp_millis(),
            "version": "1",
        });
        let context = setup.test.auth.context().await.unwrap();
        let signed = sign_jwt(&claims, &context.secret.0, 3600).unwrap();
        set_request_cookie(&mut browser.headers, CACHE_COOKIE, &signed);
        let response = browser.get("/get-session").await;
        assert_eq!(response.json()["user"]["email"], EMAIL);
        assert_eq!(
            response.json()["session"]["token"],
            payload["session"]["token"]
        );
        let replaced = &response.cookies()[CACHE_COOKIE].value;
        assert_ne!(replaced, &signed);
        let header = decode_protected_header(replaced).unwrap();
        assert_eq!(header["typ"], SESSION_COOKIE_JWT_TYPE);
    }

    #[tokio::test]
    async fn should_verify_existing_cookie_cache_jwts_after_the_keys_rotated() {
        let setup = Setup::new().await;
        let (mut browser, cache) = setup.signed_in().await;
        setup.keys.rotate();
        assert_eq!(setup.keys.public().keys.len(), 2);
        assert!(setup.keys.verify(&cache).unwrap()["session"].is_object());
        assert!(browser.session().await["session"].is_object());
        assert!(setup.watch.queries.is_empty());
    }
}

mod cookie_cache_with_jwe_strategy {
    use super::*;

    const JWE: CookieCacheStrategy = CookieCacheStrategy::Jwe;

    #[tokio::test]
    async fn serves_cached_sessions_without_querying_the_database() {
        Cached::never_refreshed(JWE)
            .await
            .serves_cached_sessions()
            .await;
    }

    #[tokio::test]
    async fn reads_fresh_user_data_when_cookie_caching_is_bypassed() {
        Cached::never_refreshed(JWE)
            .await
            .reads_fresh_user_data_when_bypassed()
            .await;
    }

    #[tokio::test]
    async fn refreshes_expired_cache_and_reuses_the_replacement_cookie() {
        Cached::never_refreshed(JWE)
            .await
            .refreshes_an_expired_cache()
            .await;
    }

    #[tokio::test]
    async fn serves_concurrent_requests_from_the_cache() {
        let cached = Cached::never_refreshed(JWE).await;
        concurrent_sessions(&cached.test, &cached.headers).await;
        assert!(cached.watch.queries.is_empty());
    }
}

mod cookie_cache_refresh_cache {
    use super::*;

    const REFRESH_AT_60: RefreshCacheOption = RefreshCacheOption::UpdateAge(Some(60));

    /// Reads the session twice, and expects that the cache is used.
    async fn assert_cached(cached: &Cached, elapsed: i64) {
        let mut browser = cached.browser();
        if elapsed > 0 {
            pass_in_cookie_cache(&cached.test, &mut browser.headers, elapsed).await;
        }
        for _ in 0..2 {
            assert!(browser.session().await["session"].is_object());
            assert!(cached.watch.queries.is_empty());
        }
    }

    #[tokio::test]
    async fn uses_cached_data_before_the_refresh_threshold() {
        let cached = Cached::new(CookieCacheStrategy::Jwe, REFRESH_AT_60).await;
        assert_cached(&cached, 0).await;
    }

    #[tokio::test]
    async fn does_not_perform_stateless_refresh_when_a_database_is_configured() {
        let cached = Cached::new(CookieCacheStrategy::Jwe, REFRESH_AT_60).await;
        assert_cached(&cached, 241).await;
    }

    #[tokio::test]
    async fn should_not_refresh_cache_when_refresh_cache_is_disabled() {
        let cached = Cached::never_refreshed(CookieCacheStrategy::Jwe).await;
        assert_cached(&cached, 120).await;
    }

    #[tokio::test]
    async fn should_work_without_database() {
        let test = instance(|options| {
            options.session.cookie_cache = CookieCacheOptions {
                refresh_cache: Some(RefreshCacheOption::Enabled(true)),
                ..cache(CookieCacheStrategy::Jwe)
            };
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let first = browser.session().await;
        revoke_session(&test, token(&first)).await;
        let session = browser.session().await;
        assert_eq!(session["user"]["email"], EMAIL);
        assert_eq!(token(&session), token(&first));
    }

    /// Reads a session that is only in the cookie shortly before its cache
    /// expires. Returns the session before, and the response.
    async fn refresh_stateless(expires_in: Option<i64>) -> (Value, String, TestResponse) {
        let test = stateless_instance(|options| {
            options.session.expires_in = expires_in;
            options.session.cookie_cache = CookieCacheOptions {
                max_age: Some(300),
                refresh_cache: Some(REFRESH_AT_60),
                ..cache(CookieCacheStrategy::Jwe)
            };
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        revoke_session(&test, token(&session)).await;
        pass_in_cookie_cache(&test, &mut browser.headers, 241).await;
        let cookie = browser.cookie(CACHE_COOKIE).unwrap();
        let response = browser.get("/get-session").await;
        (session, cookie, response)
    }

    /// See <https://github.com/better-auth/better-auth/pull/8817>.
    #[tokio::test]
    async fn should_preserve_session_expiry_when_refreshing_stateless_cookie_cache() {
        let (before, cookie, response) = refresh_stateless(Some(60 * 60)).await;
        let refreshed = response.json();
        let cookies = response.cookies();
        assert!(![&*cookie, ""].contains(&&*cookies[CACHE_COOKIE].value));
        assert!(!cookies[TOKEN_COOKIE].value.is_empty());
        assert_eq!(token(&refreshed), token(&before));
        assert_eq!(
            expires_at(&refreshed),
            expires_at(&before) - Duration::seconds(241)
        );
        assert!(expires_at(&refreshed) > in_seconds(301));
    }

    #[tokio::test]
    async fn should_work_without_database_when_refresh_cache_threshold_is_reached() {
        let (before, _, response) = refresh_stateless(None).await;
        assert_eq!(response.json()["user"]["email"], EMAIL);
        assert_eq!(token(&response.json()), token(&before));
    }

    /// See <https://github.com/better-auth/better-auth/issues/8763>.
    #[tokio::test]
    async fn should_forward_cookie_cache_headers_from_get_session_from_ctx() {
        let test = instance(cached(CookieCacheStrategy::Jwe)).await;
        let browser = Browser::signed_in(&test).await;
        let session_token = browser.cookie(TOKEN_COOKIE).unwrap();
        let mut ctx = AuthEndpointContext::new(test.auth.context().await.unwrap());
        set_request_cookie(&mut ctx.headers, TOKEN_COOKIE, &session_token);
        let session = run_with_request_state(Arc::new(RequestStateStore::new()), async {
            get_session_from_ctx(&ctx, GetSessionOptions::default()).await
        });
        assert_eq!(session.await.unwrap().user.email, EMAIL);
        let headers = ctx.response_headers();
        let mut cookies = headers.get_all(SET_COOKIE).iter();
        assert!(cookies.any(|it| it.to_str().unwrap().starts_with(CACHE_COOKIE)));
    }

    /// See <https://github.com/better-auth/better-auth/issues/7994>.
    #[tokio::test]
    async fn should_extend_session_token_cookie_expiry_when_the_threshold_is_reached() {
        let (_, _, response) = refresh_stateless(Some(60 * 5)).await;
        assert_eq!(max_age(&response, TOKEN_COOKIE), Some(60 * 5));
    }
}

mod cookie_cache_versioning {
    use super::*;

    fn versioned(
        strategy: CookieCacheStrategy,
        version: Option<CookieCacheVersion>,
    ) -> impl FnOnce(&mut BetterAuthOptions) {
        move |options| {
            options.session.cookie_cache = CookieCacheOptions {
                version,
                ..cache(strategy)
            };
        }
    }

    fn version(version: &str) -> Option<CookieCacheVersion> {
        Some(CookieCacheVersion::Static(version.into()))
    }

    /// Checks that the cache works, since the session is gone from the
    /// database.
    async fn assert_works(strategy: CookieCacheStrategy, version: Option<CookieCacheVersion>) {
        let test = instance(versioned(strategy, version)).await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        assert_eq!(session["user"]["email"], EMAIL);
        revoke_session(&test, token(&session)).await;
        assert_eq!(browser.session().await["user"]["email"], EMAIL);
    }

    #[tokio::test]
    async fn should_invalidate_cookie_cache_when_version_changes() {
        const JWE: CookieCacheStrategy = CookieCacheStrategy::Jwe;
        let first = instance(versioned(JWE, version("1"))).await;
        let mut browser = Browser::signed_in(&first).await;
        assert_eq!(browser.session().await["user"]["email"], EMAIL);
        let second = instance(versioned(JWE, version("2"))).await;
        let mut browser = Browser::with(&second, browser.headers);
        assert_eq!(browser.session().await, Value::Null);
    }

    #[tokio::test]
    async fn should_work_with_function_based_version() {
        let version = AsyncCallback::from_async(|(_, user): (Session, User)| async move {
            let is_test = user.email.contains("test");
            Ok(if is_test { "test-v1" } else { "prod-v1" }.to_owned())
        });
        assert_works(
            CookieCacheStrategy::Jwe,
            Some(CookieCacheVersion::Dynamic(version)),
        )
        .await;
    }

    #[tokio::test]
    async fn should_work_with_async_function_based_version() {
        let version = AsyncCallback::from_async(|(_, user): (Session, User)| async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            Ok(format!("async-{}", &user.id[..8]))
        });
        assert_works(
            CookieCacheStrategy::Jwe,
            Some(CookieCacheVersion::Dynamic(version)),
        )
        .await;
    }

    #[tokio::test]
    async fn should_work_with_compact_strategy() {
        assert_works(CookieCacheStrategy::Compact, version("compact-v1")).await;
    }

    #[tokio::test]
    async fn should_work_with_jwt_strategy() {
        assert_works(CookieCacheStrategy::Jwt, version("jwt-v1")).await;
    }

    #[tokio::test]
    async fn should_default_to_version_1_when_not_specified() {
        assert_works(CookieCacheStrategy::Jwe, None).await;
    }

    #[tokio::test]
    async fn should_include_additional_fields_when_retrieving_from_cookie_cache() {
        let watch = Watch::default();
        let test = watched_instance(&watch, |options| {
            options.session.cookie_cache = cache(CookieCacheStrategy::Compact);
            let fields = &mut options.session.model.additional_fields;
            fields.insert(
                "role".into(),
                DBFieldAttribute::string().default_value("user"),
            );
            let preferences = DBFieldAttribute::json().default_value("{}");
            fields.insert("preferences".into(), preferences);
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        watch.queries.clear();
        for _ in 0..2 {
            let session = browser.session().await;
            assert_eq!(session["session"]["role"], "user");
            assert!(session["session"].get("preferences").is_some());
        }
        assert!(watch.queries.is_empty());
    }
}

mod defer_session_refresh {
    use super::*;

    /// Reads the session some time after signing in. Returns it with the
    /// number of updates and deletions of sessions.
    async fn read_after(
        seconds: i64,
        method: Method,
        change: impl FnOnce(&mut BetterAuthOptions),
    ) -> (Value, usize, usize) {
        let watch = Watch::default();
        let test = watched_instance(&watch, change).await;
        let user = test.sign_in_with_test_user().await;
        pass(&test, seconds).await;
        watch.queries.clear();
        let input = ApiInput::new().headers(user.headers).method(method);
        let session = test.call("getSession", input).await.unwrap();
        let count = |action| watch.count(action, "session");
        let deletions = count(AdapterAction::Delete) + count(AdapterAction::DeleteMany);
        (session.into_json(), count(AdapterAction::Update), deletions)
    }

    fn deferred(options: &mut BetterAuthOptions) {
        options.session.defer_session_refresh = Some(true);
        options.session.update_age = Some(0);
    }

    fn deferred_and_short(options: &mut BetterAuthOptions) {
        options.session.defer_session_refresh = Some(true);
        options.session.expires_in = Some(60);
    }

    #[tokio::test]
    async fn should_return_needs_refresh_flag_on_get_when_enabled() {
        let (session, ..) = read_after(1, Method::GET, deferred).await;
        assert_eq!(session["needsRefresh"], true);
    }

    #[tokio::test]
    async fn should_return_needs_refresh_false_when_session_is_fresh() {
        let (session, ..) = read_after(0, Method::GET, |options| {
            options.session.defer_session_refresh = Some(true);
            options.session.update_age = Some(60 * 60 * 24);
        })
        .await;
        assert_eq!(session["needsRefresh"], false);
    }

    #[tokio::test]
    async fn should_not_update_session_on_get_when_enabled() {
        let (_, updates, _) = read_after(1, Method::GET, deferred).await;
        assert_eq!(updates, 0);
    }

    #[tokio::test]
    async fn should_update_session_on_post_when_enabled() {
        let (session, updates, _) = read_after(1, Method::POST, deferred).await;
        assert_eq!(updates, 1);
        assert!(session["session"].is_object());
        assert!(session.get("needsRefresh").is_none());
    }

    #[tokio::test]
    async fn should_reject_post_when_not_enabled() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let input = ApiInput::new().headers(user.headers).method(Method::POST);
        let error = api_error(test.call("getSession", input).await);
        let message = "POST method requires deferSessionRefresh to be enabled";
        assert!(error.message().contains(message), "{}", error.message());
    }

    /// See <https://github.com/better-auth/better-auth/issues/10588>.
    #[tokio::test]
    async fn should_accept_a_refresh_post_with_an_empty_body() {
        let test = instance(|options| options.session.defer_session_refresh = Some(true)).await;
        let user = test.sign_in_with_test_user().await;
        let request = test
            .request(Method::POST, "/get-session")
            .headers(&user.headers);
        assert_eq!(request.await.status(), 200);
    }

    #[tokio::test]
    async fn should_not_delete_expired_session_on_get_when_enabled() {
        let (session, _, deletions) = read_after(61, Method::GET, deferred_and_short).await;
        assert_eq!((session, deletions), (Value::Null, 0));
    }

    #[tokio::test]
    async fn should_delete_expired_session_on_post_when_enabled() {
        let (session, _, deletions) = read_after(61, Method::POST, deferred_and_short).await;
        assert_eq!((session, deletions), (Value::Null, 1));
    }

    #[tokio::test]
    async fn should_still_update_session_on_get_when_not_enabled() {
        let always = |options: &mut BetterAuthOptions| options.session.update_age = Some(0);
        let (session, updates, _) = read_after(1, Method::GET, always).await;
        assert_eq!(updates, 1);
        assert!(session["session"].is_object());
        assert!(session.get("needsRefresh").is_none());
    }

    #[tokio::test]
    async fn should_respect_disable_session_refresh_config_when_enabled() {
        let (session, ..) = read_after(1, Method::GET, |options| {
            deferred(options);
            options.session.disable_session_refresh = Some(true);
        })
        .await;
        assert_eq!(session["needsRefresh"], false);
    }
}

#[tokio::test]
async fn should_have_consistent_date_types_between_cookie_cache_and_refresh_paths() {
    let test = stateless_instance(|options| {
        options.session.cookie_cache = CookieCacheOptions {
            max_age: Some(300),
            refresh_cache: Some(RefreshCacheOption::UpdateAge(Some(60))),
            ..cache(CookieCacheStrategy::Jwe)
        };
    })
    .await;
    let mut user = Browser::signed_in(&test).await;
    let read =
        |headers: &HeaderMap| test.call("getSession", ApiInput::new().headers(headers.clone()));
    let initial = read(&user.headers).await.unwrap().into_json();
    pass_in_cookie_cache(&test, &mut user.headers, 241).await;
    let refreshed = read(&user.headers).await.unwrap().into_json();
    for field in ["expiresAt", "createdAt"] {
        let date = |session: &Value| {
            let date = session["session"][field].as_str().unwrap();
            (
                date.len(),
                date.ends_with('Z'),
                date.parse::<DateTime<Utc>>().is_ok(),
            )
        };
        assert_eq!(date(&refreshed), date(&initial));
        assert!(date(&initial).2);
    }
}

fn add_theme(options: &mut BetterAuthOptions) {
    let theme = DBFieldAttribute::string().default_value("light");
    options
        .session
        .model
        .additional_fields
        .insert("theme".into(), theme);
}

mod update_session {
    use super::*;

    async fn themed() -> TestInstance {
        instance(|options| {
            add_theme(options);
            let text = || DBFieldAttribute::string().required(false);
            let fields = &mut options.session.model.additional_fields;
            fields.insert("language".into(), text());
            fields.insert("internalNote".into(), text().input(false));
        })
        .await
    }

    async fn update(body: Value) -> TestResponse {
        let test = themed().await;
        Browser::signed_in(&test)
            .await
            .post("/update-session", body)
            .await
    }

    #[tokio::test]
    async fn should_update_a_custom_additional_field_on_a_session() {
        let test = themed().await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser
            .post("/update-session", json!({ "theme": "dark" }))
            .await;
        assert_eq!(response.json()["session"]["theme"], "dark");
        assert_eq!(browser.session().await["session"]["theme"], "dark");
    }

    async fn assert_nothing_to_update(body: Value) {
        let response = update(body).await;
        assert_eq!(response.status(), 400);
        let message = response.json()["message"].as_str().unwrap().to_owned();
        assert!(message.contains("No fields to update"), "{message}");
    }

    #[tokio::test]
    async fn should_ignore_core_session_fields() {
        assert_nothing_to_update(json!({ "token": "malicious-token" })).await;
    }

    #[tokio::test]
    async fn should_ignore_core_field_user_id() {
        assert_nothing_to_update(json!({ "userId": "another-user" })).await;
    }

    #[tokio::test]
    async fn should_reject_fields_that_are_not_input() {
        assert_eq!(
            update(json!({ "internalNote": "should-fail" }))
                .await
                .status(),
            400
        );
    }

    #[tokio::test]
    async fn should_return_error_when_no_fields_to_update() {
        assert_nothing_to_update(json!({ "unknownField": "value" })).await;
    }

    #[tokio::test]
    async fn should_update_session_cookie_after_mutation() {
        let test = themed().await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser
            .post("/update-session", json!({ "theme": "blue" }))
            .await;
        assert!(response.cookies().contains_key(TOKEN_COOKIE));
        assert_eq!(browser.session().await["session"]["theme"], "blue");
    }

    /// Only the plugins themselves set these fields, after they checked the
    /// membership or permissions.
    async fn assert_rejects_forged(field: &str) {
        let test = instance(|options| {
            let fields = ["activeOrganizationId", "activeTeamId", "impersonatedBy"];
            let owned = || DBFieldAttribute::string().required(false).input(false);
            let mut plugin = TestPlugin::new("authority");
            let session = PluginTableSchema::new(fields.map(|name| (name, owned())));
            plugin.schema = Some([("session".to_owned(), session)].into_iter().collect());
            options.plugins = vec![plugin.build()];
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser
            .post("/update-session", json!({ field: "forged-value" }))
            .await;
        assert_eq!(response.status(), 400);
        assert!(
            rows(&test, "session", vec![Where::eq(field, "forged-value")])
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn should_reject_forging_the_active_organization_id_session_field() {
        assert_rejects_forged("activeOrganizationId").await;
    }

    #[tokio::test]
    async fn should_reject_forging_the_active_team_id_session_field() {
        assert_rejects_forged("activeTeamId").await;
    }

    #[tokio::test]
    async fn should_reject_forging_the_impersonated_by_session_field() {
        assert_rejects_forged("impersonatedBy").await;
    }
}

/// Signs in, and deletes the session. Only the cookies still have it.
async fn revoked(test: &TestInstance) -> Browser<'_> {
    let mut browser = Browser::signed_in(test).await;
    let session = browser.session().await;
    assert!(browser.cookie(CACHE_COOKIE).is_some());
    revoke_session(test, token(&session)).await;
    browser
}

fn cached_for_a_minute(options: &mut BetterAuthOptions) {
    options.session.cookie_cache.enabled = Some(true);
    options.session.cookie_cache.max_age = Some(60);
}

mod update_session_cookie_cache_revocation {
    use super::*;

    #[tokio::test]
    async fn fails_closed_when_the_backing_session_is_revoked_in_a_stateful_deployment() {
        let test = instance(|options| {
            cached_for_a_minute(options);
            add_theme(options);
        })
        .await;
        let mut browser = revoked(&test).await;
        let response = browser
            .post("/update-session", json!({ "theme": "dark" }))
            .await;
        assert_eq!(response.status(), 401);
        let session = browser.get("/get-session?disableCookieCache=true").await;
        assert_eq!(session.json(), Value::Null);
    }

    #[tokio::test]
    async fn still_refreshes_the_cookie_in_a_db_less_deployment_when_no_row_exists() {
        let test = stateless_instance(add_theme).await;
        let mut browser = revoked(&test).await;
        let response = browser
            .post("/update-session", json!({ "theme": "dark" }))
            .await;
        assert_eq!(response.json()["session"]["theme"], "dark");
        assert_eq!(browser.session().await["session"]["theme"], "dark");
    }
}

mod forced_strict_session_validation {
    use super::*;

    #[tokio::test]
    async fn a_request_cannot_re_enable_the_cookie_cache_on_a_route_that_forces_it_off() {
        let test = instance(cached_for_a_minute).await;
        let mut browser = revoked(&test).await;
        let body = json!({ "currentPassword": PASSWORD, "newPassword": "new-password-1234" });
        let response = browser
            .post("/change-password?disableCookieCache=", body)
            .await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn uses_the_signed_cookie_as_the_authoritative_session_without_a_server_store() {
        let test = stateless_instance(cached(CookieCacheStrategy::Jwe)).await;
        let browser = revoked(&test).await;
        let mut ctx = AuthEndpointContext::new(test.auth.context().await.unwrap());
        ctx.headers = browser.headers;
        let session = run_with_request_state(Arc::new(RequestStateStore::new()), async {
            get_authoritative_session_from_ctx(&ctx).await
        });
        assert_eq!(session.await.unwrap().user.email, EMAIL);
    }
}

mod get_session_cache_headers {
    use super::*;

    /// See <https://github.com/better-auth/better-auth/issues/10217>.
    #[tokio::test]
    async fn sets_no_store_on_authenticated_get_session_responses() {
        let test = instance(|_| {}).await;
        let response = Browser::signed_in(&test).await.get("/get-session").await;
        assert_eq!(response.status(), 200);
        assert!(response.json()["user"]["id"].is_string());
        assert!(
            response
                .header("cache-control")
                .unwrap()
                .contains("no-store")
        );
    }

    /// See <https://github.com/better-auth/better-auth/issues/10217>.
    #[tokio::test]
    async fn sets_no_store_on_unauthenticated_get_session_responses() {
        let test = instance(|_| {}).await;
        let response = test.get("/get-session").await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.json(), Value::Null);
        assert!(
            response
                .header("cache-control")
                .unwrap()
                .contains("no-store")
        );
    }

    /// See <https://github.com/better-auth/better-auth/pull/10222>.
    #[tokio::test]
    async fn does_not_set_no_store_on_session_gated_endpoints() {
        let check = endpoint_with(
            "/session-gated-cache-check",
            HttpMethod::Get,
            vec![fresh_session_middleware()],
            |_| async { Ok(json!({ "status": true })) },
        );
        let plugin = TestPlugin::new("session-gated-cache-test")
            .endpoint("check", check)
            .build();
        let test = instance(|options| options.plugins = vec![plugin]).await;
        let response = Browser::signed_in(&test)
            .await
            .get("/session-gated-cache-check")
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.header("cache-control"), None);
    }
}
