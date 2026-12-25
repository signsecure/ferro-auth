//! Ported from `custom-session/custom-session.test.ts`.

use std::sync::Arc;

use better_auth::cookies::{get_signed_cookie, parse_cookies, parse_set_cookie_header};
use better_auth::test_utils::{TestInstance, TestResponse, cookie_setter};
use better_auth_core::db::adapter::{Where, WhereArgs};
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::types::{BetterAuthOptions, CookieOptions, HttpMethod, Plugin, SameSite};
use better_auth_plugins_org::admin::{AdminOptions, admin};
use better_auth_plugins_org::custom_session::{
    CustomSession, CustomSessionOptions, custom_session,
};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use crate::common::{TestPlugin, field, instance, session, signed_in};

/// Stands in for the multi session plugin, which is in another crate.
fn multi_session() -> Arc<dyn Plugin> {
    TestPlugin::new("multi-session")
        .endpoint(
            "listDeviceSessions",
            "/multi-session/list-device-sessions",
            HttpMethod::Get,
            |ctx| async move {
                let name = &ctx.context.auth_cookies.session_token.name;
                let token = get_signed_cookie(&ctx, name).unwrap();
                let adapter = ctx.context.require_internal_adapter()?;
                let sessions = adapter.find_sessions(&[token], true).await?;
                let sessions = sessions
                    .into_iter()
                    .map(|found| json!({ "session": found.session, "user": found.user }));
                Ok(sessions.collect())
            },
        )
        .build()
}

fn unchanged() -> Arc<CustomSession> {
    custom_session(
        |found, _| async move { Ok(json!({ "user": found.user, "session": found.session })) },
        CustomSessionOptions::default(),
    )
}

fn hello() -> Arc<CustomSession> {
    custom_session(
        |found, _| async move {
            let mut names = found.user.name.split(' ');
            Ok(json!({
                "user": { "firstName": names.next(), "lastName": names.next() },
                "newData": { "message": "Hello, World!" },
                "session": found.session,
            }))
        },
        CustomSessionOptions {
            should_mutate_list_device_sessions_endpoint: true,
        },
    )
}

async fn hello_instance() -> TestInstance {
    instance(|options| {
        options.session.update_age = Some(0);
        options.session.cookie_cache.enabled = Some(true);
        options.session.cookie_cache.max_age = Some(10);
        options.plugins = vec![
            admin(AdminOptions::default()).unwrap(),
            multi_session(),
            hello(),
        ];
    })
    .await
}

async fn get_session(test: &TestInstance, headers: &HeaderMap) -> TestResponse {
    test.get("/get-session").headers(headers).await
}

fn set_cookies(response: &TestResponse) -> Vec<String> {
    let cookies = response.headers().get_all("set-cookie").iter();
    cookies
        .map(|cookie| cookie.to_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn returns_the_session() {
    let test = hello_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let hello = json!({ "message": "Hello, World!" });
    assert_eq!(session(&test, &headers).await["newData"], hello);
    let body = get_session(&test, &headers).await.json();
    assert_eq!(body["newData"], hello);
    assert_eq!(
        body["user"],
        json!({ "firstName": "test", "lastName": "user" })
    );
}

#[tokio::test]
async fn preserves_no_store_when_the_callback_sets_cache_headers() {
    let test = instance(|options| {
        options.plugins = vec![custom_session(
            |found, ctx| async move {
                let value = HeaderValue::from_static("public, max-age=3600");
                ctx.set_header(http::header::CACHE_CONTROL, value);
                Ok(json!({ "session": found.session }))
            },
            CustomSessionOptions::default(),
        )];
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    let response = test.auth.api().respond("getSession", signed_in(&headers));
    let response = response.await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[tokio::test]
async fn propagates_session_lookup_failures() {
    let test = instance(|options| options.plugins = vec![unchanged()]).await;
    let headers = test.sign_in_with_test_user().await.headers;
    let database = test.sqlite.as_ref().unwrap();
    database.execute_batch("DROP TABLE session").await.unwrap();
    let result = test.call("getSession", signed_in(&headers)).await;
    let error = crate::common::api_error(result);
    assert_eq!(error.status_code(), 500);
    assert_eq!(get_session(&test, &headers).await.status(), 500);
}

#[tokio::test]
async fn returns_set_cookie_headers_as_separate_entries() {
    let test = hello_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let cookies = set_cookies(&get_session(&test, &headers).await);
    assert!(cookies.len() >= 2);
    let joined = cookies.join("; ");
    assert!(joined.contains("better-auth.session_token"));
    assert!(joined.contains("better-auth.session_data"));
}

#[tokio::test]
async fn does_not_double_encode_the_session_cookie() {
    let test = hello_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let sent = headers["cookie"].to_str().unwrap();
    let response = get_session(&test, &headers).await;
    let name = "better-auth.session_token";
    let refreshed = &response.cookies()[name].value;
    assert_eq!(refreshed, &parse_cookies(sent)[name]);
    let raw = set_cookies(&response).join("; ");
    assert!(raw.contains(name));
    assert!(!raw.contains("%25"));
}

#[tokio::test]
async fn returns_the_custom_session_for_multi_session() {
    let test = hello_instance().await;
    let user = json!({
        "name": "Name",
        "email": "second-email@test.com",
        "password": "password",
    });
    let response = test.post("/sign-up/email", user).await;
    let mut headers = HeaderMap::new();
    cookie_setter(&mut headers, &response);
    let sessions = test.call("listDeviceSessions", signed_in(&headers)).await;
    let sessions = sessions.unwrap().into_json();
    assert_eq!(
        sessions[0]["newData"],
        json!({ "message": "Hello, World!" })
    );
}

#[tokio::test]
async fn preserves_the_max_age_of_each_cookie() {
    let (expires_in, cache_max_age) = (86400, 300);
    let test = instance(|options| {
        options.session.expires_in = Some(expires_in);
        options.session.update_age = Some(0);
        options.session.cookie_cache.enabled = Some(true);
        options.session.cookie_cache.max_age = Some(cache_max_age);
        options.plugins = vec![unchanged()];
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    let cookies = set_cookies(&get_session(&test, &headers).await);
    assert!(cookies.len() >= 2);
    let max_age = |name: &str| {
        let cookie = cookies.iter().find(|cookie| cookie.contains(name)).unwrap();
        parse_set_cookie_header(cookie)[name].max_age.unwrap()
    };
    let token = max_age("better-auth.session_token");
    assert!(token > expires_in - 10 && token <= expires_in);
    assert_eq!(max_age("better-auth.session_data"), cache_max_age);
}

#[tokio::test]
async fn accepts_disable_refresh_as_a_query_string() {
    let test = hello_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let request = test.get("/get-session").query("disableRefresh", "true");
    let response = request.headers(&headers).await;
    assert_eq!(response.status(), 200);
    assert!(!response.json().is_null());
}

#[tokio::test]
async fn does_not_join_set_cookie_headers() {
    let test = hello_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let cookies = set_cookies(&get_session(&test, &headers).await);
    assert!(!cookies.is_empty());
    for cookie in cookies {
        let names = cookie
            .split(';')
            .filter(|part| part.trim().to_lowercase().starts_with("better-auth."));
        assert_eq!(names.count(), 1, "{cookie}");
        assert_eq!(cookie.matches("better-auth.").count(), 1, "{cookie}");
    }
}

#[tokio::test]
async fn preserves_partitioned_cookies() {
    let test = instance(|options| {
        options.advanced.default_cookie_attributes = Some(CookieOptions {
            partitioned: Some(true),
            same_site: Some(SameSite::None),
            secure: Some(true),
            http_only: Some(true),
            ..Default::default()
        });
        options.session.update_age = Some(0);
        options.plugins = vec![unchanged()];
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    let cookies = get_session(&test, &headers).await.cookies();
    let cookies: Vec<_> = cookies
        .iter()
        .filter(|(name, _)| name.starts_with("better-auth."))
        .collect();
    assert!(!cookies.is_empty());
    for (name, cookie) in cookies {
        assert_eq!(cookie.partitioned, Some(true), "{name}");
    }
}

#[tokio::test]
async fn expires_the_cookies_when_the_session_is_no_longer_valid() {
    let test = instance(|options| options.plugins = vec![unchanged()]).await;
    let headers = test.sign_in_with_test_user().await.headers;
    let token = field(&session(&test, &headers).await["session"], "token");
    let revoked = WhereArgs::new("session", [Where::eq("token", token)]);
    test.db().await.delete(revoked).await.unwrap();

    let response = get_session(&test, &headers).await;
    assert_eq!(response.json(), Value::Null);
    let cookies = response.cookies();
    let expired = &cookies["better-auth.session_token"];
    assert_eq!(expired.value, "");
    assert_eq!(expired.max_age, Some(0));
}

/// Upstream measures the heap. Here, dropping a plugin must free everything
/// that its callback holds.
#[tokio::test]
async fn frees_plugin_instances() {
    let shared = Arc::new(());
    let plugins: Vec<_> = (0..100)
        .map(|iteration| {
            let shared = shared.clone();
            custom_session(
                move |found, _| {
                    let _shared = shared.clone();
                    async move { Ok(json!({ "user": found.user, "iteration": iteration })) }
                },
                CustomSessionOptions::default(),
            )
        })
        .collect();
    assert!(plugins.iter().all(|plugin| plugin.id() == "custom-session"));
    // The endpoints and hooks refer to the plugin, but not the other way round.
    for plugin in &plugins {
        assert_eq!(plugin.endpoints().len(), 1);
        assert_eq!(plugin.hooks().after.len(), 1);
    }
    assert_eq!(Arc::strong_count(&shared), 101);
    drop(plugins);
    assert_eq!(Arc::strong_count(&shared), 1);
}

/// The types of upstream are checked at run time: the body has exactly the
/// fields of the callback.
async fn body_with(
    plugin: Arc<CustomSession>,
    change: impl FnOnce(&mut BetterAuthOptions),
) -> Value {
    let test = instance(|options| {
        options.plugins = vec![plugin];
        change(options);
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    get_session(&test, &headers).await.json()
}

fn returning(body: Value) -> Arc<CustomSession> {
    custom_session(
        move |_, _| {
            let body = body.clone();
            async move { Ok(body) }
        },
        CustomSessionOptions::default(),
    )
}

#[tokio::test]
async fn returns_what_the_callback_returns() {
    let body = json!({ "custom": { "field": "field" } });
    let found = body_with(returning(body.clone()), |_| {}).await;
    assert_eq!(found, body);
}

#[tokio::test]
async fn does_not_add_the_user_or_session_when_the_callback_omits_them() {
    let body = json!({ "custom": { "field": "field" } });
    let found = body_with(returning(body), |_| {}).await;
    let names: Vec<_> = found.as_object().unwrap().keys().collect();
    assert_eq!(names, ["custom"]);
}

#[tokio::test]
async fn keeps_an_optional_user_and_session_optional() {
    let found = body_with(returning(json!({ "role": "guest" })), |_| {}).await;
    assert_eq!(found, json!({ "role": "guest" }));
}

#[tokio::test]
async fn combines_with_additional_fields() {
    let plugin = custom_session(
        |found, _| async move {
            let mut names = found.user.name.split(' ');
            Ok(json!({
                "user": {
                    "id": found.user.id,
                    "firstName": names.next(),
                    "lastName": names.next(),
                    "role": found.user.additional_fields.get("role"),
                },
                "session": found.session,
                "customData": { "message": "hello" },
            }))
        },
        CustomSessionOptions::default(),
    );
    let found = body_with(plugin, |options| {
        let role = DBFieldAttribute::string()
            .required(false)
            .default_value("reader");
        let fields = &mut options.user.model.additional_fields;
        fields.insert("role".into(), role);
    })
    .await;
    assert!(found["user"]["id"].is_string());
    assert_eq!(found["user"]["firstName"], "test");
    assert_eq!(found["user"]["lastName"], "user");
    assert_eq!(found["user"]["role"], "reader");
    assert_eq!(found["customData"]["message"], "hello");
}

/// Signs in with all cookies, including the cached session.
async fn with_cached_session(test: &TestInstance) -> HeaderMap {
    let (email, password) = (&test.test_user.email, &test.test_user.password);
    let body = json!({ "email": email, "password": password });
    let response = test.post("/sign-in/email", body).await;
    let mut headers = HeaderMap::new();
    cookie_setter(&mut headers, &response);
    headers
}

async fn ask(test: &TestInstance, headers: &HeaderMap, name: &str, value: &str) -> TestResponse {
    let request = test.get("/get-session").query(name, value);
    let response = request.headers(headers).await;
    assert_eq!(response.status(), 200, "{}", response.text());
    response
}

#[tokio::test]
async fn uses_the_cookie_cache_unless_it_is_disabled() {
    let test = hello_instance().await;
    let headers = with_cached_session(&test).await;
    // Only the cache still has the session.
    let everything = WhereArgs::new("session", []);
    test.db().await.delete_many(everything).await.unwrap();
    for (value, is_cached) in [("false", true), ("true", false), ("1", false)] {
        let response = ask(&test, &headers, "disableCookieCache", value).await;
        assert_eq!(!response.json().is_null(), is_cached, "{value}");
    }
}

#[tokio::test]
async fn extends_the_session_unless_that_is_disabled() {
    let test = hello_instance().await;
    // Without the cached session, every lookup is due to extend it.
    let headers = test.sign_in_with_test_user().await.headers;
    for (value, extends) in [("false", true), ("true", false), ("1", false)] {
        let response = ask(&test, &headers, "disableRefresh", value).await;
        assert!(!response.json().is_null());
        let cookies = response.cookies();
        let is_extended = cookies.contains_key("better-auth.session_token");
        assert_eq!(is_extended, extends, "{value}");
    }
}
