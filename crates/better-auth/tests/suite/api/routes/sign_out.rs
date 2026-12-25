//! Ported from `api/routes/sign-out.test.ts`.
//!
//! The generic OAuth plugin is not part of this crate, so a provider with a
//! logout URL stands in for it.

use std::sync::Arc;

use better_auth::BetterAuthOptions;
use better_auth::test_utils::{SignedIn, TestInstance};
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::error::Error;
use better_auth_core::record;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::common::{
    Altered, Calls, MockServer, Watch, create_account, google, instance, options, query_of,
    trusting,
};

const LOGOUT: &str = "https://idp.example.com/logout";

#[tokio::test]
async fn should_sign_out() {
    let deleted = Calls::new();
    let test = instance(|options| {
        options.database_hooks.session.delete.after = Some(deleted.callback());
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    let response = test.post("/sign-out", json!({})).headers(&headers).await;
    assert_eq!(response.json(), json!({ "success": true }));
    assert_eq!(deleted.len(), 1);
}

#[tokio::test]
async fn should_clear_local_session_cookie_when_reading_the_session_fails() {
    let watch = Watch::default();
    let database = watch.sqlite(&options(|_| {})).await;
    let test = instance(|options| options.database = Some(database)).await;
    let headers = test.sign_in_with_test_user().await.headers;
    watch.fail(|action, model| {
        let reads = matches!(action, AdapterAction::FindOne | AdapterAction::FindMany);
        (reads && model == "session").then(|| Error::msg("database unavailable"))
    });
    let response = test.post("/sign-out", json!({})).headers(&headers).await;
    assert_eq!(response.json(), json!({ "success": true }));
    let cookie = &response.cookies()["better-auth.session_token"];
    assert_eq!(cookie.value, "");
    assert_eq!(cookie.max_age, Some(0));
}

/// A user with an account at a provider with this logout URL.
async fn with_provider(
    logout: Option<&'static str>,
    change: impl FnOnce(&mut BetterAuthOptions),
) -> (TestInstance, SignedIn) {
    let server = MockServer::start().await;
    let test = instance(|options| {
        options.social_providers = vec![Arc::new(Altered {
            id: Some("oidc-provider"),
            logout,
            ..Altered::new(google(&server, |_| {}))
        })];
        change(options);
    })
    .await;
    let user = test.sign_in_with_test_user().await;
    let columns = record! { "idToken" => "id-token" };
    create_account(
        &test,
        user.user_id(),
        "oidc-provider",
        "oauth-user",
        columns,
    )
    .await;
    (test, user)
}

/// Checks that the response leads to the provider, and returns the URL.
#[track_caller]
fn logout_url(body: &Value, logout: &str, redirects: bool) -> String {
    assert_eq!(body["success"], true);
    assert_eq!(body["redirect"], redirects);
    let url = body["url"].as_str().unwrap();
    assert!(url.starts_with(logout), "{url}");
    url.to_owned()
}

#[tokio::test]
async fn should_return_provider_logout_url_with_id_token_hint() {
    let (test, user) = with_provider(Some(LOGOUT), |_| {}).await;
    let response = test
        .post("/sign-out", json!({}))
        .headers(&user.headers)
        .await;
    let url = logout_url(&response.json(), LOGOUT, true);
    assert_eq!(query_of(&url, "id_token_hint").as_deref(), Some("id-token"));
    assert_eq!(response.location(), url);
}

#[tokio::test]
async fn should_keep_local_only_sign_out_when_provider_has_no_logout_endpoint() {
    let (test, user) = with_provider(None, |_| {}).await;
    let response = test
        .post("/sign-out", json!({}))
        .headers(&user.headers)
        .await;
    assert_eq!(response.json(), json!({ "success": true }));
}

/// The plugin has an option for this. The provider answers the same as one
/// without a logout URL, whatever its reason.
#[tokio::test]
async fn should_keep_local_only_sign_out_when_provider_logout_is_disabled() {
    let (test, user) = with_provider(None, |_| {}).await;
    let body = json!({ "callbackURL": "/login" });
    let response = test.post("/sign-out", body).headers(&user.headers).await;
    assert_eq!(response.json(), json!({ "success": true }));
    assert_eq!(response.location(), "");
}

#[tokio::test]
async fn should_include_callback_url_as_post_logout_redirect_uri_with_state() {
    let (test, user) = with_provider(Some(LOGOUT), |_| {}).await;
    let body = json!({ "callbackURL": "/login", "state": "logout-state" });
    let response = test.post("/sign-out", body).headers(&user.headers).await;
    let url = logout_url(&response.json(), LOGOUT, true);
    for (name, value) in [
        ("post_logout_redirect_uri", "http://localhost:3000/login"),
        ("client_id", "test"),
        ("state", "logout-state"),
    ] {
        assert_eq!(query_of(&url, name).as_deref(), Some(value));
    }
}

#[tokio::test]
async fn should_reject_untrusted_callback_url() {
    let (test, user) = with_provider(Some(LOGOUT), |options| {
        options.trusted_origins = trusting(&["http://localhost:3000"]);
        options.advanced.disable_origin_check = Some(false);
    })
    .await;
    let body = json!({ "callbackURL": "https://evil.example.com/logout" });
    let request = test.post("/sign-out", body).headers(&user.headers);
    let response = request.header("origin", "http://localhost:3000").await;
    assert_eq!(response.status(), 403);
    assert_eq!(response.json()["message"], "Invalid callbackURL");
}

#[tokio::test]
async fn should_return_provider_logout_url_without_redirect_when_disabled() {
    let (test, user) = with_provider(Some(LOGOUT), |_| {}).await;
    let body = json!({ "disableRedirect": true });
    let response = test.post("/sign-out", body).headers(&user.headers).await;
    logout_url(&response.json(), LOGOUT, false);
    assert_eq!(response.header("location"), None);
}

#[tokio::test]
async fn should_use_the_most_recently_updated_provider_when_multiple_linked_accounts_exist() {
    const SECOND: &str = "https://idp2.example.com/logout";
    let server = MockServer::start().await;
    let provider = |id, logout| {
        Arc::new(Altered {
            id: Some(id),
            logout: Some(logout),
            ..Altered::new(google(&server, |_| {}))
        })
    };
    let test = instance(|options| {
        options.social_providers = vec![
            provider("oidc-provider", LOGOUT),
            provider("second-provider", SECOND),
        ];
    })
    .await;
    let user = test.sign_in_with_test_user().await;
    for (id, provider, at) in [
        ("oauth-user", "oidc-provider", "2026-01-01T00:00:00.000Z"),
        (
            "oauth-user-2",
            "second-provider",
            "2026-01-02T00:00:00.000Z",
        ),
    ] {
        let at: DateTime<Utc> = at.parse().unwrap();
        let columns = record! { "idToken" => "id-token", "updatedAt" => at };
        create_account(&test, user.user_id(), provider, id, columns).await;
    }
    let response = test
        .post("/sign-out", json!({}))
        .headers(&user.headers)
        .await;
    logout_url(&response.json(), SECOND, true);
}
