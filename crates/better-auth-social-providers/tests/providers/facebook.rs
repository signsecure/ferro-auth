//! `facebook.test.ts`

use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{Facebook, FacebookOptions};
use serde_json::{Value, json};

use super::common::{MockServer, verifies};
use super::{Calls, ProviderUserInfo, subject, user, user_info};

fn options(server: &MockServer) -> FacebookOptions {
    FacebookOptions {
        endpoints: server.endpoints(),
        ..FacebookOptions::new("fb-app", "fb-secret")
    }
}

fn profile(id: &str) -> Value {
    json!({
        "id": id,
        "name": format!("User {id}"),
        "email": format!("{id}@example.com"),
        "picture": {
            "data": { "url": "https://x", "height": 100, "width": 100, "is_silhouette": false },
        },
    })
}

/// A Graph API that says which app and user a token belongs to.
async fn graph(app_id: &str, user_id: &str) -> MockServer {
    let server = MockServer::start().await;
    server.reply(
        "/verify",
        json!({ "data": { "is_valid": true, "app_id": app_id, "user_id": user_id } }),
    );
    server
}

#[tokio::test]
async fn returns_the_profile_for_a_token_bound_to_the_configured_app() {
    let production = Facebook::new(FacebookOptions::new("fb-app", "fb-secret"));
    let endpoints = production.endpoints();
    assert_eq!(
        [&endpoints.verify_token, &endpoints.user_info].map(|url| url.as_deref().unwrap()),
        [
            "https://graph.facebook.com/debug_token",
            "https://graph.facebook.com/me"
        ]
    );
    let server = graph("fb-app", "u1").await;
    server.reply("/userinfo", profile("u1"));
    let provider = Facebook::new(options(&server));

    let info = user_info(&provider, Some("opaque-access-token"), None).await;

    let info = info.unwrap();
    assert_eq!(info.user.email.as_deref(), Some("u1@example.com"));
    assert_eq!(server.paths(), ["/verify", "/userinfo"]);
    assert_eq!(
        server.requests()[1].query["fields"],
        "id,name,email,picture"
    );
    assert_eq!(subject(&provider, &info.data).await, "u1");
}

#[tokio::test]
async fn rejects_a_token_issued_to_a_different_app() {
    let server = graph("someone-elses-app", "other-user").await;
    let provider = Facebook::new(options(&server));

    let info = user_info(&provider, Some("foreign-app-token"), None).await;

    assert!(info.is_none());
    assert_eq!(server.paths(), ["/verify"]);
}

#[tokio::test]
async fn rejects_when_the_profile_id_does_not_match_the_validated_token() {
    let server = graph("fb-app", "u1").await;
    server.reply("/userinfo", profile("a-different-user"));
    let provider = Facebook::new(options(&server));

    let info = user_info(&provider, Some("opaque-access-token"), None).await;

    assert!(info.is_none());
    assert_eq!(server.paths(), ["/verify", "/userinfo"]);
}

#[tokio::test]
async fn rejects_when_no_access_token_is_supplied() {
    let server = MockServer::start().await;
    let provider = Facebook::new(options(&server));

    assert!(user_info(&provider, None, None).await.is_none());
    assert!(server.requests().is_empty());
}

/// Loads the user with a custom `get_user_info`, and returns whether that was
/// called.
async fn runs_custom_hook(server: &MockServer, access_token: Option<&str>, id_token: &str) -> bool {
    let calls = Calls::default();
    let mut options = options(server);
    options.provider.get_user_info = calls.get_user_info(Some(ProviderUserInfo {
        user: user(None, "victim@example.com", None, true),
        data: profile("victim"),
    }));
    let provider = Facebook::new(options);

    let info = user_info(&provider, access_token, Some(id_token)).await;

    assert_eq!(info.is_some(), calls.count() > 0);
    assert!(calls.count() <= 1);
    calls.count() == 1
}

fn checked_token(server: &MockServer) -> String {
    let request = server.request();
    assert_eq!(request.path, "/verify");
    request.query["input_token"].clone()
}

#[tokio::test]
async fn does_not_resolve_identity_from_an_access_token_issued_to_another_app() {
    let server = graph("someone-elses-app", "victim").await;
    assert!(!runs_custom_hook(&server, Some("foreign-app-token"), "placeholder").await);
    assert_eq!(checked_token(&server), "foreign-app-token");
}

#[tokio::test]
async fn checks_the_opaque_id_token_when_the_access_token_is_undefined() {
    let server = graph("someone-elses-app", "victim").await;
    assert!(!runs_custom_hook(&server, None, "foreign-app-token").await);
    assert_eq!(checked_token(&server), "foreign-app-token");
}

#[tokio::test]
async fn checks_the_opaque_id_token_when_the_access_token_is_empty() {
    let server = graph("someone-elses-app", "victim").await;
    assert!(!runs_custom_hook(&server, Some(""), "foreign-app-token").await);
    assert_eq!(checked_token(&server), "foreign-app-token");
}

#[tokio::test]
async fn does_not_trust_a_foreign_access_token_sent_alongside_a_signed_id_token() {
    let server = graph("someone-elses-app", "victim").await;
    let id_token = "header.payload.signature";
    assert!(!runs_custom_hook(&server, Some("foreign-app-token"), id_token).await);
    assert_eq!(checked_token(&server), "foreign-app-token");
}

#[tokio::test]
async fn passes_a_signed_id_token_without_an_access_token_straight_to_a_custom_get_user_info() {
    let server = MockServer::start().await;
    assert!(runs_custom_hook(&server, None, "header.payload.signature").await);
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn passes_an_access_token_bound_to_this_app_to_a_custom_get_user_info() {
    let server = graph("fb-app", "u1").await;
    let provider = Facebook::new(options(&server));
    assert!(verifies(&provider as &dyn OAuthProvider, "placeholder", None).await);

    assert!(runs_custom_hook(&server, Some("opaque-access-token"), "placeholder").await);
    assert_eq!(checked_token(&server), "opaque-access-token");
}
