//! `twitter.test.ts`

use better_auth_social_providers::providers::{Twitter, TwitterOptions};
use serde_json::json;

use super::common::MockServer;
use super::user_info;

const EMAIL_REQUEST: &str = "/userinfo?user.fields=confirmed_email";

async fn email(server: &MockServer) -> Option<String> {
    let user =
        json!({ "id": "twitter-user-1", "name": "Twitter User", "username": "twitter-user" });
    server.reply("/userinfo", json!({ "data": user }));
    let provider = Twitter::new(TwitterOptions {
        endpoints: server.endpoints(),
        ..TwitterOptions::new("twitter-app", "twitter-secret")
    });
    let info = user_info(&provider, Some("access-token"), None).await;
    let requests = server.requests();
    let fields: Vec<_> = requests.iter().map(|it| &it.query["user.fields"]).collect();
    assert_eq!(fields, ["profile_image_url", "confirmed_email"]);
    info.unwrap().user.email
}

#[tokio::test]
async fn uses_the_user_id_for_the_placeholder_when_no_confirmed_email_exists() {
    let server = MockServer::start().await;
    server.reply_with(EMAIL_REQUEST, 403, r#"{"message":"Email unavailable"}"#);
    assert_eq!(
        email(&server).await.as_deref(),
        Some("twitter-user-1@twitter.placeholder.invalid")
    );
}

#[tokio::test]
async fn keeps_a_confirmed_email() {
    let server = MockServer::start().await;
    let confirmed = json!({ "data": { "confirmed_email": "user@example.com" } });
    server.reply(EMAIL_REQUEST, confirmed);
    assert_eq!(email(&server).await.as_deref(), Some("user@example.com"));
}
