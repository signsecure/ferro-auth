//! `wechat.test.ts`

use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::providers::{WeChat, WeChatOptions};
use serde_json::json;

use super::common::MockServer;
use super::{GetUserInfoInput, ProviderUserInfo, mapping, subject, tokens};

fn options(server: &MockServer) -> WeChatOptions {
    WeChatOptions {
        endpoints: server.endpoints(),
        ..WeChatOptions::new("wx-app", "wx-secret")
    }
}

/// Tokens as WeChat returns them, with the `openid` of the user.
fn with_openid(openid: &str) -> GetUserInfoInput {
    let mut input = tokens(Some("access-token"), None);
    input.tokens.raw = json!({ "openid": openid }).as_object().cloned();
    input
}

async fn load(options: WeChatOptions, openid: &str) -> (WeChat, ProviderUserInfo) {
    let provider = WeChat::new(options);
    let info = provider.get_user_info(&with_openid(openid)).await;
    (provider, info.unwrap().unwrap())
}

#[tokio::test]
async fn creates_a_non_routable_placeholder_email_keyed_to_unionid() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "openid": "open-123",
            "unionid": "union-abc",
            "nickname": "WeChat User",
            "headimgurl": "https://example.com/avatar.png",
        }),
    );

    let (provider, info) = load(options(&server), "open-123").await;

    let email = info.user.email.as_deref();
    assert_eq!(email, Some("union-abc@wechat.placeholder.invalid"));
    assert!(!info.user.email_verified);
    assert_eq!(subject(&provider, &info.data).await, "union-abc");
}

#[tokio::test]
async fn falls_back_to_openid_for_the_placeholder_when_unionid_is_absent() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "openid": "open-456",
            "nickname": "No Union",
            "headimgurl": "https://example.com/avatar.png",
        }),
    );

    let (_, info) = load(options(&server), "open-456").await;

    let email = info.user.email.as_deref();
    assert_eq!(email, Some("open-456@wechat.placeholder.invalid"));
    assert!(!info.user.email_verified);
}

#[tokio::test]
async fn lets_map_profile_to_user_supply_a_real_email() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "openid": "open-789",
            "unionid": "union-xyz",
            "nickname": "Mapped User",
            "headimgurl": "https://example.com/avatar.png",
        }),
    );
    let mut options = options(&server);
    options.provider.map_profile_to_user = mapping(json!({ "email": "real@example.com" }));

    let (_, info) = load(options, "open-789").await;

    assert_eq!(info.user.email.as_deref(), Some("real@example.com"));
}

#[tokio::test]
async fn returns_null_when_the_token_carries_no_openid() {
    let server = MockServer::start().await;
    let provider = WeChat::new(options(&server));

    let info = provider
        .get_user_info(&tokens(Some("access-token"), None))
        .await;

    assert!(info.unwrap().is_none());
    assert!(server.requests().is_empty());
}
