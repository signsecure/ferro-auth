//! `roblox.test.ts`

use better_auth_social_providers::providers::{Roblox, RobloxOptions};
use serde_json::json;

use super::common::MockServer;
use super::user_info;

#[tokio::test]
async fn uses_the_user_id_in_the_placeholder_email() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "sub": "roblox-user-1",
            "preferred_username": "builderman",
            "nickname": "Builderman",
            "name": "Builderman",
            "created_at": 0,
            "profile": "https://www.roblox.com/users/1/profile",
            "picture": "https://example.com/avatar.png",
        }),
    );
    let provider = Roblox::new(RobloxOptions {
        endpoints: server.endpoints(),
        ..RobloxOptions::new("roblox-app", "roblox-secret")
    });

    let info = user_info(&provider, Some("access-token"), None).await;

    assert_eq!(
        info.unwrap().user.email.as_deref(),
        Some("roblox-user-1@roblox.placeholder.invalid")
    );
}
