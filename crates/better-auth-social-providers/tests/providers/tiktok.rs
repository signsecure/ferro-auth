//! `tiktok.test.ts`

use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{TikTok, TikTokOptions};
use serde_json::json;

use super::common::MockServer;
use super::{code_input, form, user_info};

fn options() -> TikTokOptions {
    TikTokOptions::with_client_key("tiktok-client-key", "tiktok-client-secret")
}

fn provider(server: &MockServer) -> TikTok {
    TikTok::new(TikTokOptions {
        endpoints: server.endpoints(),
        ..options()
    })
}

#[test]
fn default_token_endpoint() {
    assert_eq!(
        TikTok::new(options()).endpoints().token.as_deref(),
        Some("https://open.tiktokapis.com/v2/oauth/token/")
    );
}

/// See <https://github.com/better-auth/better-auth/issues/10696> and
/// <https://developers.tiktok.com/docs/en/oauth-user-access-token-management>.
#[tokio::test]
async fn exchanges_an_authorization_code_with_tiktok_client_credentials() {
    let server = MockServer::issuing("access-token").await;
    let redirect_uri = "https://app.example.com/api/auth/callback/tiktok";

    let tokens = provider(&server)
        .validate_authorization_code(code_input(redirect_uri, Some("code-verifier")))
        .await;

    let tokens = tokens.unwrap().unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    let request = server.request();
    assert_eq!(request.path, "/token");
    assert_eq!(
        request.form(),
        form(&[
            ("client_key", "tiktok-client-key"),
            ("client_secret", "tiktok-client-secret"),
            ("code", "authorization-code"),
            ("code_verifier", "code-verifier"),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
        ])
    );
}

#[tokio::test]
async fn refreshes_an_access_token_with_tiktok_client_credentials() {
    let server = MockServer::issuing("refreshed-access-token").await;

    let tokens = provider(&server)
        .refresh_access_token("refresh-token", None)
        .await;

    let access_token = tokens.unwrap().access_token;
    assert_eq!(access_token.as_deref(), Some("refreshed-access-token"));
    let request = server.request();
    assert_eq!(request.path, "/token");
    assert_eq!(
        request.form(),
        form(&[
            ("client_key", "tiktok-client-key"),
            ("client_secret", "tiktok-client-secret"),
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-token"),
        ])
    );
}

#[tokio::test]
async fn uses_the_open_id_for_the_placeholder_email() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "data": {
                "user": {
                    "open_id": "tiktok-user-1",
                    "avatar_large_url": "https://example.com/avatar.png",
                    "display_name": "TikTok User",
                    "username": "tiktok-user",
                },
            },
        }),
    );

    let info = user_info(&provider(&server), Some("access-token"), None).await;

    assert_eq!(
        info.unwrap().user.email.as_deref(),
        Some("tiktok-user-1@tiktok.placeholder.invalid")
    );
}
