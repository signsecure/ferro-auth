//! `reddit.test.ts`

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{Reddit, RedditOptions};
use serde_json::{Value, json};

use super::common::{MockServer, Recorded};
use super::{code_input, form, mapping, user_info};

fn options(server: &MockServer) -> RedditOptions {
    RedditOptions {
        endpoints: server.endpoints(),
        ..RedditOptions::new("reddit-app", "reddit-secret")
    }
}

/// See <https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1>.
fn assert_basic_form_request(request: &Recorded, accept: &str) {
    let production = Reddit::new(RedditOptions::new("reddit-app", "reddit-secret"));
    assert_eq!(
        production.endpoints().token.as_deref(),
        Some("https://www.reddit.com/api/v1/access_token")
    );
    assert_eq!(request.path, "/token");
    assert_eq!(request.header("accept"), Some(accept));
    let credentials = STANDARD.encode("reddit-app:reddit-secret");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Basic {credentials}").as_str())
    );
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
}

/// Token requests must not follow redirects, which would leak the secret.
async fn refuses_redirects(server: &MockServer) {
    server.reply_with("/token", 302, "");
    let provider = Reddit::new(options(server));
    let input = code_input("https://app.example.com/callback", None);
    let exchanged = provider.validate_authorization_code(input).await;
    assert!(!matches!(exchanged, Ok(Some(_))));
    let refreshed = provider.refresh_access_token("refresh-token", None).await;
    assert!(refreshed.is_err());
}

#[tokio::test]
async fn exchanges_an_authorization_code_with_basic_authentication() {
    let server = MockServer::issuing("access-token").await;
    let provider = Reddit::new(options(&server));
    let redirect_uri = "https://app.example.com/api/auth/callback/reddit";

    let tokens = provider
        .validate_authorization_code(code_input(redirect_uri, None))
        .await;

    let tokens = tokens.unwrap().unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    let request = server.request();
    assert_basic_form_request(&request, "text/plain");
    assert!(request.header("user-agent").is_some());
    assert_eq!(
        request.form(),
        form(&[
            ("code", "authorization-code"),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
        ])
    );
    refuses_redirects(&server).await;
}

#[tokio::test]
async fn refreshes_an_access_token_with_basic_authentication() {
    let server = MockServer::issuing("refreshed-access-token").await;
    let provider = Reddit::new(options(&server));

    let tokens = provider.refresh_access_token("refresh-token", None).await;

    let access_token = tokens.unwrap().access_token;
    assert_eq!(access_token.as_deref(), Some("refreshed-access-token"));
    let request = server.request();
    assert_basic_form_request(&request, "application/json");
    assert_eq!(
        request.form(),
        form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-token"),
        ])
    );
    refuses_redirects(&server).await;
}

fn profile(id: &str) -> Value {
    json!({
        "id": id,
        "name": "spez",
        "icon_img": "https://example.com/avatar.png",
        "has_verified_email": true,
        "oauth_client_id": "shared-app-client-id",
        "verified": true,
    })
}

#[tokio::test]
async fn creates_a_non_routable_placeholder_email_and_never_trusts_oauth_client_id() {
    let server = MockServer::start().await;
    server.reply("/userinfo", profile("reddit-user-1"));

    let info = user_info(&Reddit::new(options(&server)), Some("access-token"), None).await;

    let user = info.unwrap().user;
    let email = user.email.unwrap();
    assert_eq!(email, "reddit-user-1@reddit.placeholder.invalid");
    // `has_verified_email` is about the real email of the user, so it does not
    // verify the placeholder.
    assert!(!user.email_verified);
    // The client ID of the application is the same for all users.
    assert!(!email.contains("shared-app-client-id"));
}

#[tokio::test]
async fn gives_distinct_users_distinct_placeholder_emails() {
    let server = MockServer::start().await;
    let provider = Reddit::new(options(&server));

    server.reply("/userinfo", profile("user-a"));
    let a = user_info(&provider, Some("t-a"), None).await;
    server.reply("/userinfo", profile("user-b"));
    let b = user_info(&provider, Some("t-b"), None).await;

    let [a, b] = [a, b].map(|info| info.unwrap().user.email.unwrap());
    assert_eq!(a, "user-a@reddit.placeholder.invalid");
    assert_eq!(b, "user-b@reddit.placeholder.invalid");
}

#[tokio::test]
async fn lets_map_profile_to_user_supply_a_real_email() {
    let server = MockServer::start().await;
    server.reply("/userinfo", profile("reddit-user-2"));
    let mut options = options(&server);
    options.provider.map_profile_to_user = mapping(json!({ "email": "real@example.com" }));

    let info = user_info(&Reddit::new(options), Some("t"), None).await;

    assert_eq!(
        info.unwrap().user.email.as_deref(),
        Some("real@example.com")
    );
}
