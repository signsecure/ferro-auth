//! `cloudflare.test.ts`

use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{
    Cloudflare, CloudflareOptions, CloudflareTokenEndpointAuth,
};
use serde_json::json;

use super::common::{MockServer, logged};
use super::{form, subject, user, user_info};
use CloudflareTokenEndpointAuth::{ClientSecretBasic, ClientSecretPost};

fn confidential() -> CloudflareOptions {
    CloudflareOptions::new("cloudflare-client", "cloudflare-secret")
}

fn public() -> CloudflareOptions {
    let mut options = confidential();
    options.provider.client_secret = None;
    options
}

/// Upstream checks this pair of tests with the type system.
///
/// See <https://developers.cloudflare.com/fundamentals/oauth/create-an-oauth-client/#choose-a-flow>.
#[test]
fn accepts_confidential_and_public_clients() {
    let accepted = [
        (confidential(), None, None),
        (confidential(), Some(ClientSecretPost), None),
        (public(), None, None),
        (public(), Some(CloudflareTokenEndpointAuth::None), None),
        (confidential(), None, Some(ClientSecretPost)),
        (public(), None, Some(CloudflareTokenEndpointAuth::None)),
    ];
    for (options, auth, method) in accepted {
        let provider = Cloudflare::new(CloudflareOptions {
            token_endpoint_auth: auth,
            token_endpoint_auth_method: method,
            ..options
        });
        assert!(provider.is_ok(), "{auth:?} {method:?}");
    }
}

#[test]
fn rejects_mismatched_client_authentication() {
    let rejected = [
        (public(), ClientSecretBasic),
        (public(), ClientSecretPost),
        (confidential(), CloudflareTokenEndpointAuth::None),
    ];
    for (options, auth) in rejected {
        let provider = Cloudflare::new(CloudflareOptions {
            token_endpoint_auth: Some(auth),
            ..options.clone()
        });
        assert!(provider.is_err(), "{auth:?}");
        let provider = Cloudflare::new(CloudflareOptions {
            token_endpoint_auth_method: Some(auth),
            ..options
        });
        assert!(provider.is_err(), "deprecated {auth:?}");
    }
}

async fn refresh_posts_the_secret(
    auth: Option<CloudflareTokenEndpointAuth>,
    method: Option<CloudflareTokenEndpointAuth>,
) {
    let server = MockServer::issuing("access-token").await;
    let options = CloudflareOptions {
        token_endpoint_auth: auth,
        token_endpoint_auth_method: method,
        ..CloudflareOptions::new("client", "secret")
    };
    let production = Cloudflare::new(options.clone()).unwrap();
    assert_eq!(
        production.endpoints().token.as_deref(),
        Some("https://dash.cloudflare.com/oauth2/token")
    );

    let options = CloudflareOptions {
        endpoints: server.endpoints(),
        ..options
    };
    let provider = Cloudflare::new(options).unwrap();
    let refreshed = provider.refresh_access_token("refresh-token", None).await;
    refreshed.unwrap();

    let request = server.request();
    assert_eq!(request.path, "/token");
    assert_eq!(request.header("authorization"), None);
    assert_eq!(
        request.form(),
        form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-token"),
            ("client_id", "client"),
            ("client_secret", "secret"),
        ])
    );
}

#[tokio::test]
async fn uses_new_option_for_cloudflare_refresh_authentication() {
    refresh_posts_the_secret(Some(ClientSecretPost), None).await;
}

#[tokio::test]
async fn uses_deprecated_option_for_cloudflare_refresh_authentication() {
    refresh_posts_the_secret(None, Some(ClientSecretPost)).await;
}

#[tokio::test]
async fn uses_new_option_precedence_for_cloudflare_refresh_authentication() {
    refresh_posts_the_secret(Some(ClientSecretPost), Some(ClientSecretBasic)).await;
}

fn provider(server: &MockServer) -> Cloudflare {
    let options = CloudflareOptions {
        endpoints: server.endpoints(),
        ..confidential()
    };
    Cloudflare::new(options).unwrap()
}

#[tokio::test]
async fn maps_the_cloudflare_profile_without_redefining_provider_identity() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "success": true,
            "errors": [],
            "result": {
                "id": "cloudflare-user-1",
                "email": "user@example.com",
                "first_name": "Cloudflare",
                "last_name": "User",
            },
        }),
    );
    let provider = provider(&server);

    let info = user_info(&provider, Some("access-token"), None).await;

    let info = info.unwrap();
    let expected = user(Some("Cloudflare User"), "user@example.com", None, false);
    assert_eq!(info.user, expected);
    assert_eq!(subject(&provider, &info.data).await, "cloudflare-user-1");
}

#[tokio::test]
async fn uses_the_email_as_the_display_name_when_cloudflare_omits_both_names() {
    let server = MockServer::start().await;
    server.reply(
        "/userinfo",
        json!({
            "success": true,
            "errors": [],
            "result": { "id": "cloudflare-user-2", "email": "nameless@example.com" },
        }),
    );

    let info = user_info(&provider(&server), Some("access-token"), None).await;

    assert_eq!(
        info.unwrap().user.name.as_deref(),
        Some("nameless@example.com")
    );
}

async fn returns_none(status: u16, response: serde_json::Value) {
    let server = MockServer::start().await;
    server.reply_with("/userinfo", status, response.to_string());
    let provider = provider(&server);

    let (info, errors) = logged(user_info(&provider, Some("access-token"), None)).await;

    assert!(info.is_none());
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[tokio::test]
async fn returns_null_when_the_request_fails() {
    returns_none(500, json!({ "message": "Internal Server Error" })).await;
}

#[tokio::test]
async fn returns_null_when_cloudflare_reports_an_error() {
    let errors = json!([{ "code": 1000, "message": "Unable to fetch user" }]);
    returns_none(
        200,
        json!({ "success": false, "errors": errors, "result": null }),
    )
    .await;
}

#[tokio::test]
async fn returns_null_when_cloudflare_omits_the_profile() {
    returns_none(
        200,
        json!({ "success": true, "errors": [], "result": null }),
    )
    .await;
}
