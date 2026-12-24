//! The registry, the bridge to the auth context, and what the endpoints read
//! through it.

use std::sync::Arc;

use better_auth_core::db::{DBFieldAttribute, DbValue};
use better_auth_core::error::Error;
use better_auth_core::types::BetterAuthOptions;
use better_auth_oauth2::OAuth2Error;
use better_auth_social_providers::providers::{CloudflareOptions, GitHubOptions, GoogleOptions};
use better_auth_social_providers::{
    ProviderBridge, ProviderConfig, SOCIAL_PROVIDER_LIST, SocialProvidersConfig,
    create_social_providers, create_social_providers_with_logger,
};
use serde_json::{Value, json};

use super::app::{App, Browser, google, only_google, profile};
use super::common::{Logs, MockServer};

#[tokio::test]
async fn creates_only_enabled_providers() {
    let config = SocialProvidersConfig {
        google: Some(GoogleOptions::new("google", "secret").into()),
        github: Some(ProviderConfig::Disabled(GitHubOptions::new("id", "secret"))),
        discord: Some(ProviderConfig::lazy(|| async { Ok(None) })),
        ..Default::default()
    };
    let providers = create_social_providers(config).await.unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].id(), "google");
    assert_eq!(SOCIAL_PROVIDER_LIST.len(), 36);
}

#[tokio::test]
async fn loads_lazy_options() {
    let load = || async { Ok(Some(GitHubOptions::new("loaded", "secret"))) };
    let config = SocialProvidersConfig {
        github: Some(ProviderConfig::lazy(load)),
        ..Default::default()
    };
    let providers = create_social_providers(config).await.unwrap();
    let options = ProviderBridge::of(&*providers[0]).unwrap().options();
    let client_id = options.unwrap().client_id.as_ref().unwrap();
    assert_eq!(client_id.primary(), Some("loaded"));

    let config = SocialProvidersConfig {
        github: Some(ProviderConfig::lazy(|| async {
            Err(Error::msg("offline"))
        })),
        ..Default::default()
    };
    let error = create_social_providers(config).await.unwrap_err();
    assert_eq!(error.to_string(), "offline");
}

#[tokio::test]
async fn reports_options_a_provider_refuses() {
    let mut cloudflare = CloudflareOptions::new("id", "secret");
    cloudflare.token_endpoint_auth =
        Some(better_auth_social_providers::providers::CloudflareTokenEndpointAuth::None);
    let config = SocialProvidersConfig {
        cloudflare: Some(cloudflare.into()),
        ..Default::default()
    };
    assert!(create_social_providers(config).await.is_err());
}

#[tokio::test]
async fn warns_about_a_missing_client_id() {
    let logs = Logs::default();
    let config = SocialProvidersConfig {
        google: Some(GoogleOptions::default().into()),
        ..Default::default()
    };
    let created = create_social_providers_with_logger(config, &logs.logger()).await;
    assert_eq!(created.unwrap().len(), 1);
    let expected = "Social provider google is missing clientId or clientSecret";
    assert!(logs.all().iter().any(|message| message.contains(expected)));
}

/// The bridge passes on the options that the endpoints check.
#[tokio::test]
async fn passes_on_sign_up_options() {
    let mut options = GoogleOptions::new("id", "secret");
    options.provider.disable_sign_up = true;
    options.provider.disable_implicit_sign_up = true;
    options.provider.override_user_info_on_sign_in = true;
    options.provider.require_email_verification = true;
    let providers = create_social_providers(only_google(options)).await.unwrap();
    let provider = &providers[0];
    assert!(provider.disable_sign_up());
    assert!(provider.disable_implicit_sign_up());
    assert!(provider.override_user_info_on_sign_in());
    assert!(provider.require_email_verification());
    assert!(provider.supports_id_token_sign_in());
    assert!(provider.supports_token_refresh());
}

#[tokio::test]
async fn refuses_sign_up_when_disabled() {
    let server = MockServer::start().await;
    let mut google = google(&server);
    google.provider.disable_sign_up = true;
    let app = App::new(server, only_google(google), BetterAuthOptions::default()).await;
    app.google_returns(profile("google-user", "user@example.com", true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_redirects_to("error=signup_disabled");
    assert_eq!(app.count("user").await, 0);
}

/// `get_account_fields` can fill declared columns only, and never those that
/// identify the account.
#[tokio::test]
async fn stores_the_account_fields_of_the_provider() {
    let mut options = BetterAuthOptions::default();
    let text = || DBFieldAttribute::string().required(false);
    options.account.model.additional_fields.extend([
        ("tenant".into(), text()),
        ("internal".into(), text().input(false)),
    ]);
    let server = MockServer::start().await;
    let mut google = google(&server);
    google.provider.get_account_fields = Some(Arc::new(|tokens, user| {
        assert_eq!(tokens.access_token.as_deref(), Some("test_access_token"));
        let fields = json!({
            "tenant": user.email,
            "internal": "forged",
            "accountId": "forged",
            "undeclared": "ignored",
        });
        let fields: Option<_> = Value::as_object(&fields).cloned();
        Box::pin(async move { Ok::<_, OAuth2Error>(fields) })
    }));
    let app = App::new(server, only_google(google), options).await;
    app.google_returns(profile("google-user", "user@example.com", true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_succeeded();
    let row = app
        .row("account", "accountId", "google-user")
        .await
        .unwrap();
    assert_eq!(row["tenant"], DbValue::from("user@example.com"));
    assert!(matches!(row.get("internal"), None | Some(DbValue::Null)));
}
