//! Another app that signs in with the server.

use std::sync::Arc;

use better_auth::test_utils::{TestInstance, cookie_setter, get_test_instance};
use better_auth_core::types::{
    AccountLinkingOptions, AccountOptions, AsyncCallback, BetterAuthOptions,
    OAuthAccountKeyContext, TrustedProviders,
};
use better_auth_plugins_web::generic_oauth::{
    GenericOAuthConfig, GenericOAuthOptions, generic_oauth,
};
use http::HeaderMap;
use serde_json::{Value, json};

use super::{Location, Server, strings, text};

pub const PROVIDER: &str = "test";
const ORIGIN: &str = "http://localhost:5000";

pub struct RelyingParty {
    instance: TestInstance,
    headers: HeaderMap,
}

/// The settings of an app that knows the endpoints of the server.
pub fn relying_party_config(server: &Server, client: &Value) -> GenericOAuthConfig {
    let endpoint = |path: &str| Some(format!("{}{path}", server.base_url));
    let subject = AsyncCallback::from_async(|input: OAuthAccountKeyContext| async move {
        Ok(text(&input.profile, "sub").to_owned())
    });
    GenericOAuthConfig {
        client_secret: client["client_secret"].as_str().map(str::to_owned),
        redirect_uri: client["redirect_uris"][0].as_str().map(str::to_owned),
        authorization_url: endpoint("/oauth2/authorize"),
        token_url: endpoint("/oauth2/token"),
        user_info_url: endpoint("/oauth2/userinfo"),
        scopes: strings(&["openid", "profile", "email"]),
        account_subject: Some(subject),
        pkce: Some(true),
        ..GenericOAuthConfig::new(PROVIDER, text(client, "client_id"))
    }
}

impl RelyingParty {
    pub async fn new(config: GenericOAuthConfig) -> Self {
        let provider = config.provider_id.clone();
        let instance = get_test_instance(BetterAuthOptions {
            base_url: Some(ORIGIN.into()),
            account: AccountOptions {
                account_linking: AccountLinkingOptions {
                    trusted_providers: Some(TrustedProviders::Static(vec![provider])),
                    require_local_email_verified: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![config],
            }))],
            ..Default::default()
        })
        .await;
        Self {
            instance,
            headers: HeaderMap::new(),
        }
    }

    /// Starts to sign in and returns the authorization URL.
    pub async fn start(&mut self, provider: &str) -> String {
        let body = json!({ "provider": provider, "callbackURL": "/success" });
        let started = self.instance.post("/sign-in/social", body).await;
        cookie_setter(&mut self.headers, &started);
        text(&started.json(), "url").to_owned()
    }

    /// Follows the redirect back to the app.
    pub async fn finish(&mut self, callback: &Location) {
        let request = self.instance.get(&callback.0).headers(&self.headers);
        let response = request.await;
        assert!(response.location().contains("/success"), "{response:?}");
        cookie_setter(&mut self.headers, &response);
    }

    /// The tokens the app stored for the user.
    pub async fn tokens(&self, provider: &str) -> Value {
        let request = self.instance.get("/list-accounts").headers(&self.headers);
        let accounts = request.await.json();
        let mut accounts = accounts.as_array().unwrap().iter();
        let account = accounts.find(|account| account["providerId"] == provider);
        let body = json!({ "accountId": account.unwrap()["id"] });
        let request = self.instance.post("/get-access-token", body);
        request.headers(&self.headers).await.json()
    }
}
