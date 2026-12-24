//! Railway.

use better_auth_oauth2::{OAuth2UserInfo, TokenEndpointSecretAuthentication};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, provider_options, social_provider,
    text,
};

provider_options! {
    /// Options of [`Railway`].
    pub struct RailwayOptions {}
}

/// Railway.
#[derive(Clone)]
pub struct Railway {
    core: ProviderCore,
}

impl Railway {
    /// Creates the provider.
    pub fn new(options: RailwayOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("railway", "Railway"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://backboard.railway.com/oauth/auth",
                    "https://backboard.railway.com/oauth/token",
                    "https://backboard.railway.com/oauth/me",
                ),
                Flow {
                    scopes: &["openid", "email", "profile"],
                    pkce: true,
                    code_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    refresh_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Railway {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "picture"), // Railway does not say whether the email is verified.
            email_verified: false,
        }))
    }
}

social_provider!(Railway);
