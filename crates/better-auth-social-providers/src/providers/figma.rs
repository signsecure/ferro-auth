//! Figma.

use better_auth_oauth2::{OAuth2UserInfo, TokenEndpointSecretAuthentication};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, provider_options, social_provider,
    text,
};

provider_options! {
    /// Options of [`Figma`].
    pub struct FigmaOptions {}
}

/// Figma.
#[derive(Clone)]
pub struct Figma {
    core: ProviderCore,
}

impl Figma {
    /// Creates the provider.
    pub fn new(options: FigmaOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("figma", "Figma"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://www.figma.com/oauth",
                    "https://api.figma.com/v1/oauth/token",
                    "https://api.figma.com/v1/me",
                ),
                Flow {
                    scopes: &["current_user:read"],
                    pkce: true,
                    requires_credentials: true,
                    requires_code_verifier: true,
                    code_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    refresh_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Figma {
    const SUBJECT: &'static str = "/id";
    const LOGS_USER_INFO_ERRORS: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "handle"),
            email: text(profile, "email"),
            image: text(profile, "img_url"),
            email_verified: false,
        }))
    }
}

social_provider!(Figma);
