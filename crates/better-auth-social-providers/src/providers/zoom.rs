//! Zoom.

use better_auth_oauth2::{
    CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput, ProviderValidateCodeInput,
    TokenEndpointSecretAuthentication, ValidateAuthorizationCodeParams,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, provider_options, social_provider,
    text, truthy,
};

provider_options! {
    /// Options of [`Zoom`].
    pub struct ZoomOptions {
        /// Whether the authorization URL uses PKCE. Defaults to `true`.
        pub pkce: Option<bool>,
    }
}

/// Zoom. The scopes are set in the Zoom marketplace.
#[derive(Clone)]
pub struct Zoom {
    core: ProviderCore,
    pkce: bool,
}

impl Zoom {
    /// Creates the provider.
    pub fn new(options: ZoomOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("zoom", "Zoom"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://zoom.us/oauth/authorize",
                    "https://zoom.us/oauth/token",
                    "https://api.zoom.us/v2/users/me",
                ),
                Flow {
                    pkce: true,
                    code_auth: Some(TokenEndpointSecretAuthentication::Post),
                    ..Default::default()
                },
            ),
            pkce: options.pkce != Some(false),
        }
    }
}

impl ProviderSpec for Zoom {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.scopes = None;
        if !self.pkce {
            params.code_verifier = None;
        }
        Ok(())
    }

    fn customize_exchange(
        &self,
        data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.redirect_uri = self.core.redirect_uri(&data.redirect_uri);
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "display_name"),
            email: text(profile, "email"),
            image: text(profile, "pic_url"),
            // A number that is 1 for verified users.
            email_verified: truthy(profile.get("verified")),
        }))
    }
}

social_provider!(Zoom);
