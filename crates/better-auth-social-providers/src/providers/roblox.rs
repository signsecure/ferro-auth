//! Roblox.

use better_auth_oauth2::{
    CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput, ProviderValidateCodeInput,
    TokenEndpointSecretAuthentication, ValidateAuthorizationCodeParams,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, non_empty,
    placeholder_email, provider_options, social_provider, subject_text, text,
};

provider_options! {
    /// Options of [`Roblox`]. The prompt defaults to `select_account consent`.
    pub struct RobloxOptions {}
}

/// Roblox.
///
/// Roblox does not share the email of the user, who gets a placeholder that
/// cannot receive mail unless `map_profile_to_user` returns an email.
#[derive(Clone)]
pub struct Roblox {
    core: ProviderCore,
}

impl Roblox {
    /// Creates the provider.
    pub fn new(options: RobloxOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("roblox", "Roblox"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://apis.roblox.com/oauth/v1/authorize",
                    "https://apis.roblox.com/oauth/v1/token",
                    "https://apis.roblox.com/oauth/v1/userinfo",
                ),
                Flow {
                    scopes: &["openid", "profile"],
                    code_auth: Some(TokenEndpointSecretAuthentication::Post),
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Roblox {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        let prompt = non_empty(self.core.options.prompt.as_deref());
        params.prompt = Some(prompt.unwrap_or("select_account consent").into());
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
        let id = subject_text(profile.get("sub"))?;
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["nickname", "preferred_username"]),
            email: Some(placeholder_email(&id, "roblox")?),
            image: text(profile, "picture"),
            email_verified: false,
        }))
    }
}

social_provider!(Roblox);
