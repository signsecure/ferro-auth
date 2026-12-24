//! Atlassian.

use better_auth_oauth2::{CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, force_param, provider_options,
    social_provider, text,
};

provider_options! {
    /// Options of [`Atlassian`].
    pub struct AtlassianOptions {}
}

/// Atlassian.
#[derive(Clone)]
pub struct Atlassian {
    core: ProviderCore,
}

impl Atlassian {
    /// Creates the provider.
    pub fn new(options: AtlassianOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("atlassian", "Atlassian"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://auth.atlassian.com/authorize",
                    "https://auth.atlassian.com/oauth/token",
                    "https://api.atlassian.com/me",
                ),
                Flow {
                    scopes: &["read:jira-user", "offline_access"],
                    pkce: true,
                    prompt: true,
                    requires_credentials: true,
                    requires_code_verifier: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Atlassian {
    const SUBJECT: &'static str = "/account_id";
    const LOGS_USER_INFO_ERRORS: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        force_param(params, "audience", "api.atlassian.com");
        Ok(())
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: false,
        }))
    }
}

social_provider!(Atlassian);
