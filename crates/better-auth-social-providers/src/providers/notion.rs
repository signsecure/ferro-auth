//! Notion.

use better_auth_oauth2::{
    CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput,
    TokenEndpointSecretAuthentication,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, endpoint, first_text,
    force_param, provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Notion`].
    pub struct NotionOptions {}
}

/// Notion. The user is the owner of the integration the token belongs to.
#[derive(Clone)]
pub struct Notion {
    core: ProviderCore,
}

impl Notion {
    /// Creates the provider.
    pub fn new(options: NotionOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("notion", "Notion"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://api.notion.com/v1/oauth/authorize",
                    "https://api.notion.com/v1/oauth/token",
                    "https://api.notion.com/v1/users/me",
                ),
                Flow {
                    login_hint: true,
                    code_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Notion {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        force_param(params, "owner", "user");
        Ok(())
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        Request::get(endpoint(&self.core.endpoints.user_info))
            .bearer(access_token)
            .header("notion-version", "2022-06-28")
    }

    fn profile(&self, mut response: Value) -> Option<Value> {
        let user = response.pointer_mut("/bot/owner/user")?.take();
        user.is_object().then_some(user)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name"]),
            email: text(&profile["person"], "email").filter(|email| !email.is_empty()),
            image: text(profile, "avatar_url"),
            email_verified: false,
        }))
    }
}

social_provider!(Notion);
