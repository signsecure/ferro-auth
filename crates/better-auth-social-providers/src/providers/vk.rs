//! VK ID.

use async_trait::async_trait;
use better_auth_oauth2::{
    OAuth2UserInfo, ProviderValidateCodeInput, ValidateAuthorizationCodeParams,
};
use serde_json::Value;
use url::form_urlencoded::Serializer;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUser,
    SocialUserInfo, endpoint, non_empty, provider_options, social_provider, text,
};

/// The colors of the VK sign-in page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VkScheme {
    /// Dark text on a light background.
    Light,
    /// Light text on a dark background.
    Dark,
}

provider_options! {
    /// Options of [`Vk`].
    pub struct VkOptions {
        /// The preferred colors. VK does not take them from the authorization
        /// URL yet.
        pub scheme: Option<VkScheme>,
    }
}

/// VK ID. Users without an email cannot sign in unless `map_profile_to_user`
/// returns one.
#[derive(Clone)]
pub struct Vk {
    core: ProviderCore,
}

impl Vk {
    /// Creates the provider.
    pub fn new(options: VkOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("vk", "VK"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://id.vk.com/authorize",
                    "https://id.vk.com/oauth2/auth",
                    "https://id.vk.com/oauth2/user_info",
                ),
                Flow {
                    scopes: &["email", "phone"],
                    pkce: true,
                    ..Default::default()
                },
            ),
        }
    }
}

#[async_trait]
impl ProviderSpec for Vk {
    const SUBJECT: &'static str = "/user/user_id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_exchange(
        &self,
        data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        params.device_id = data.device_id.clone();
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        let body = Serializer::new(String::new())
            .append_pair("access_token", access_token)
            .append_pair("client_id", self.core.client_id())
            .finish();
        Request::post(endpoint(&self.core.endpoints.user_info))
            .body("application/x-www-form-urlencoded", body)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let user = &profile["user"];
        Ok(user.is_object().then(|| {
            let name = |key| text(user, key).unwrap_or_default();
            OAuth2UserInfo {
                name: Some(format!("{} {}", name("first_name"), name("last_name"))),
                email: text(user, "email"),
                image: text(user, "avatar"),
                email_verified: false,
            }
        }))
    }

    async fn mapped(&self, profile: Value) -> Result<Option<SocialUserInfo>> {
        let Some(info) = self.user(&profile)? else {
            return Ok(None);
        };
        let mut user = SocialUser::from(info);
        for key in ["first_name", "last_name", "birthday", "sex"] {
            if let Some(value) = profile["user"].get(key) {
                user.additional.insert(key.into(), value.clone());
            }
        }
        let info = self.core.mapped(user, profile).await?;
        let has_email = non_empty(info.user.info.email.as_deref()).is_some();
        Ok(has_email.then_some(info))
    }
}

social_provider!(Vk);
