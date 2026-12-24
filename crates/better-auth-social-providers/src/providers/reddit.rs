//! Reddit.

use async_trait::async_trait;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput, ProviderValidateCodeInput,
    RefreshAccessTokenParams, TokenEndpointAuth, ValidateAuthorizationCodeParams,
};
use indexmap::IndexMap;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo, endpoint,
    non_empty, placeholder_email, provider_options, social_provider, subject_text, text,
};

provider_options! {
    /// Options of [`Reddit`].
    pub struct RedditOptions {
        /// How long access lasts: `temporary`, or `permanent` to get a refresh
        /// token.
        pub duration: Option<String>,
    }
}

/// Reddit.
///
/// Reddit does not share the email of the user. Unless `map_profile_to_user`
/// returns one, the user gets a placeholder that cannot receive mail.
#[derive(Clone)]
pub struct Reddit {
    core: ProviderCore,
    duration: Option<String>,
}

const USER_AGENT: &str = "better-auth";

impl Reddit {
    /// Creates the provider.
    pub fn new(options: RedditOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("reddit", "Reddit"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://www.reddit.com/api/v1/authorize",
                    "https://www.reddit.com/api/v1/access_token",
                    "https://oauth.reddit.com/api/v1/me",
                ),
                Flow {
                    scopes: &["identity"],
                    ..Default::default()
                },
            ),
            duration: options.duration,
        }
    }
}

#[async_trait]
impl ProviderSpec for Reddit {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.duration = self.duration.clone();
        Ok(())
    }

    fn customize_exchange(
        &self,
        data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        params.options = self.core.credentials();
        params.token_endpoint_auth = Some(TokenEndpointAuth::ClientSecretBasic);
        params.headers = Some(IndexMap::from([
            ("accept".into(), "text/plain".into()),
            ("user-agent".into(), USER_AGENT.into()),
        ]));
    }

    fn customize_refresh(&self, params: &mut RefreshAccessTokenParams) {
        params.token_endpoint_auth = Some(TokenEndpointAuth::ClientSecretBasic);
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        Request::get(endpoint(&self.core.endpoints.user_info))
            .bearer(access_token)
            .header("user-agent", USER_AGENT)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        // The query of the image URL holds escaped resizing parameters.
        let image = text(profile, "icon_img");
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: None,
            image: image.map(|url| url.split('?').next().unwrap_or_default().to_owned()),
            email_verified: false,
        }))
    }

    async fn mapped(&self, profile: Value) -> Result<Option<SocialUserInfo>> {
        let Some(user) = self.user(&profile)? else {
            return Ok(None);
        };
        let mut info = self.core.mapped(user.into(), profile).await?;
        let user = &mut info.user.info;
        if non_empty(user.email.as_deref()).is_none() {
            let id = subject_text(info.data.get("id"))?;
            user.email = Some(placeholder_email(&id, "reddit")?);
        }
        Ok(Some(info))
    }
}

social_provider!(Reddit);
