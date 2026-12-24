//! GitHub.

use async_trait::async_trait;
use better_auth_core::env::logger;
use better_auth_oauth2::{
    AuthorizationCodeRequestParams, FetchOptions, GetUserInfoInput, OAuth2Tokens, OAuth2UserInfo,
    ProviderValidateCodeInput, authorization_code_request, fetch_refusing_redirects,
    get_oauth2_tokens,
};
use http::Method;
use serde_json::{Map, Value};

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo, endpoint,
    first_text, log_error, non_empty, provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`GitHub`].
    pub struct GitHubOptions {}
}

/// GitHub.
#[derive(Clone)]
pub struct GitHub {
    core: ProviderCore,
}

const USER_AGENT: &str = "better-auth";

impl GitHub {
    /// Creates the provider.
    pub fn new(options: GitHubOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("github", "GitHub"),
                options.provider,
                options.endpoints,
                ProviderEndpoints {
                    user_emails: Some("https://api.github.com/user/emails".into()),
                    ..ProviderEndpoints::defaults(
                        "https://github.com/login/oauth/authorize",
                        "https://github.com/login/oauth/access_token",
                        "https://api.github.com/user",
                    )
                },
                Flow {
                    scopes: &["read:user", "user:email"],
                    pkce: true,
                    login_hint: true,
                    prompt: true,
                    ..Default::default()
                },
            ),
        }
    }
}

#[async_trait]
impl ProviderSpec for GitHub {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    /// GitHub reports a rejected code with status 200 and an `error` field.
    async fn exchange(&self, data: &ProviderValidateCodeInput) -> Result<Option<OAuth2Tokens>> {
        let request = authorization_code_request(&AuthorizationCodeRequestParams {
            code: data.code.clone(),
            redirect_uri: data.redirect_uri.clone(),
            options: self.core.options.clone(),
            code_verifier: data.code_verifier.clone(),
            ..Default::default()
        })
        .await?;
        let response = fetch_refusing_redirects::<Map<String, Value>>(
            endpoint(&self.core.endpoints.token),
            FetchOptions {
                method: Method::POST,
                headers: request.headers.into_inner(),
                body: Some(request.body.to_urlencoded()),
                on_error: None,
            },
        )
        .await?;
        const FAILED: &str = "GitHub OAuth token exchange failed:";
        if let Some(error) = response.error {
            log_error(FAILED, error);
            return Ok(None);
        }
        let Some(tokens) = response.data else {
            return Ok(None);
        };
        if tokens.contains_key("error") {
            logger().error(FAILED, &[Value::Object(tokens).into()]);
            return Ok(None);
        }
        Ok(Some(get_oauth2_tokens(&tokens)))
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        Request::get(endpoint(&self.core.endpoints.user_info))
            .bearer(access_token)
            .header("user-agent", USER_AGENT)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name", "login"]),
            email: text(profile, "email"),
            image: text(profile, "avatar_url"),
            email_verified: false,
        }))
    }

    /// The profile holds the public email only, and never says whether it is
    /// verified, so the list of emails fills in both.
    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let Some(mut profile) = self.fetch_user_info(&input.tokens).await? else {
            return Ok(None);
        };
        let access_token = input.tokens.access_token.as_deref().unwrap_or_default();
        let emails = Request::get(endpoint(&self.core.endpoints.user_emails))
            .bearer(access_token)
            .header("user-agent", USER_AGENT)
            .json_list()
            .await?
            .unwrap_or_default();
        if non_empty(profile["email"].as_str()).is_none() {
            let primary = emails.iter().find(|email| email["primary"] == true);
            if let Some(email) = primary.or(emails.first()) {
                profile["email"] = email["email"].clone();
            }
        }
        let Some(mut user) = self.user(&profile)? else {
            return Ok(None);
        };
        user.email_verified = user.email.is_some()
            && emails
                .iter()
                .find(|email| email["email"] == profile["email"])
                .is_some_and(|email| email["verified"] == true);
        self.core.mapped(user.into(), profile).await.map(Some)
    }
}

social_provider!(GitHub);
