//! Cloudflare.

use async_trait::async_trait;
use better_auth_core::env::logger;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, OAuth2Tokens, OAuth2UserInfo, ProviderAuthUrlInput,
    ProviderValidateCodeInput, RefreshAccessTokenParams, TokenEndpointAuth,
    ValidateAuthorizationCodeParams,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, config_error, non_empty,
    provider_options, social_provider, text,
};

/// How [`Cloudflare`] authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudflareTokenEndpointAuth {
    /// The secret in the `Authorization` header.
    ClientSecretBasic,
    /// The secret in the request body.
    ClientSecretPost,
    /// No secret, for public clients.
    None,
}

provider_options! {
    /// Options of [`Cloudflare`].
    pub struct CloudflareOptions {
        /// Defaults to [`CloudflareTokenEndpointAuth::ClientSecretBasic`] with
        /// a client secret and [`CloudflareTokenEndpointAuth::None`] without.
        pub token_endpoint_auth: Option<CloudflareTokenEndpointAuth>,
        /// The former name of `token_endpoint_auth`, which takes precedence.
        pub token_endpoint_auth_method: Option<CloudflareTokenEndpointAuth>,
    }
}

/// Cloudflare.
#[derive(Clone)]
pub struct Cloudflare {
    core: ProviderCore,
    auth: CloudflareTokenEndpointAuth,
}

impl Cloudflare {
    /// Creates the provider.
    ///
    /// # Errors
    ///
    /// Fails when the token endpoint authentication does not fit the client
    /// secret: a method that sends one needs it, and
    /// [`CloudflareTokenEndpointAuth::None`] excludes it.
    pub fn new(options: CloudflareOptions) -> Result<Self> {
        let has_secret = non_empty(options.provider.client_secret.as_deref()).is_some();
        let configured = options
            .token_endpoint_auth
            .or(options.token_endpoint_auth_method);
        let auth = configured.unwrap_or(if has_secret {
            CloudflareTokenEndpointAuth::ClientSecretBasic
        } else {
            CloudflareTokenEndpointAuth::None
        });
        if has_secret == (auth == CloudflareTokenEndpointAuth::None) {
            return Err(config_error(if has_secret {
                "Cloudflare token endpoint authentication `none` cannot be combined with clientSecret"
            } else {
                "Cloudflare token endpoint authentication requires clientSecret"
            }));
        }
        Ok(Self {
            core: ProviderCore::new(
                ("cloudflare", "Cloudflare"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://dash.cloudflare.com/oauth2/auth",
                    "https://dash.cloudflare.com/oauth2/token",
                    "https://api.cloudflare.com/client/v4/user",
                ),
                Flow {
                    scopes: &["user-details.read"],
                    pkce: true,
                    ..Default::default()
                },
            ),
            auth,
        })
    }

    fn token_endpoint_auth(&self) -> Option<TokenEndpointAuth> {
        Some(match self.auth {
            CloudflareTokenEndpointAuth::ClientSecretBasic => TokenEndpointAuth::ClientSecretBasic,
            CloudflareTokenEndpointAuth::ClientSecretPost => TokenEndpointAuth::ClientSecretPost,
            CloudflareTokenEndpointAuth::None => TokenEndpointAuth::None,
        })
    }
}

#[async_trait]
impl ProviderSpec for Cloudflare {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.additional_params = None;
        let mut seen = std::collections::HashSet::new();
        if let Some(scopes) = &mut params.scopes {
            scopes.retain(|scope| seen.insert(scope.clone()));
        }
        Ok(())
    }

    fn customize_exchange(
        &self,
        _data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.token_endpoint_auth = self.token_endpoint_auth();
    }

    fn customize_refresh(&self, params: &mut RefreshAccessTokenParams) {
        params.token_endpoint_auth = self.token_endpoint_auth();
    }

    async fn fetch_user_info(&self, tokens: &OAuth2Tokens) -> Result<Option<Value>> {
        let access_token = tokens.access_token.as_deref().unwrap_or_default();
        let response = self.user_info_request(access_token).json().await?;
        if response.is_none() {
            logger().error("Failed to fetch user info from Cloudflare:", &[]);
        }
        Ok(response)
    }

    fn profile(&self, mut response: Value) -> Option<Value> {
        let result = response.get_mut("result").map(Value::take);
        let profile = result.filter(Value::is_object);
        if response["success"] != true || profile.is_none() {
            let errors = response["errors"].take();
            logger().error(
                "Failed to fetch user info from Cloudflare:",
                &[errors.into()],
            );
            return None;
        }
        profile
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let email = text(profile, "email");
        let names: Vec<_> = ["first_name", "last_name"]
            .iter()
            .filter_map(|key| text(profile, key).filter(|name| !name.is_empty()))
            .collect();
        Ok(Some(OAuth2UserInfo {
            name: Some(names.join(" "))
                .filter(|name| !name.is_empty())
                .or_else(|| email.clone()),
            email,
            image: None,
            // Cloudflare does not say whether the email is verified.
            email_verified: false,
        }))
    }
}

social_provider!(Cloudflare);
