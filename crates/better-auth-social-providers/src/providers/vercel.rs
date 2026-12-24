//! Vercel.

use better_auth_oauth2::{
    OAuth2UserInfo, ProviderValidateCodeInput, TokenEndpointAuth, ValidateAuthorizationCodeParams,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, config_error, flag, non_empty,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Vercel`].
    pub struct VercelOptions {
        /// How the client authenticates at the token endpoint. Defaults to the
        /// client secret in the request body.
        pub token_endpoint_auth: Option<TokenEndpointAuth>,
    }
}

/// Vercel. Its tokens cannot be refreshed.
#[derive(Clone)]
pub struct Vercel {
    core: ProviderCore,
    token_endpoint_auth: Option<TokenEndpointAuth>,
}

impl Vercel {
    /// Creates the provider.
    ///
    /// # Errors
    ///
    /// Fails when the token endpoint authentication needs a client secret that
    /// is missing, or excludes one that is set.
    pub fn new(options: VercelOptions) -> Result<Self> {
        let has_secret = non_empty(options.provider.client_secret.as_deref()).is_some();
        if let Some(auth) = &options.token_endpoint_auth {
            let method = auth.method_name();
            let problem = match auth {
                TokenEndpointAuth::PrivateKeyJwt { .. } | TokenEndpointAuth::None if has_secret => {
                    Some("cannot be combined with")
                }
                TokenEndpointAuth::ClientSecretBasic | TokenEndpointAuth::ClientSecretPost
                    if !has_secret =>
                {
                    Some("requires")
                }
                _ => None,
            };
            if let Some(problem) = problem {
                return Err(config_error(format!(
                    "Vercel {method} token endpoint authentication {problem} clientSecret"
                )));
            }
        }
        Ok(Self {
            core: ProviderCore::new(
                ("vercel", "Vercel"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://vercel.com/oauth/authorize",
                    "https://api.vercel.com/login/oauth/token",
                    "https://api.vercel.com/login/oauth/userinfo",
                ),
                Flow {
                    pkce: true,
                    requires_code_verifier: true,
                    ..Default::default()
                },
            ),
            token_endpoint_auth: options.token_endpoint_auth,
        })
    }
}

impl ProviderSpec for Vercel {
    const SUBJECT: &'static str = "/sub";
    const REFRESHES_TOKENS: bool = false;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_exchange(
        &self,
        _data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.token_endpoint_auth = self.token_endpoint_auth.clone();
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name")
                .or_else(|| text(profile, "preferred_username"))
                .or_else(|| Some(String::new())),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Vercel);
