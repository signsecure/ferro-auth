//! Amazon Cognito.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::env::logger;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, GetUserInfoInput, IdTokenJwksConfig, JwksResolver, MaxTokenAge,
    NonceComparison, OAuth2UserInfo, OAuthIdTokenConfig, ProviderAuthUrlInput,
    create_authorization_url,
};
use serde_json::Value;
use url::Url;
use url::form_urlencoded::{Serializer, byte_serialize};

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, SocialUserInfo, config_error,
    decode_id_token, default_param, endpoint, fetch_public_key, first_text, flag, log_error,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Cognito`].
    pub struct CognitoOptions {
        /// The domain of the user pool, such as
        /// `my-app.auth.us-east-1.amazoncognito.com`.
        pub domain: String,
        /// The AWS region, such as `us-east-1`.
        pub region: String,
        /// The ID of the user pool.
        pub user_pool_id: String,
        /// Fails without a client secret.
        pub require_client_secret: bool,
        /// Skips the hosted sign-in page and goes to this identity provider,
        /// such as `Google`.
        pub identity_provider: Option<String>,
    }
}

/// Amazon Cognito.
#[derive(Clone)]
pub struct Cognito {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
    require_client_secret: bool,
    identity_provider: Option<String>,
}

impl Cognito {
    /// Creates the provider.
    ///
    /// # Errors
    ///
    /// Fails with `DOMAIN_AND_REGION_REQUIRED` without a domain, region, and
    /// user pool ID.
    pub fn new(options: CognitoOptions) -> Result<Self> {
        let (region, pool) = (&options.region, &options.user_pool_id);
        if options.domain.is_empty() || region.is_empty() || pool.is_empty() {
            logger().error(
                "Domain, region and userPoolId are required for Amazon Cognito. Make sure to provide them in the options.",
                &[],
            );
            return Err(config_error("DOMAIN_AND_REGION_REQUIRED"));
        }
        let domain = options
            .domain
            .strip_prefix("https://")
            .or_else(|| options.domain.strip_prefix("http://"))
            .unwrap_or(&options.domain);
        let issuer = format!("https://cognito-idp.{region}.amazonaws.com/{pool}");
        let defaults = ProviderEndpoints {
            jwks: Some(format!("{issuer}/.well-known/jwks.json")),
            ..ProviderEndpoints::defaults(
                format!("https://{domain}/oauth2/authorize"),
                format!("https://{domain}/oauth2/token"),
                format!("https://{domain}/oauth2/userinfo"),
            )
        };
        let core = ProviderCore::new(
            ("cognito", "Cognito"),
            options.provider,
            options.endpoints,
            defaults,
            Flow {
                scopes: &["openid", "profile", "email"],
                pkce: true,
                prompt: true,
                ..Default::default()
            },
        );
        let jwks = endpoint(&core.endpoints.jwks).to_owned();
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::Custom(Arc::new(move |header| {
                let (jwks, kid) = (jwks.clone(), header.kid.clone());
                Box::pin(async move {
                    fetch_public_key(&jwks, kid.as_deref())
                        .await
                        .inspect_err(|error| {
                            logger().error(
                                "Failed to fetch Cognito public key:",
                                &[error.to_string().into()],
                            );
                        })
                })
            })),
            issuer: Some(vec![issuer]),
            audience: core.audience(),
            algorithms: Some(vec!["RS256".into()]),
            max_token_age: Some(MaxTokenAge::Duration("1h".into())),
            nonce_comparison: NonceComparison::Exact,
            allow_opaque_token: false,
            verify_claims: None,
        });
        Ok(Self {
            core,
            id_token,
            require_client_secret: options.require_client_secret,
            identity_provider: options.identity_provider,
        })
    }
}

#[async_trait]
impl ProviderSpec for Cognito {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        if let Some(provider) = self.identity_provider.as_deref()
            && !provider.is_empty()
        {
            default_param(params, "identity_provider", provider);
        }
        Ok(())
    }

    fn authorize(&self, data: &ProviderAuthUrlInput) -> Result<Url> {
        if self.core.client_id().is_empty() {
            logger().error(
                "ClientId is required for Amazon Cognito. Make sure to provide them in the options.",
                &[],
            );
            return Err(config_error("CLIENT_ID_AND_SECRET_REQUIRED"));
        }
        if self.require_client_secret && self.core.client_secret().is_empty() {
            logger().error(
                "Client Secret is required when requireClientSecret is true. Make sure to provide it in the options.",
                &[],
            );
            return Err(config_error("CLIENT_SECRET_REQUIRED"));
        }
        let mut params = self.core.authorization_params(data);
        self.customize_authorization(data, &mut params)?;
        create_authorization_url(&params).map(encode_scope_spaces)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name", "given_name", "username"]),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            // The user info endpoint returns this claim as text.
            email_verified: flag(profile, "email_verified"),
        }))
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        if let Some(id_token) = &input.tokens.id_token {
            let info = async {
                let mut profile = decode_id_token(id_token)?;
                let name = first_text(&profile, &["name", "given_name", "username"]);
                profile["name"] = name.into();
                self.mapped(profile).await
            };
            match info.await {
                Ok(info) => return Ok(info),
                Err(error) => log_error("Failed to decode ID token:", error),
            }
        }
        let info = async {
            match self.fetch_user_info(&input.tokens).await? {
                Some(profile) => self.mapped(profile).await,
                None => Ok(None),
            }
        };
        info.await.or_else(|error| {
            log_error("Failed to fetch user info from Cognito:", error);
            Ok(None)
        })
    }
}

/// Moves the scope to the end of the query and encodes its spaces as `%20`,
/// since Cognito does not accept `+`.
fn encode_scope_spaces(mut url: Url) -> Url {
    let scope = url
        .query_pairs()
        .find(|(key, _)| key == "scope")
        .map(|(_, scope)| scope.into_owned());
    let Some(scope) = scope.filter(|scope| !scope.is_empty()) else {
        return url;
    };
    let mut query = Serializer::new(String::new());
    query.extend_pairs(url.query_pairs().filter(|(key, _)| key != "scope"));
    let scope = byte_serialize(scope.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let query = format!("{}&scope={scope}", query.finish());
    url.set_query(Some(&query));
    url
}

social_provider!(Cognito);
