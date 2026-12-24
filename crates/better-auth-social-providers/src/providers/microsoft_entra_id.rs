//! Microsoft Entra ID, for work, school, and personal accounts.

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth_core::env::logger;
use better_auth_oauth2::{
    ClientAssertionGetter, GetUserInfoInput, IdTokenJwksConfig, JwksResolver, MaxTokenAge,
    NonceComparison, OAuth2UserInfo, OAuthIdTokenConfig, ProviderAuthUrlInput,
    ProviderValidateCodeInput, RefreshAccessTokenParams, TokenEndpointAuth,
    ValidateAuthorizationCodeParams, create_authorization_url,
};
use indexmap::IndexMap;
use serde_json::Value;
use url::Url;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo,
    config_error, decode_id_token, endpoint, fetch_public_key, flag, log_error, non_empty,
    provider_options, social_provider, text,
};

/// The tenant of personal accounts.
const CONSUMER_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

provider_options! {
    /// Options of [`Microsoft`].
    pub struct MicrosoftOptions {
        /// The tenant whose users may sign in: its ID, or `common`,
        /// `organizations`, or `consumers`. Defaults to `common`.
        pub tenant_id: Option<String>,
        /// The authentication authority. Defaults to
        /// `https://login.microsoftonline.com`.
        pub authority: Option<String>,
        /// Signs assertions that authenticate the client in place of a secret.
        pub client_assertion: Option<ClientAssertionGetter>,
        /// The size of the profile photo in pixels: 48, 64, 96, 120, 240, 360,
        /// 432, 504, or 648. Defaults to 48.
        pub profile_photo_size: Option<u16>,
        /// Does not load the profile photo.
        pub disable_profile_photo: bool,
    }
}

/// Microsoft Entra ID.
///
/// Public clients can use it without a secret.
#[derive(Clone)]
pub struct Microsoft {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
    client_assertion: Option<ClientAssertionGetter>,
    profile_photo_size: Option<u16>,
}

/// Whether the token was issued by the tenant it names, and that tenant may
/// sign in.
fn is_tenant_allowed(
    claims: &serde_json::Map<String, Value>,
    tenant: &str,
    authority: &str,
) -> bool {
    let Some(id) = claims.get("tid").and_then(Value::as_str) else {
        return false;
    };
    let issuer = claims.get("iss").and_then(Value::as_str);
    if issuer != Some(format!("{authority}/{id}/v2.0").as_str()) {
        return false;
    }
    match tenant {
        "organizations" => id != CONSUMER_TENANT_ID,
        "consumers" => id == CONSUMER_TENANT_ID,
        _ => true,
    }
}

impl Microsoft {
    /// Creates the provider.
    ///
    /// # Errors
    ///
    /// Fails with both a client secret and a client assertion.
    pub fn new(options: MicrosoftOptions) -> Result<Self> {
        let has_secret = non_empty(options.provider.client_secret.as_deref()).is_some();
        if has_secret && options.client_assertion.is_some() {
            return Err(config_error(
                "Microsoft Entra ID clientAssertion cannot be combined with clientSecret",
            ));
        }
        let tenant = non_empty(options.tenant_id.as_deref())
            .unwrap_or("common")
            .to_owned();
        // A trailing slash would lead to an issuer no token has.
        let authority = non_empty(options.authority.as_deref())
            .unwrap_or("https://login.microsoftonline.com")
            .trim_end_matches('/')
            .to_owned();
        let core = ProviderCore::new(
            ("microsoft", "Microsoft EntraID"),
            options.provider,
            options.endpoints,
            ProviderEndpoints {
                authorization: Some(format!("{authority}/{tenant}/oauth2/v2.0/authorize")),
                token: Some(format!("{authority}/{tenant}/oauth2/v2.0/token")),
                user_photo: Some(
                    "https://graph.microsoft.com/v1.0/me/photos/{size}x{size}/$value".into(),
                ),
                jwks: Some(format!("{authority}/{tenant}/discovery/v2.0/keys")),
                ..Default::default()
            },
            Flow {
                scopes: &["openid", "profile", "email", "User.Read", "offline_access"],
                pkce: true,
                login_hint: true,
                prompt: true,
                ..Default::default()
            },
        );
        let is_shared = matches!(tenant.as_str(), "common" | "organizations" | "consumers");
        let issuer = (!is_shared).then(|| vec![format!("{authority}/{tenant}/v2.0")]);
        let jwks = endpoint(&core.endpoints.jwks).to_owned();
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::Custom(Arc::new(move |header| {
                let (jwks, kid) = (jwks.clone(), header.kid.clone());
                Box::pin(async move {
                    // The published keys do not name their algorithm.
                    let mut jwks = fetch_public_key(&jwks, kid.as_deref()).await?;
                    for key in &mut jwks.keys {
                        key.alg.get_or_insert_with(|| "RS256".into());
                    }
                    Ok(jwks)
                })
            })),
            issuer,
            audience: core.audience(),
            algorithms: Some(vec!["RS256".into()]),
            max_token_age: Some(MaxTokenAge::Duration("1h".into())),
            nonce_comparison: NonceComparison::Exact,
            allow_opaque_token: false,
            verify_claims: Some(Arc::new(move |claims| {
                is_tenant_allowed(claims, &tenant, &authority)
            })),
        });
        Ok(Self {
            core,
            id_token,
            client_assertion: options.client_assertion,
            profile_photo_size: (!options.disable_profile_photo).then(|| {
                let size = options.profile_photo_size.filter(|size| *size != 0);
                size.unwrap_or(48)
            }),
        })
    }

    fn token_endpoint_auth(&self) -> Option<TokenEndpointAuth> {
        let get_client_assertion = self.client_assertion.clone()?;
        Some(TokenEndpointAuth::PrivateKeyJwt {
            get_client_assertion,
        })
    }

    /// The profile photo as a data URL, if the user has one.
    async fn photo(&self, size: u16, access_token: &str) -> Option<String> {
        let url = endpoint(&self.core.endpoints.user_photo).replace("{size}", &size.to_string());
        match Request::get(&url).bearer(access_token).bytes().await {
            Ok(photo) => {
                let photo = STANDARD.encode(photo?);
                Some(format!("data:image/jpeg;base64, {photo}"))
            }
            Err(error) => {
                log_error("Failed to fetch the Microsoft profile photo:", error);
                None
            }
        }
    }
}

#[async_trait]
impl ProviderSpec for Microsoft {
    /// The object ID, since `sub` differs between applications.
    const SUBJECT: &'static str = "/oid";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn authorize(&self, data: &ProviderAuthUrlInput) -> Result<Url> {
        if self.core.client_id().is_empty() {
            logger().error(
                "Client Id is required for Microsoft Entra ID. Make sure to provide it in the options.",
                &[],
            );
            return Err(config_error("CLIENT_ID_AND_SECRET_REQUIRED"));
        }
        create_authorization_url(&self.core.authorization_params(data))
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
        params.extra_params = Some(IndexMap::from([(
            "scope".into(),
            self.core.scopes(None).join(" "),
        )]));
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let email = text(profile, "email");
        let is_listed = |claim: &str| {
            let listed = profile[claim].as_array();
            email.as_deref().is_some_and(|email| {
                !email.is_empty()
                    && listed.is_some_and(|list| list.iter().any(|item| item == email))
            })
        };
        // The claim is optional and has to be enabled for the application.
        let email_verified = match profile.get("email_verified") {
            Some(_) => flag(profile, "email_verified"),
            None => is_listed("verified_primary_email") || is_listed("verified_secondary_email"),
        };
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            image: text(profile, "picture"),
            email_verified,
            email,
        }))
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let Some(id_token) = &input.tokens.id_token else {
            return Ok(None);
        };
        let mut profile = decode_id_token(id_token)?;
        if profile["oid"]
            .as_str()
            .is_none_or(|oid| oid.trim().is_empty())
        {
            logger().error(
                "Microsoft Entra ID token did not include a valid oid claim; unable to resolve a stable account identifier.",
                &[],
            );
            return Ok(None);
        }
        if let Some(size) = self.profile_photo_size
            && let Some(access_token) = non_empty(input.tokens.access_token.as_deref())
            && let Some(photo) = self.photo(size, access_token).await
        {
            profile["picture"] = photo.into();
        }
        self.mapped(profile).await
    }
}

social_provider!(Microsoft);
