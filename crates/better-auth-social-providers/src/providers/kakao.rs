//! Kakao.

use async_trait::async_trait;
use better_auth_oauth2::{
    IdTokenJwksConfig, JwksResolver, NonceComparison, OAuth2UserInfo, OAuthIdTokenConfig,
};
use serde_json::{Map, Value, json};

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, SocialUserInfo, decode_id_token,
    endpoint, first_text, id_token_input, non_empty, provider_options, social_provider, text,
    truthy,
};

provider_options! {
    /// Options of [`Kakao`].
    pub struct KakaoOptions {}
}

/// Kakao.
#[derive(Clone)]
pub struct Kakao {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
}

impl Kakao {
    /// Creates the provider.
    pub fn new(options: KakaoOptions) -> Self {
        let core = ProviderCore::new(
            ("kakao", "Kakao"),
            options.provider,
            options.endpoints,
            ProviderEndpoints {
                jwks: Some("https://kauth.kakao.com/.well-known/jwks.json".into()),
                ..ProviderEndpoints::defaults(
                    "https://kauth.kakao.com/oauth/authorize",
                    "https://kauth.kakao.com/oauth/token",
                    "https://kapi.kakao.com/v2/user/me",
                )
            },
            Flow {
                scopes: &["account_email", "profile_image", "profile_nickname"],
                pkce: true,
                login_hint: true,
                ..Default::default()
            },
        );
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::RemoteUrl(endpoint(&core.endpoints.jwks).into()),
            issuer: Some(vec!["https://kauth.kakao.com".into()]),
            audience: core.audience(),
            algorithms: Some(vec!["RS256".into()]),
            max_token_age: None,
            nonce_comparison: NonceComparison::Exact,
            allow_opaque_token: false,
            verify_claims: None,
        });
        Self { core, id_token }
    }
}

/// Shapes the claims of an ID token like the response of the user info
/// endpoint, so that both flows lead to the same account.
fn profile_from_claims(claims: &Value) -> Value {
    let pick = |pairs: [(&str, &str); 2]| -> Map<String, Value> {
        let pairs = pairs.into_iter();
        pairs
            .filter_map(|(key, claim)| Some((key.to_owned(), claims.get(claim)?.clone())))
            .collect()
    };
    let subject = claims["sub"]
        .as_str()
        .and_then(|sub| sub.parse::<u64>().ok());
    let mut account = Map::new();
    if let Some(email) = claims.get("email") {
        account.insert("email".into(), email.clone());
    }
    let profile = pick([("nickname", "nickname"), ("thumbnail_image_url", "picture")]);
    account.insert("profile".into(), profile.into());
    json!({ "id": subject, "kakao_account": account })
}

#[async_trait]
impl ProviderSpec for Kakao {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let account = &profile["kakao_account"];
        let shown = &account["profile"];
        let nickname = text(shown, "nickname").filter(|name| !name.is_empty());
        let image = |key| text(shown, key).filter(|url| non_empty(Some(url)).is_some());
        Ok(Some(OAuth2UserInfo {
            name: nickname.or_else(|| first_text(account, &["name"])),
            email: text(account, "email"),
            image: image("profile_image_url").or_else(|| image("thumbnail_image_url")),
            // ID tokens hold neither claim, so their email is not verified.
            email_verified: truthy(account.get("is_email_valid"))
                && truthy(account.get("is_email_verified")),
        }))
    }

    async fn user_info_from_id_token(&self, id_token: &str) -> Result<Option<SocialUserInfo>> {
        if self.core.options.get_user_info.is_some() {
            return self.user_info(&id_token_input(id_token)).await;
        }
        let claims = decode_id_token(id_token)?;
        self.mapped(profile_from_claims(&claims)).await
    }
}

social_provider!(Kakao);
