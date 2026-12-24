//! Google.

use std::sync::Arc;

use better_auth_core::env::logger;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, IdTokenJwksConfig, Jwk, Jwks, JwksResolver, JwtPayload,
    MaxTokenAge, NonceComparison, OAuth2UserInfo, OAuthIdTokenConfig, ProviderAuthUrlInput,
    VerifyClaimsFn, decode_protected_header, get_id_token_verify_options, verify_jws_with_jwk,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, default_param, endpoint,
    fetch_public_keys, flag, non_empty, provider_options, social_provider, text,
};

const JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
const ID_TOKEN_MAX_AGE: &str = "1h";
const ID_TOKEN_ALGORITHM: &str = "RS256";

fn id_token_issuers() -> Vec<String> {
    vec![
        "https://accounts.google.com".into(),
        "accounts.google.com".into(),
    ]
}

/// How long the access of [`Google`] lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleAccessType {
    /// Issues a refresh token.
    Offline,
    /// Issues access tokens only.
    Online,
}

provider_options! {
    /// Options of [`Google`].
    pub struct GoogleOptions {
        /// Whether to issue a refresh token.
        pub access_type: Option<GoogleAccessType>,
        /// How Google shows the consent page: `page`, `popup`, `touch`, or
        /// `wap`.
        pub display: Option<String>,
        /// The Workspace domain users must belong to, or `*` for any. Sign-ins
        /// whose ID token names another domain, or none, are refused.
        pub hd: Option<String>,
        /// Whether new tokens keep the scopes granted before. Defaults to
        /// `true`.
        pub include_granted_scopes: Option<bool>,
    }
}

/// Google.
#[derive(Clone)]
pub struct Google {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
    access_type: Option<GoogleAccessType>,
    display: Option<String>,
    hd: Option<String>,
    include_granted_scopes: bool,
}

/// Whether the `hd` claim of an ID token satisfies the configured domain.
///
/// The `hd` parameter of the authorization URL is only a hint the user can
/// change, so the claim is what counts.
pub fn is_google_hosted_domain_allowed(configured: Option<&str>, claim: Option<&Value>) -> bool {
    let Some(configured) = non_empty(configured) else {
        return true;
    };
    match non_empty(claim.and_then(Value::as_str)) {
        Some(domain) => configured == "*" || domain == configured,
        None => false,
    }
}

async fn google_public_keys(jwks_url: &str, kid: Option<&str>) -> Result<Vec<Jwk>> {
    let mut keys = fetch_public_keys(jwks_url, kid).await?;
    for key in &mut keys {
        key.alg = Some(ID_TOKEN_ALGORITHM.into());
    }
    Ok(keys)
}

/// Input of [`verify_google_id_token`].
#[derive(Clone, Default)]
pub struct VerifyGoogleIdTokenOptions {
    /// The ID token.
    pub token: String,
    /// The accepted client IDs.
    pub audience: Vec<String>,
    /// The nonce the token must carry.
    pub nonce: Option<String>,
    /// Replaces the URL of Google's keys.
    pub jwks_url: Option<String>,
}

impl std::fmt::Debug for VerifyGoogleIdTokenOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyGoogleIdTokenOptions")
            .field("token", &"[REDACTED]")
            .field("audience", &self.audience)
            .field("nonce", &self.nonce.as_ref().map(|_| "[REDACTED]"))
            .field("jwks_url", &self.jwks_url)
            .finish()
    }
}

/// The claims of a Google ID token, or `None` if it is not valid.
pub async fn verify_google_id_token(options: &VerifyGoogleIdTokenOptions) -> Option<JwtPayload> {
    let header = decode_protected_header(&options.token).ok()?;
    if header.alg.as_deref() != Some(ID_TOKEN_ALGORITHM) {
        return None;
    }
    let jwks_url = options.jwks_url.as_deref().unwrap_or(JWKS_URL);
    let kid = non_empty(header.kid.as_deref());
    let keys = google_public_keys(jwks_url, kid).await.ok()?;
    let checks = get_id_token_verify_options(
        Some(id_token_issuers()),
        options.audience.clone(),
        Some(vec![ID_TOKEN_ALGORITHM.into()]),
        Some(MaxTokenAge::Duration(ID_TOKEN_MAX_AGE.into())),
    );
    let claims = keys
        .iter()
        .find_map(|key| verify_jws_with_jwk(&options.token, key, &checks).ok())?
        .payload;
    let nonce = non_empty(options.nonce.as_deref());
    if nonce.is_some() && claims.get("nonce").and_then(Value::as_str) != nonce {
        return None;
    }
    Some(claims)
}

impl Google {
    /// Creates the provider.
    pub fn new(options: GoogleOptions) -> Self {
        let core = ProviderCore::new(
            ("google", "Google"),
            options.provider,
            options.endpoints,
            ProviderEndpoints {
                authorization: Some("https://accounts.google.com/o/oauth2/v2/auth".into()),
                token: Some("https://oauth2.googleapis.com/token".into()),
                jwks: Some(JWKS_URL.into()),
                ..Default::default()
            },
            Flow {
                scopes: &["email", "profile", "openid"],
                pkce: true,
                login_hint: true,
                prompt: true,
                requires_credentials: true,
                requires_code_verifier: true,
                ..Default::default()
            },
        );
        let hd = options.hd.filter(|hd| !hd.is_empty());
        let verify_claims = hd.clone().map(|hd| -> VerifyClaimsFn {
            Arc::new(move |claims| is_google_hosted_domain_allowed(Some(&hd), claims.get("hd")))
        });
        let jwks = endpoint(&core.endpoints.jwks).to_owned();
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::Custom(Arc::new(move |header| {
                let (jwks, kid) = (jwks.clone(), header.kid.clone());
                Box::pin(async move {
                    let mut keys = google_public_keys(&jwks, kid.as_deref()).await?;
                    keys.truncate(1);
                    Ok(Jwks { keys })
                })
            })),
            issuer: Some(id_token_issuers()),
            audience: core.audience(),
            algorithms: Some(vec![ID_TOKEN_ALGORITHM.into()]),
            max_token_age: Some(MaxTokenAge::Duration(ID_TOKEN_MAX_AGE.into())),
            nonce_comparison: NonceComparison::Exact,
            allow_opaque_token: false,
            verify_claims,
        });
        Self {
            core,
            id_token,
            access_type: options.access_type,
            display: options.display,
            hd,
            include_granted_scopes: options.include_granted_scopes != Some(false),
        }
    }
}

impl ProviderSpec for Google {
    const SUBJECT: &'static str = "/sub";
    const PROFILE_IN_ID_TOKEN: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn customize_authorization(
        &self,
        data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.access_type = self.access_type.map(|access_type| {
            match access_type {
                GoogleAccessType::Offline => "offline",
                GoogleAccessType::Online => "online",
            }
            .to_owned()
        });
        let requested = data.display.clone().filter(|display| !display.is_empty());
        params.display = requested.or_else(|| self.display.clone());
        params.hd = self.hd.clone();
        if self.include_granted_scopes {
            default_param(params, "include_granted_scopes", "true");
        }
        Ok(())
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        if !is_google_hosted_domain_allowed(self.hd.as_deref(), profile.get("hd")) {
            logger().error(
                &format!(
                    "Google sign-in rejected: id token hosted domain (hd) \"{}\" does not satisfy the configured \"hd\" option \"{}\".",
                    text(profile, "hd").as_deref().unwrap_or("<missing>"),
                    self.hd.as_deref().unwrap_or_default(),
                ),
                &[],
            );
            return Ok(None);
        }
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Google);
