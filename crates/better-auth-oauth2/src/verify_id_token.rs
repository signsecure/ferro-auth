//! OIDC ID token verification (`verify_id_token`, `supports_id_token_sign_in`,
//! `verify_provider_id_token`).
//!
//! Ported from `packages/core/src/oauth2/verify-id-token.ts`.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{JoseError, OAuth2Error};
use crate::jws::{
    JwtVerifyOptions, MaxTokenAge, VerifiedJwt, decode_protected_header, verify_jws_with_jwks,
};
use crate::oauth_provider::{
    IdTokenJwksConfig, JwksResolver, NonceComparison, OAuthIdTokenConfig, ProviderOptions,
};
use crate::verify::{JwksSource, VerifyJwsTokenOptions, global_jwks_cache, verify_jws_token};

/// Clock skew allowed on `exp`, `nbf`, and `iat` (30s, matching openid-client and oauth4webapi).
pub const ID_TOKEN_CLOCK_TOLERANCE_SECONDS: i64 = 30;

/// Claims every OIDC ID token must contain (OpenID Connect Core 1.0 §2).
pub const ID_TOKEN_REQUIRED_CLAIMS: &[&str] = &["iss", "sub", "aud", "exp", "iat"];

/// Builds the [`JwtVerifyOptions`] shared by every ID token verifier.
pub fn get_id_token_verify_options(
    issuer: Option<Vec<String>>,
    audience: Vec<String>,
    algorithms: Option<Vec<String>>,
    max_token_age: Option<MaxTokenAge>,
) -> JwtVerifyOptions {
    JwtVerifyOptions {
        issuer,
        audience: Some(audience),
        algorithms,
        max_token_age,
        required_claims: Some(
            ID_TOKEN_REQUIRED_CLAIMS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        ),
        clock_tolerance: Some(ID_TOKEN_CLOCK_TOLERANCE_SECONDS),
        typ: None,
        current_time_seconds: None,
        ignore_time_claims: false,
    }
}

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn nonce_matches(claim_nonce: Option<&Value>, nonce: &str, comparison: NonceComparison) -> bool {
    let Some(claim_str) = claim_nonce.and_then(Value::as_str) else {
        return false;
    };
    if claim_str == nonce {
        return true;
    }
    if comparison == NonceComparison::ExactOrSha256 {
        return claim_str == sha256_hex(nonce);
    }
    false
}

/// Verifies an ID token's signature, standard claims (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`,
/// `max_token_age`), optional `nonce`, and optional `verify_claims` callback.
pub async fn verify_id_token(
    token: &str,
    config: &IdTokenJwksConfig,
    nonce: Option<&str>,
) -> Result<VerifiedJwt, OAuth2Error> {
    // An empty audience would skip audience checking; fail closed.
    let valid_audiences: Vec<String> = config
        .audience
        .iter()
        .filter(|a| !a.is_empty())
        .cloned()
        .collect();
    if valid_audiences.is_empty() {
        return Err(OAuth2Error::InvalidConfig(
            "ID token audience is not configured".to_string(),
        ));
    }

    let verify_opts = get_id_token_verify_options(
        config.issuer.clone(),
        valid_audiences,
        config.algorithms.clone(),
        config.max_token_age.clone(),
    );

    let verified = match &config.jwks {
        JwksResolver::Local(jwks) => verify_jws_with_jwks(token, jwks, &verify_opts)?,
        JwksResolver::RemoteUrl(url) => {
            verify_jws_token(
                token,
                VerifyJwsTokenOptions {
                    jwks_source: JwksSource::Url(url.clone()),
                    jwks_cache_key: None,
                    verify_options: verify_opts,
                    allow_stale_jwks: false,
                    cache: global_jwks_cache(),
                },
            )
            .await?
        }
        JwksResolver::Custom(resolver) => {
            let header = decode_protected_header(token)?;
            let jwks = resolver(&header).await?;
            verify_jws_with_jwks(token, &jwks, &verify_opts)?
        }
    };

    if let Some(expected_nonce) = nonce
        && !expected_nonce.is_empty()
        && !nonce_matches(
            verified.payload.get("nonce"),
            expected_nonce,
            config.nonce_comparison,
        )
    {
        return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
            claim: "nonce".to_string(),
            message: "ID token nonce does not match".to_string(),
        }));
    }

    if let Some(ref verify_claims) = config.verify_claims
        && !verify_claims(&verified.payload)
    {
        return Err(OAuth2Error::Jose(JoseError::JwtClaimValidationFailed {
            claim: "claims".to_string(),
            message: "ID token claims were rejected".to_string(),
        }));
    }

    Ok(verified)
}

/// Minimal provider view consumed by [`supports_id_token_sign_in`] and [`verify_provider_id_token`].
#[derive(Clone, Default)]
pub struct ProviderIdTokenDescriptor {
    pub id: String,
    pub id_token: Option<OAuthIdTokenConfig>,
    pub options: ProviderOptions,
}

/// Returns whether a provider can verify a client-submitted `id_token`.
pub fn supports_id_token_sign_in(provider: &ProviderIdTokenDescriptor) -> bool {
    if provider.options.disable_id_token_sign_in {
        return false;
    }
    provider.id_token.is_some() || provider.options.verify_id_token.is_some()
}

/// Verifies a client-submitted `id_token` against a provider's configuration.
///
/// Always fail-closed: returns `false` on any error, missing config, or disabled flag.
pub async fn verify_provider_id_token(
    provider: &ProviderIdTokenDescriptor,
    token: &str,
    nonce: Option<&str>,
) -> bool {
    if provider.options.disable_id_token_sign_in {
        return false;
    }

    if let Some(ref override_fn) = provider.options.verify_id_token {
        return override_fn(token, nonce).await.unwrap_or(false);
    }

    let Some(ref config) = provider.id_token else {
        return false;
    };

    match config {
        OAuthIdTokenConfig::CustomVerify(verify_fn) => {
            verify_fn(token, nonce).await.unwrap_or(false)
        }
        OAuthIdTokenConfig::Jwks(jwks_cfg) => {
            if token.split('.').count() != 3 {
                return jwks_cfg.allow_opaque_token;
            }
            verify_id_token(token, jwks_cfg, nonce).await.is_ok()
        }
    }
}
