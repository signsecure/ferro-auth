//! RFC 7523 `private_key_jwt` client assertion JWT signing and getter factory.
//!
//! Ported from `packages/core/src/oauth2/client-assertion.ts`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::OAuth2Error;
use crate::jws::{Jwk, JwtHeader, SigningKeyMaterial, sign_jws};
use crate::oauth_provider::BoxFuture;

/// Asymmetric signing algorithms compatible with `private_key_jwt` (RFC 7523).
/// (`ES512` will be added once `p521` is linked in the workspace.)
pub const PRIVATE_KEY_JWT_SIGNING_ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// RFC 7523 `client_assertion_type` value for JWT bearer client assertions.
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Grant types supported by token-endpoint client assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAssertionGrantType {
    AuthorizationCode,
    RefreshToken,
    ClientCredentials,
}

impl ClientAssertionGrantType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
            Self::ClientCredentials => "client_credentials",
        }
    }
}

/// Context passed to a [`ClientAssertionGetter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAssertionContext {
    pub client_id: String,
    pub token_endpoint: String,
    pub grant_type: ClientAssertionGrantType,
}

/// Async callback producing a signed RFC 7523 `client_assertion` JWT.
pub type ClientAssertionGetter = Arc<
    dyn Fn(ClientAssertionContext) -> BoxFuture<'static, Result<String, OAuth2Error>> + Send + Sync,
>;

/// Options for [`create_private_key_jwt_client_assertion_getter`].
#[derive(Clone, Default)]
pub struct PrivateKeyJwtClientAssertionGetterOptions {
    pub private_key_jwk: Option<Jwk>,
    pub private_key_pem: Option<String>,
    pub kid: Option<String>,
    /// Asymmetric signing algorithm (defaults to JWK `alg` or `"RS256"`).
    /// Symmetric algorithms (`HS*`) and `"none"` are rejected.
    pub algorithm: Option<String>,
    /// Assertion lifetime in seconds (defaults to `120`).
    pub expires_in: Option<i64>,
}

impl fmt::Debug for PrivateKeyJwtClientAssertionGetterOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyJwtClientAssertionGetterOptions")
            .field("private_key_jwk", &self.private_key_jwk)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Parameters for [`sign_private_key_jwt_client_assertion`].
#[derive(Clone)]
pub struct SignPrivateKeyJwtParams {
    pub client_id: String,
    pub token_endpoint: String,
    pub private_key_jwk: Option<Jwk>,
    pub private_key_pem: Option<String>,
    pub kid: Option<String>,
    pub algorithm: Option<String>,
    pub expires_in: Option<i64>,
}

impl fmt::Debug for SignPrivateKeyJwtParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignPrivateKeyJwtParams")
            .field("client_id", &self.client_id)
            .field("token_endpoint", &self.token_endpoint)
            .field("private_key_jwk", &self.private_key_jwk)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

fn assert_supported_private_key_jwt_algorithm(candidate: &str) -> Result<(), OAuth2Error> {
    if !PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.contains(&candidate) {
        return Err(OAuth2Error::InvalidConfig(format!(
            "Unsupported private_key_jwt signing algorithm: {candidate}. Use one of {}.",
            PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.join(", ")
        )));
    }
    Ok(())
}

fn resolve_valid_private_key_jwt_options(
    private_key_jwk: Option<&Jwk>,
    private_key_pem: Option<&str>,
    algorithm: Option<&str>,
) -> Result<String, OAuth2Error> {
    if private_key_jwk.is_none() && private_key_pem.is_none() {
        return Err(OAuth2Error::InvalidConfig(
            "private_key_jwt requires either privateKeyJwk or privateKeyPem".to_string(),
        ));
    }
    if let Some(alg) = algorithm {
        assert_supported_private_key_jwt_algorithm(alg)?;
    }
    let jwk_alg = private_key_jwk.and_then(|j| j.alg.as_deref());
    if let Some(j_alg) = jwk_alg {
        assert_supported_private_key_jwt_algorithm(j_alg)?;
    }
    if let (Some(alg), Some(j_alg)) = (algorithm, jwk_alg)
        && alg != j_alg
    {
        return Err(OAuth2Error::InvalidConfig(format!(
            "JWK alg \"{j_alg}\" does not match configured algorithm \"{alg}\". Remove the JWK alg field, or pass an algorithm that matches the JWK."
        )));
    }
    Ok(algorithm.or(jwk_alg).unwrap_or("RS256").to_string())
}

/// Signs an RFC 7523 client assertion JWT for `private_key_jwt` authentication.
///
/// Claims: `iss=client_id`, `sub=client_id`, `aud=token_endpoint`, `iat=now`,
/// `exp=now + expires_in (default 120s)`, `jti=UUIDv4`.
pub fn sign_private_key_jwt_client_assertion(
    params: &SignPrivateKeyJwtParams,
) -> Result<String, OAuth2Error> {
    let resolved_alg = resolve_valid_private_key_jwt_options(
        params.private_key_jwk.as_ref(),
        params.private_key_pem.as_deref(),
        params.algorithm.as_deref(),
    )?;

    let resolved_kid = params
        .kid
        .clone()
        .or_else(|| params.private_key_jwk.as_ref().and_then(|j| j.kid.clone()));

    let now = Utc::now().timestamp();
    let expires_in = params.expires_in.unwrap_or(120);
    let exp = now.checked_add(expires_in).ok_or_else(|| {
        OAuth2Error::InvalidConfig("client assertion expires_in causes timestamp overflow".into())
    })?;
    let jti = Uuid::new_v4().to_string();

    let header = JwtHeader {
        alg: Some(resolved_alg),
        typ: Some("JWT".to_string()),
        kid: resolved_kid,
        ..Default::default()
    };

    let mut payload = Map::new();
    payload.insert("iss".to_string(), Value::String(params.client_id.clone()));
    payload.insert("sub".to_string(), Value::String(params.client_id.clone()));
    payload.insert(
        "aud".to_string(),
        Value::String(params.token_endpoint.clone()),
    );
    payload.insert("iat".to_string(), Value::Number(now.into()));
    payload.insert("exp".to_string(), Value::Number(exp.into()));
    payload.insert("jti".to_string(), Value::String(jti));

    let key = if let Some(ref jwk) = params.private_key_jwk {
        SigningKeyMaterial::Jwk(jwk)
    } else if let Some(ref pem) = params.private_key_pem {
        SigningKeyMaterial::Pkcs8Pem(pem)
    } else {
        return Err(OAuth2Error::InvalidConfig(
            "private_key_jwt requires either privateKeyJwk or privateKeyPem".to_string(),
        ));
    };

    sign_jws(&header, &payload, key)
}

/// Creates a [`ClientAssertionGetter`] for `private_key_jwt` authentication, validating
/// options eagerly at construction time.
pub fn create_private_key_jwt_client_assertion_getter(
    options: PrivateKeyJwtClientAssertionGetterOptions,
) -> Result<ClientAssertionGetter, OAuth2Error> {
    resolve_valid_private_key_jwt_options(
        options.private_key_jwk.as_ref(),
        options.private_key_pem.as_deref(),
        options.algorithm.as_deref(),
    )?;

    let opts = Arc::new(options);
    Ok(Arc::new(move |ctx: ClientAssertionContext| {
        let opts = Arc::clone(&opts);
        Box::pin(async move {
            sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
                client_id: ctx.client_id,
                token_endpoint: ctx.token_endpoint,
                private_key_jwk: opts.private_key_jwk.clone(),
                private_key_pem: opts.private_key_pem.clone(),
                kid: opts.kid.clone(),
                algorithm: opts.algorithm.clone(),
                expires_in: opts.expires_in,
            })
        })
    }))
}

/// Resolves a [`ClientAssertionGetter`] into `client_assertion` + `client_assertion_type` params.
pub async fn resolve_client_assertion_params(
    get_client_assertion: &ClientAssertionGetter,
    context: ClientAssertionContext,
) -> Result<HashMap<String, String>, OAuth2Error> {
    let assertion = get_client_assertion(context).await?;
    let mut map = HashMap::new();
    map.insert("client_assertion".to_string(), assertion);
    map.insert(
        "client_assertion_type".to_string(),
        CLIENT_ASSERTION_TYPE.to_string(),
    );
    Ok(map)
}
