//! Helpers for resource servers.

use std::sync::Arc;

use better_auth::BetterAuth;
use better_auth_core::error::{ApiError, BetterAuthError, Error, Result};
use better_auth_core::types::AuthContext;
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, DPOP_SIGNING_ALGORITHMS, DpopRequestOptions, ResourceRequestInput,
    ScopeMatcherFn, VerifyAccessTokenOptions, VerifyAccessTokenRemote,
    VerifyAccessTokenRequestOptions, verify_access_token_request, verify_bearer_token,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::oauth::OAuthProviderPlugin;
use crate::resource_challenge::{ResourceServerChallengeOptions, create_resource_server_challenge};
use crate::types::Claims;
use crate::utils::jwks::{find_jwt_plugin, local_jwks_source};
use crate::utils::unique;

/// How a resource server verifies access tokens.
#[derive(Clone)]
pub struct ResourceVerifyOptions {
    /// Checks of the claims. An empty issuer or audience defaults to the one
    /// of the auth instance.
    pub verify_options: AccessTokenJwtVerifyOptions,
    /// The scopes a token needs.
    pub required_scopes: Option<Vec<String>>,
    /// Decides whether the scopes of a token satisfy a required one.
    pub is_scope_satisfied: Option<ScopeMatcherFn>,
    /// Where the authorization server publishes its keys.
    pub jwks_url: Option<String>,
    /// Asks the authorization server about tokens. An empty introspection URL
    /// defaults to the one of the auth instance.
    pub remote_verify: Option<VerifyAccessTokenRemote>,
    /// Metadata URLs of resources that are not URLs.
    pub resource_metadata_mappings: Option<IndexMap<String, String>>,
    /// Checks of DPoP proofs. Only used for whole requests.
    pub dpop: Option<DpopRequestOptions>,
}

impl Default for ResourceVerifyOptions {
    fn default() -> Self {
        Self {
            verify_options: AccessTokenJwtVerifyOptions::new(vec![], vec![]),
            required_scopes: None,
            is_scope_satisfied: None,
            jwks_url: None,
            remote_verify: None,
            resource_metadata_mappings: None,
            dpop: None,
        }
    }
}

/// Verifies access tokens and describes a protected resource (RFC 9728).
#[derive(Clone, Default)]
pub struct OAuthProviderResourceClient {
    auth: Option<BetterAuth>,
}

/// Creates the resource server helpers. Defaults come from `auth` if given.
pub fn oauth_provider_resource_client(auth: Option<BetterAuth>) -> OAuthProviderResourceClient {
    OAuthProviderResourceClient { auth }
}

struct Server {
    context: Option<Arc<AuthContext>>,
    provider: Option<Arc<OAuthProviderPlugin>>,
    jwt: Option<Arc<JwtPlugin>>,
}

impl Server {
    fn base_url(&self) -> Option<&str> {
        let url = self.context.as_ref()?.base_url.as_str();
        (!url.is_empty()).then_some(url)
    }

    fn issuer(&self) -> Option<&str> {
        let configured = self.jwt.as_ref().and_then(|jwt| jwt.issuer.as_deref());
        configured.or_else(|| self.base_url())
    }
}

impl OAuthProviderResourceClient {
    async fn server(&self) -> Result<Server> {
        let Some(auth) = &self.auth else {
            return Ok(Server {
                context: None,
                provider: None,
                jwt: None,
            });
        };
        let context = auth.context().await?;
        let provider = context.get_plugin_as::<OAuthProviderPlugin>();
        let uses_jwt = provider
            .as_ref()
            .is_none_or(|plugin| !plugin.provider().disable_jwt_plugin);
        let jwt = uses_jwt.then(|| find_jwt_plugin(&context)).flatten();
        Ok(Server {
            context: Some(context),
            provider,
            jwt,
        })
    }

    async fn resolve(&self, opts: ResourceVerifyOptions) -> Result<VerifyAccessTokenOptions> {
        let server = self.server().await?;
        let mut verify_options = opts.verify_options;
        if verify_options.audience.is_empty() {
            let audience = server
                .base_url()
                .ok_or_else(|| Error::msg("please define opts.verifyOptions.audience"))?;
            verify_options.audience = vec![audience.to_owned()];
        }
        if verify_options.issuer.is_empty() {
            let issuer = server
                .issuer()
                .ok_or_else(|| Error::msg("please define opts.verifyOptions.issuer"))?;
            verify_options.issuer = vec![issuer.to_owned()];
        }
        let local = match (&server.context, &server.jwt, &opts.jwks_url) {
            (Some(context), Some(_), None) => local_jwks_source(context, None),
            _ => None,
        };
        let (jwks_fetch, jwks_cache_key) = match local {
            Some((fetch, cache_key)) => (Some(fetch), cache_key),
            None => (None, None),
        };
        let jwks_url = opts
            .jwks_url
            .or_else(|| server.jwt.as_ref()?.remote_url.clone())
            .or_else(|| {
                let path = server.jwt.as_ref().map_or("/jwks", |jwt| &jwt.jwks_path);
                Some(format!("{}{path}", server.base_url()?))
            });
        let remote_verify = opts.remote_verify.and_then(|mut remote| {
            if remote.introspect_url.is_empty() {
                remote.introspect_url = format!("{}/oauth2/introspect", server.base_url()?);
            }
            Some(remote)
        });
        Ok(VerifyAccessTokenOptions {
            verify_options,
            required_scopes: opts.required_scopes,
            is_scope_satisfied: opts.is_scope_satisfied,
            jwks_url,
            jwks_fetch,
            jwks_cache_key,
            remote_verify,
            cache: None,
        })
    }

    /// Verifies a bearer token. Tokens that are bound to a key are refused.
    ///
    /// # Errors
    ///
    /// Fails with an error that carries the challenge for the client when the
    /// token is missing or not acceptable, and with another error when the
    /// options are incomplete.
    pub async fn verify_bearer_token(
        &self,
        token: Option<&str>,
        opts: ResourceVerifyOptions,
    ) -> Result<Claims> {
        let mappings = opts.resource_metadata_mappings.clone();
        let options = self.resolve(opts).await?;
        let result = match token.filter(|token| !token.is_empty()) {
            Some(token) => verify_bearer_token(token, &options)
                .await
                .map_err(Error::other),
            None => {
                let body = json!({ "message": "missing authorization header" });
                Err(ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body)).into())
            }
        };
        result.map_err(|error| {
            let algorithms = unique(DPOP_SIGNING_ALGORITHMS.iter().copied());
            to_challenge(
                error,
                &options.verify_options.audience,
                &ResourceServerChallengeOptions {
                    resource_metadata_mappings: mappings.as_ref(),
                    dpop_signing_algorithms: Some(&algorithms),
                    ..ResourceServerChallengeOptions::default()
                },
            )
        })
    }

    /// Verifies the access token of a request together with its DPoP proof.
    ///
    /// Build the input of an HTTP request with
    /// [`request_to_resource_input`](better_auth_oauth2::request_to_resource_input).
    ///
    /// # Errors
    ///
    /// Fails like [`verify_bearer_token`](Self::verify_bearer_token).
    pub async fn verify_access_token_request(
        &self,
        request: &ResourceRequestInput,
        opts: ResourceVerifyOptions,
    ) -> Result<Claims> {
        let mappings = opts.resource_metadata_mappings.clone();
        let dpop = opts.dpop.clone();
        let algorithms = dpop
            .as_ref()
            .and_then(|dpop| dpop.signing_algorithms.clone())
            .unwrap_or_else(|| unique(DPOP_SIGNING_ALGORITHMS.iter().copied()));
        let options = VerifyAccessTokenRequestOptions {
            base: self.resolve(opts).await?,
            dpop,
        };
        verify_access_token_request(request, &options)
            .await
            .map_err(|error| {
                to_challenge(
                    Error::other(error),
                    &options.base.verify_options.audience,
                    &ResourceServerChallengeOptions {
                        resource_metadata_mappings: mappings.as_ref(),
                        dpop_signing_algorithms: Some(&algorithms),
                        authorization: Some(request.authorization_header.as_deref()),
                        ..ResourceServerChallengeOptions::default()
                    },
                )
            })
    }

    /// The metadata of the protected resource. `overrides` win over what the
    /// auth instance provides.
    ///
    /// `external_scopes` are scopes of other authorization servers.
    ///
    /// # Errors
    ///
    /// Fails when the resource is unknown or a scope is not supported.
    pub async fn get_protected_resource_metadata(
        &self,
        overrides: Claims,
        external_scopes: Option<&[String]>,
    ) -> Result<Claims> {
        let server = self.server().await?;
        let fail = |message: String| Err(BetterAuthError::new(message).into());
        let resource = match overrides.get("resource") {
            Some(Value::String(resource)) if !resource.is_empty() => Some(resource.as_str()),
            // It would replace the default below.
            Some(_) => return fail("resource must be a non-empty string".into()),
            None => server.base_url(),
        };
        let Some(resource) = resource else {
            return Err(Error::msg("missing required resource"));
        };
        let provider = server.provider.as_ref().map(|plugin| plugin.provider());
        let servers = overrides
            .get("authorization_servers")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let scopes = provider.and_then(|provider| provider.scopes.as_ref());
        if scopes.is_some() && external_scopes.is_some() && servers <= 1 {
            return fail(
                "external scopes should not be provided with one authorization server".into(),
            );
        }
        let requested = overrides.get("scopes_supported").and_then(Value::as_array);
        for scope in requested.into_iter().flatten().filter_map(Value::as_str) {
            if scope == "openid" {
                return fail("Only the Auth Server should utilize the openid scope".into());
            }
            let mut valid = scopes
                .into_iter()
                .flatten()
                .chain(external_scopes.unwrap_or_default());
            if !valid.any(|valid| valid == scope) {
                return fail(format!(
                    "Unsupported scope {scope}. If external, please add to \"externalScopes\""
                ));
            }
        }
        let algorithms = provider
            .and_then(|provider| provider.dpop.signing_algorithms.clone())
            .unwrap_or_else(|| unique(DPOP_SIGNING_ALGORITHMS.iter().copied()));
        let mut metadata = Claims::new();
        metadata.insert("resource".into(), resource.into());
        if let Some(issuer) = server.issuer() {
            metadata.insert("authorization_servers".into(), json!([issuer]));
        }
        metadata.insert(
            "dpop_signing_alg_values_supported".into(),
            algorithms.into(),
        );
        metadata.extend(overrides);
        Ok(metadata)
    }
}

/// The challenge for an error, or the error itself when it is not about the
/// token.
fn to_challenge(
    error: Error,
    resources: &[String],
    options: &ResourceServerChallengeOptions<'_>,
) -> Error {
    match create_resource_server_challenge(&error, resources, options) {
        Ok(Some(challenge)) => challenge,
        Ok(None) => error,
        Err(error) => error,
    }
}
