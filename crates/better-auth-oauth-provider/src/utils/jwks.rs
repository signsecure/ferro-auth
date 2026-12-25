//! Verification of the tokens this server signs.

use std::sync::{Arc, Mutex, Weak};

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbAdapter;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthContext, AuthRequest, EndpointResponse, Plugin};
use better_auth_oauth2::{
    JoseError, JwksCacheKey, JwksFetchCallbackError, JwksFetchFn, JwksSource, JwtVerifyOptions,
    OAuth2Error, RawJwks, VerifiedJwt, get_jwks, verify_jws_with_raw_jwks,
};
use better_auth_plugins_auth::jwt::JwtPlugin;

use crate::provider::{is_same_adapter, lock};
use crate::types::{Provider, SharedContext};

pub(crate) fn find_jwt_plugin(ctx: &AuthContext) -> Option<Arc<JwtPlugin>> {
    ctx.get_plugin_as::<JwtPlugin>()
}

pub(crate) fn get_jwt_plugin(ctx: &AuthContext) -> Result<Arc<JwtPlugin>> {
    find_jwt_plugin(ctx).ok_or_else(|| Error::msg("jwt_config"))
}

/// The issuer of signed tokens: the one of the JWT plugin, or the base URL.
pub(crate) fn get_token_issuer(ctx: &AuthContext, provider: &Provider) -> Result<String> {
    let issuer = if provider.disable_jwt_plugin {
        None
    } else {
        get_jwt_plugin(ctx)?.issuer.clone()
    };
    Ok(issuer.unwrap_or_else(|| ctx.base_url.clone()))
}

/// Where to read a key set from, and what to cache it by.
#[derive(Clone)]
pub(crate) struct KeySource {
    pub source: JwksSource,
    pub cache_key: Option<JwksCacheKey>,
}

/// One key per database, so instances that share one share its keys.
fn database_cache_key(adapter: &Arc<dyn DbAdapter>) -> JwksCacheKey {
    static KEYS: Mutex<Vec<(Weak<dyn DbAdapter>, JwksCacheKey)>> = Mutex::new(Vec::new());
    let mut keys = lock(&KEYS);
    keys.retain(|(adapter, _)| adapter.strong_count() > 0);
    if let Some((_, key)) = keys
        .iter()
        .find(|(known, _)| is_same_adapter(known, adapter))
    {
        return *key;
    }
    let key = JwksCacheKey::new();
    keys.push((Arc::downgrade(adapter), key));
    key
}

fn read_jwks_in_process(ctx: Arc<AuthEndpointContext>, plugin: &JwtPlugin) -> KeySource {
    let handler = plugin
        .endpoints()
        .shift_remove("getJwks")
        .map(|e| e.handler);
    let cache_key = plugin
        .get_jwks
        .is_none()
        .then(|| database_cache_key(&ctx.context.adapter));
    let read = move || {
        let request = handler.as_ref().map(|handler| (handler.0)(ctx.clone()));
        let keys = async move {
            let request =
                request.ok_or_else(|| JwksFetchCallbackError::Other("jwt_config".to_owned()))?;
            match request.await {
                Ok(EndpointResponse::Json(jwks)) => Ok(Some(RawJwks(jwks))),
                Ok(EndpointResponse::Response(_)) => Ok(None),
                Err(error) => Err(JwksFetchCallbackError::Other(error.to_string())),
            }
        };
        Box::pin(keys) as futures::future::BoxFuture<'static, _>
    };
    KeySource {
        source: JwksSource::Function(Arc::new(read)),
        cache_key,
    }
}

/// The key set of this server.
pub(crate) fn get_jwks_source(ctx: &SharedContext) -> Result<KeySource> {
    let plugin = get_jwt_plugin(&ctx.context)?;
    Ok(match &plugin.remote_url {
        Some(url) => KeySource {
            source: JwksSource::Url(url.clone()),
            cache_key: None,
        },
        None => read_jwks_in_process(ctx.clone(), &plugin),
    })
}

/// The key set of this server when this process holds it, readable without a
/// request over the network.
pub(crate) fn get_local_jwks_source(ctx: &SharedContext) -> Option<KeySource> {
    let plugin = find_jwt_plugin(&ctx.context)?;
    plugin
        .remote_url
        .is_none()
        .then(|| read_jwks_in_process(ctx.clone(), &plugin))
}

/// Verifies a token against the keys of this server.
pub(crate) async fn verify_own_jwt(
    ctx: &SharedContext,
    token: &str,
    options: &JwtVerifyOptions,
) -> Result<VerifiedJwt> {
    let keys = get_jwks_source(ctx)?;
    let jwks = get_jwks(token, keys.source, keys.cache_key, None)
        .await
        .map_err(Error::other)?;
    verify_jws_with_raw_jwks(token, &jwks, options).map_err(Error::other)
}

/// The cause of a failed verification.
pub(crate) fn as_oauth2_error(error: &Error) -> Option<&OAuth2Error> {
    match error {
        Error::Other(source) => source.downcast_ref(),
        _ => None,
    }
}

/// Whether a token was refused because of its contents, and not because its
/// keys could not be read.
pub(crate) fn is_invalid_jwt_error(error: &Error) -> bool {
    matches!(as_oauth2_error(error), Some(OAuth2Error::Jose(error)) if !error.is_infrastructure_error())
}

/// Whether a token has expired or is not a JWT with valid claims.
pub(crate) fn is_expired_jwt_error(error: &Error) -> bool {
    matches!(
        as_oauth2_error(error),
        Some(OAuth2Error::Jose(JoseError::JwtExpired))
    )
}

/// The key set of an auth instance when its process holds it, readable
/// without a request over the network, and what to cache it by.
///
/// `request` is passed to custom key readers.
pub fn local_jwks_source(
    context: &Arc<AuthContext>,
    request: Option<Arc<AuthRequest>>,
) -> Option<(JwksFetchFn, Option<JwksCacheKey>)> {
    let mut ctx = AuthEndpointContext::new(context.clone());
    if let Some(request) = &request {
        ctx.headers = request.headers().clone();
    }
    ctx.request = request;
    let source = get_local_jwks_source(&Arc::new(ctx))?;
    match source.source {
        JwksSource::Function(read) => Some((read, source.cache_key)),
        JwksSource::Url(_) => None,
    }
}
