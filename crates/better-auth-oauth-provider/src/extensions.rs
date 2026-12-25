//! Contributions of other plugins: grants, client authentication, metadata,
//! claims, and client discoveries.

use std::collections::HashSet;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::env::logger;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::AuthContext;
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use url::Url;

use crate::metadata::is_reserved_member;
use crate::oauth::OAuthProviderPlugin;
use crate::types::oauth::{AUTHORIZATION_CODE, CLIENT_CREDENTIALS, REFRESH_TOKEN};
use crate::types::{
    Claims, ClientDiscovery, MetadataType, OAuthClaimExtensionInput,
    OAuthClientAuthenticationStrategy, OAuthExtensionGrantHandler, OAuthMetadataExtensionInput,
    OAuthOptions, OAuthProviderExtension, OAuthUserInfoExtensionInput, Provider,
};
use crate::utils::unique;

const DEFAULT_GRANT_TYPES: [&str; 3] = [AUTHORIZATION_CODE, CLIENT_CREDENTIALS, REFRESH_TOKEN];
const CONFIDENTIAL_AUTH_METHODS: [&str; 3] = [
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
];

fn assert_non_empty(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(Error::msg(format!(
            "OAuth Provider extension {name} cannot be empty"
        )));
    }
    Ok(())
}

fn assert_absolute_uri(name: &str, value: &str) -> Result<()> {
    assert_non_empty(name, value)?;
    Url::parse(value).map(|_| ()).map_err(|_| {
        Error::msg(format!(
            "OAuth Provider extension {name} must be an absolute URI: {value}"
        ))
    })
}

fn assertion_types<'a>(
    method: &'a String,
    strategy: &'a OAuthClientAuthenticationStrategy,
) -> &'a [String] {
    strategy
        .assertion_types
        .as_deref()
        .unwrap_or(std::slice::from_ref(method))
}

fn validate_extension(extension: &OAuthProviderExtension) -> Result<()> {
    for grant_type in extension.grants.keys() {
        assert_absolute_uri("grant type", grant_type)?;
    }
    for (method, strategy) in &extension.client_authentication {
        assert_non_empty("token_endpoint_auth_method", method)?;
        if method == "none" || CONFIDENTIAL_AUTH_METHODS.contains(&method.as_str()) {
            return Err(Error::msg(format!(
                "OAuth Provider extension token_endpoint_auth_method is reserved: {method}"
            )));
        }
        let assertion_types = assertion_types(method, strategy);
        if assertion_types.is_empty() {
            return Err(Error::msg(format!(
                "OAuth Provider extension client_assertion_type list cannot be empty for {method}"
            )));
        }
        for assertion_type in assertion_types {
            assert_absolute_uri("client_assertion_type", assertion_type)?;
            if assertion_type == CLIENT_ASSERTION_TYPE {
                return Err(Error::msg(format!(
                    "OAuth Provider extension client_assertion_type is reserved: {assertion_type}"
                )));
            }
        }
    }
    for discovery in &extension.client_discovery {
        assert_non_empty("client discovery id", discovery.id())?;
    }
    Ok(())
}

fn assert_disjoint<'a>(label: &str, values: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen = HashSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(Error::msg(format!(
                "OAuth Provider extensions register {label} \"{value}\" more than once. Extension contributions must be disjoint."
            )));
        }
    }
    Ok(())
}

/// Checks that every extension is valid and that no two contribute the same
/// name.
pub(crate) fn validate_oauth_provider_extensions(
    extensions: &[Arc<OAuthProviderExtension>],
) -> Result<()> {
    for extension in extensions {
        validate_extension(extension)?;
    }
    let methods = || extensions.iter().flat_map(|e| &e.client_authentication);
    assert_disjoint(
        "grant type",
        extensions
            .iter()
            .flat_map(|e| e.grants.keys().map(String::as_str)),
    )?;
    assert_disjoint(
        "token_endpoint_auth_method",
        methods().map(|(method, _)| method.as_str()),
    )?;
    assert_disjoint(
        "client_assertion_type",
        methods()
            .flat_map(|(method, strategy)| assertion_types(method, strategy))
            .map(String::as_str),
    )?;
    assert_disjoint(
        "client discovery id",
        extensions
            .iter()
            .flat_map(|e| e.client_discovery.iter().map(|discovery| discovery.id())),
    )
}

/// Checks the advertised token endpoint authentication methods for an empty
/// list and duplicates.
pub(crate) fn validate_advertised_auth_methods_shape(opts: &OAuthOptions) -> Result<()> {
    const NAME: &str = "advertisedMetadata.token_endpoint_auth_methods_supported";
    let Some(methods) = advertised_auth_methods(opts) else {
        return Ok(());
    };
    if methods.is_empty() {
        return Err(Error::msg(format!(
            "{NAME} cannot be empty. Omit it to use the derived list."
        )));
    }
    let mut seen = HashSet::new();
    match methods.iter().find(|method| !seen.insert(*method)) {
        Some(method) => Err(Error::msg(format!("{NAME} lists {method} more than once"))),
        None => Ok(()),
    }
}

fn advertised_auth_methods(opts: &OAuthOptions) -> Option<&[String]> {
    opts.advertised_metadata
        .as_ref()?
        .token_endpoint_auth_methods_supported
        .as_deref()
}

/// Checks that every advertised authentication method is supported. Plugins
/// must have registered their extensions by now.
pub(crate) fn assert_advertised_auth_methods_supported(provider: &Provider) -> Result<()> {
    let supported = get_supported_auth_methods(provider, true);
    let unknown = advertised_auth_methods(provider)
        .unwrap_or_default()
        .iter()
        .find(|method| !supported.contains(method));
    match unknown {
        Some(method) => Err(Error::msg(format!(
            "advertisedMetadata.token_endpoint_auth_methods_supported {method} is not a supported token endpoint auth method"
        ))),
        None => Ok(()),
    }
}

pub(crate) fn get_client_discoveries(provider: &Provider) -> Vec<Arc<dyn ClientDiscovery>> {
    provider
        .extensions()
        .iter()
        .flat_map(|extension| extension.client_discovery.clone())
        .collect()
}

/// Finds the discovery that manages a client.
pub(crate) fn find_client_discovery(
    provider: &Provider,
    id: Option<&str>,
) -> Option<Arc<dyn ClientDiscovery>> {
    let id = id?;
    get_client_discoveries(provider)
        .into_iter()
        .find(|discovery| discovery.id() == id)
}

/// Adds an extension to the installed OAuth provider plugin.
///
/// Adding the same extension again has no effect. Fails when the plugin is not
/// installed or when the extension conflicts with another one.
pub fn extend_oauth_provider(
    ctx: &AuthContext,
    extension: Arc<OAuthProviderExtension>,
) -> Result<()> {
    let plugin = ctx
        .get_plugin_as::<OAuthProviderPlugin>()
        .ok_or_else(|| Error::msg("extendOAuthProvider requires the oauth-provider plugin."))?;
    extend_provider(plugin.provider(), extension)
}

pub(crate) fn extend_provider(
    provider: &Provider,
    extension: Arc<OAuthProviderExtension>,
) -> Result<()> {
    provider.update_extensions(|existing| {
        if existing.iter().any(|e| Arc::ptr_eq(e, &extension)) {
            return Ok(());
        }
        let mut extensions = existing.clone();
        extensions.push(extension);
        validate_oauth_provider_extensions(&extensions)?;
        *existing = extensions;
        Ok(())
    })
}

pub(crate) fn get_supported_grant_types(provider: &Provider) -> Vec<String> {
    let mut grants = match &provider.grant_types {
        Some(grants) => grants.clone(),
        None => DEFAULT_GRANT_TYPES.map(str::to_owned).to_vec(),
    };
    for extension in provider.extensions() {
        grants.extend(extension.grants.keys().cloned());
    }
    unique(grants)
}

pub(crate) fn get_extension_grant_handler(
    provider: &Provider,
    grant_type: &str,
) -> Option<OAuthExtensionGrantHandler> {
    provider
        .extensions()
        .iter()
        .find_map(|extension| extension.grants.get(grant_type).cloned())
}

fn extension_auth_methods(provider: &Provider) -> Vec<String> {
    provider
        .extensions()
        .iter()
        .flat_map(|extension| extension.client_authentication.keys().cloned())
        .collect()
}

pub(crate) fn get_supported_auth_methods(provider: &Provider, include_none: bool) -> Vec<String> {
    let built_in = include_none
        .then_some("none")
        .into_iter()
        .chain(CONFIDENTIAL_AUTH_METHODS)
        .map(str::to_owned);
    unique(built_in.chain(extension_auth_methods(provider)))
}

pub(crate) fn is_extension_token_endpoint_auth_method(
    provider: &Provider,
    method: Option<&str>,
) -> bool {
    method.is_some_and(|method| {
        extension_auth_methods(provider)
            .iter()
            .any(|known| known == method)
    })
}

pub(crate) fn get_extension_client_authentication_strategy(
    provider: &Provider,
    assertion_type: &str,
) -> Option<(String, OAuthClientAuthenticationStrategy)> {
    if assertion_type == CLIENT_ASSERTION_TYPE {
        return None;
    }
    for extension in provider.extensions() {
        for (method, strategy) in &extension.client_authentication {
            if assertion_types(method, strategy)
                .iter()
                .any(|known| known == assertion_type)
            {
                return Some((method.clone(), strategy.clone()));
            }
        }
    }
    None
}

/// Adds the metadata of every extension to a discovery document. Members of
/// the document and earlier contributions win.
pub(crate) fn apply_metadata_extensions(
    ctx: &AuthEndpointContext,
    provider: &Provider,
    kind: MetadataType,
    document: Claims,
) -> Claims {
    let mut next = document.clone();
    for extension in provider.extensions() {
        let Some(metadata) = &extension.metadata else {
            continue;
        };
        let contribution = metadata(&OAuthMetadataExtensionInput {
            ctx,
            opts: provider,
            kind,
            document: &document,
        });
        for (key, value) in contribution {
            if document.contains_key(&key) {
                continue;
            }
            if is_reserved_member(&key) {
                ctx.context.logger.warn(
                    &format!(
                        "oauth-provider: an extension contributed the discovery metadata key \"{key}\" to {}, which only the provider sets; ignoring it.",
                        kind.as_str()
                    ),
                    &[],
                );
            } else if !next.contains_key(&key) {
                next.insert(key, value);
            } else {
                ctx.context.logger.warn(
                    &format!(
                        "oauth-provider: two extensions contributed the discovery metadata key \"{key}\" to {}; keeping the first-registered value.",
                        kind.as_str()
                    ),
                    &[],
                );
            }
        }
    }
    next
}

fn merge_claims(claims: &mut Claims, contribution: Claims) {
    for (key, value) in contribution {
        if claims.contains_key(&key) {
            logger().warn(
                &format!(
                    "oauth-provider: two extensions contributed the claim \"{key}\"; keeping the first-registered value."
                ),
                &[],
            );
        } else {
            claims.insert(key, value);
        }
    }
}

pub(crate) async fn collect_extension_access_token_claims(
    provider: &Provider,
    input: &OAuthClaimExtensionInput,
) -> Result<Claims> {
    let mut claims = Claims::new();
    for extension in provider.extensions() {
        if let Some(resolve) = &extension.claims.access_token {
            merge_claims(&mut claims, resolve(input.clone()).await?);
        }
    }
    Ok(claims)
}

pub(crate) async fn collect_extension_id_token_claims(
    provider: &Provider,
    input: &OAuthClaimExtensionInput,
) -> Result<Claims> {
    let mut claims = Claims::new();
    for extension in provider.extensions() {
        if let Some(resolve) = &extension.claims.id_token {
            merge_claims(&mut claims, resolve(input.clone()).await?);
        }
    }
    Ok(claims)
}

pub(crate) async fn collect_extension_user_info_claims(
    provider: &Provider,
    input: &OAuthUserInfoExtensionInput,
) -> Result<Claims> {
    let mut claims = Claims::new();
    for extension in provider.extensions() {
        if let Some(resolve) = &extension.claims.user_info {
            merge_claims(&mut claims, resolve(input.clone()).await?);
        }
    }
    Ok(claims)
}

pub(crate) fn has_user_info_claim_extension(provider: &Provider) -> bool {
    provider
        .extensions()
        .iter()
        .any(|extension| extension.claims.user_info.is_some())
}
