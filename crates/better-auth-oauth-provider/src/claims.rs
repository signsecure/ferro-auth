//! The claims of an access token.

use better_auth_core::db::schema::User;
use better_auth_core::env::logger;
use better_auth_core::error::Result;

use crate::extensions::collect_extension_access_token_claims;
use crate::types::{
    Claims, Client, CustomAccessTokenClaimsInput, OAuthClaimExtensionInput, Provider, SharedContext,
};

/// Claims only the authorization server may set.
const RESERVED_ACCESS_TOKEN_CLAIMS: [&str; 12] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "client_id",
    "scope",
    "auth_time",
    "acr",
    "amr",
    "cnf",
];

/// Removes reserved claims and logs their names. `kind` names the token.
pub(crate) fn strip_claims(mut claims: Claims, reserved: &[&str], kind: &str) -> Claims {
    let mut stripped = Vec::new();
    claims.retain(|name, _| {
        let is_reserved = reserved.contains(&name.as_str());
        if is_reserved {
            stripped.push(name.clone());
        }
        !is_reserved
    });
    if !stripped.is_empty() {
        logger().warn(
            &format!(
                "oauth-provider: stripped reserved {kind} claim name(s): {}. The AS owns these claim values.",
                stripped.join(", ")
            ),
            &[],
        );
    }
    claims
}

/// What the custom claims of an access token depend on.
pub(crate) struct AccessTokenClaimsInput<'a> {
    pub user: Option<&'a User>,
    pub client: &'a Client,
    pub scopes: &'a [String],
    pub resources: Option<&'a [String]>,
    pub reference_id: Option<&'a str>,
    pub grant_type: Option<&'a str>,
    pub session_id: Option<&'a str>,
    /// Claims added by the grant.
    pub per_request_claims: Option<Claims>,
    /// Claims of the resources the token is for. They win over all others.
    pub resource_policy_claims: Claims,
}

/// Merges the claims of extensions, the grant, the options, and the resource
/// policies, in increasing precedence.
pub(crate) async fn resolve_access_token_claims(
    ctx: &SharedContext,
    provider: &Provider,
    input: AccessTokenClaimsInput<'_>,
) -> Result<Claims> {
    let metadata = input.client.parsed_metadata();
    let user = input.user.cloned();
    let scopes = input.scopes.to_vec();
    let resources = input.resources.map(<[_]>::to_vec);
    let reference_id = input.reference_id.map(str::to_owned);
    let extension = OAuthClaimExtensionInput {
        ctx: ctx.clone(),
        opts: provider.clone(),
        user: user.clone(),
        client: input.client.clone(),
        scopes: scopes.clone(),
        grant_type: input.grant_type.map(str::to_owned),
        reference_id: reference_id.clone(),
        session_id: input.session_id.map(str::to_owned),
        resources: resources.clone(),
        metadata: metadata.clone(),
    };
    let mut claims = collect_extension_access_token_claims(provider, &extension).await?;
    claims.extend(input.per_request_claims.unwrap_or_default());
    if let Some(custom) = &provider.custom_access_token_claims {
        let custom = custom(CustomAccessTokenClaimsInput {
            user,
            reference_id,
            scopes,
            resources,
            metadata,
        });
        claims.extend(custom.await?);
    }
    claims.extend(input.resource_policy_claims);
    Ok(strip_claims(
        claims,
        &RESERVED_ACCESS_TOKEN_CLAIMS,
        "access-token",
    ))
}
