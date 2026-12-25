//! The standard claims the provider derives from a user.

use better_auth_core::db::schema::User;
use serde_json::Value;

use crate::types::OAuthOptions;

/// The names of the supported standard claims.
pub const STANDARD_CLAIM_NAMES: [&str; 6] = [
    "name",
    "picture",
    "given_name",
    "family_name",
    "email",
    "email_verified",
];

fn split_display_name(name: &str) -> Option<(String, String)> {
    let parts: Vec<_> = name.split(' ').filter(|part| !part.is_empty()).collect();
    let (family, given) = parts.split_last()?;
    (!given.is_empty()).then(|| (given.join(" "), (*family).to_owned()))
}

/// The scope that releases a standard claim.
pub fn standard_claim_scope(claim: &str) -> Option<&'static str> {
    match claim {
        "name" | "picture" | "given_name" | "family_name" => Some("profile"),
        "email" | "email_verified" => Some("email"),
        _ => None,
    }
}

/// The value of a standard claim, or `None` when the user has none.
pub fn resolve_standard_claim(claim: &str, user: &User) -> Option<Value> {
    match claim {
        // A user without a name has an empty one.
        "name" => (!user.name.is_empty()).then(|| user.name.as_str().into()),
        "picture" => user.image.as_deref().map(Into::into),
        "given_name" => split_display_name(&user.name).map(|(given, _)| given.into()),
        "family_name" => split_display_name(&user.name).map(|(_, family)| family.into()),
        "email" => Some(user.email.as_str().into()),
        "email_verified" => Some(user.email_verified.into()),
        _ => None,
    }
}

/// The claims the discovery document lists.
pub fn get_supported_claims(opts: &OAuthOptions) -> Vec<String> {
    let advertised = opts.advertised_metadata.as_ref();
    advertised
        .and_then(|metadata| metadata.claims_supported.clone())
        .unwrap_or_else(|| default_claims(opts))
}

/// The claims that follow from the supported scopes.
fn default_claims(opts: &OAuthOptions) -> Vec<String> {
    let scopes = opts.scopes.as_deref().unwrap_or_default();
    let has = |scope: &str| scopes.iter().any(|s| s == scope);
    let mut claims = vec!["sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp"];
    for claim in STANDARD_CLAIM_NAMES {
        if standard_claim_scope(claim).is_some_and(has) {
            claims.push(claim);
        }
    }
    claims.into_iter().map(str::to_owned).collect()
}
