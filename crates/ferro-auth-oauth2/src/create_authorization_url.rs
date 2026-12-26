//! OAuth2 authorization URL builder with PKCE (`S256`) and reserved-parameter protection.
//!
//! Ported from `packages/core/src/oauth2/create-authorization-url.ts`.

use indexmap::IndexMap;
use serde_json::{Map, Value};
use url::Url;

use crate::error::OAuth2Error;
use crate::oauth_provider::ProviderOptions;
use crate::utils::{generate_code_challenge, get_primary_client_id};

/// Query-parameter names populated by the framework as part of the authorization request
/// that must not be overridden by caller-supplied `additional_params`.
pub const RESERVED_AUTHORIZATION_PARAMS: &[&str] = &[
    "state",
    "client_id",
    "redirect_uri",
    "response_type",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "scope",
];

/// Returns `true` if `key` is in [`RESERVED_AUTHORIZATION_PARAMS`].
pub fn is_reserved_authorization_param(key: &str) -> bool {
    RESERVED_AUTHORIZATION_PARAMS.contains(&key)
}

/// Parameters for [`create_authorization_url`].
#[derive(Clone, Default)]
pub struct CreateAuthorizationUrlParams {
    pub id: String,
    pub options: ProviderOptions,
    pub redirect_uri: String,
    pub authorization_endpoint: String,
    pub state: String,
    pub code_verifier: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub claims: Option<Vec<String>>,
    pub duration: Option<String>,
    pub prompt: Option<String>,
    pub access_type: Option<String>,
    pub response_type: Option<String>,
    pub display: Option<String>,
    pub login_hint: Option<String>,
    pub nonce: Option<String>,
    pub hd: Option<String>,
    pub response_mode: Option<String>,
    pub additional_params: Option<IndexMap<String, String>>,
    pub scope_joiner: Option<String>,
}

/// Adds `params` to the endpoint's query and removes the pairs they replace, keeping
/// all other original query text (including encoding and empty segments) intact.
fn with_query_params(
    endpoint: &str,
    params: &IndexMap<String, String>,
) -> Result<Url, OAuth2Error> {
    let mut url = Url::parse(endpoint)
        .map_err(|e| OAuth2Error::InvalidConfig(format!("Invalid URL: {e}")))?;

    let existing_query = url.query().unwrap_or("");
    let kept: Vec<&str> = if existing_query.is_empty() {
        Vec::new()
    } else {
        existing_query
            .split('&')
            .filter(|&pair| {
                if pair.is_empty() {
                    return true;
                }
                // Decode the parameter name matching `new URLSearchParams("&" + pair).keys()`
                let name = url::form_urlencoded::parse(pair.as_bytes())
                    .next()
                    .map(|(k, _)| k.into_owned())
                    .unwrap_or_default();
                !params.contains_key(&name)
            })
            .collect()
    };

    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        serializer.append_pair(k, v);
    }
    let added = serializer.finish();

    let mut combined: Vec<&str> = kept;
    if !added.is_empty() {
        combined.push(&added);
    }
    let search = combined.join("&");
    if search.is_empty() {
        url.set_query(None);
    } else {
        url.set_query(Some(&search));
    }

    Ok(url)
}

/// Builds an OAuth2/OIDC authorization URL with PKCE `S256` challenge, standard params,
/// and reserved-key filtering for `additional_params`.
pub fn create_authorization_url(input: &CreateAuthorizationUrlParams) -> Result<Url, OAuth2Error> {
    let mut params: IndexMap<String, String> = IndexMap::new();
    params.insert(
        "response_type".to_string(),
        input
            .response_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("code")
            .to_string(),
    );

    let primary_client_id =
        get_primary_client_id(input.options.client_id.as_ref()).ok_or_else(|| {
            OAuth2Error::InvalidConfig("OAuth provider requires clientId".to_string())
        })?;
    params.insert("client_id".to_string(), primary_client_id.to_string());
    params.insert("state".to_string(), input.state.clone());

    if let Some(ref scopes) = input.scopes
        && !scopes.is_empty()
    {
        let joiner = input
            .scope_joiner
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(" ");
        params.insert("scope".to_string(), scopes.join(joiner));
    }

    let redirect_uri = input
        .options
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&input.redirect_uri);
    params.insert("redirect_uri".to_string(), redirect_uri.to_string());

    let mut set_opt = |k: &str, v: &Option<String>| {
        if let Some(val) = v
            && !val.is_empty()
        {
            params.insert(k.to_string(), val.clone());
        }
    };
    set_opt("duration", &input.duration);
    set_opt("display", &input.display);
    set_opt("login_hint", &input.login_hint);
    set_opt("nonce", &input.nonce);
    set_opt("prompt", &input.prompt);
    set_opt("hd", &input.hd);
    set_opt("access_type", &input.access_type);
    set_opt("response_mode", &input.response_mode);

    if let Some(ref verifier) = input.code_verifier
        && !verifier.is_empty()
    {
        let challenge = generate_code_challenge(verifier);
        params.insert("code_challenge_method".to_string(), "S256".to_string());
        params.insert("code_challenge".to_string(), challenge);
    }

    if let Some(ref claims) = input.claims {
        let mut id_token_claims = Map::new();
        id_token_claims.insert("email".to_string(), Value::Null);
        id_token_claims.insert("email_verified".to_string(), Value::Null);
        for claim in claims {
            id_token_claims.insert(claim.clone(), Value::Null);
        }
        let mut root = Map::new();
        root.insert("id_token".to_string(), Value::Object(id_token_claims));
        let serialized = serde_json::to_string(&Value::Object(root))
            .map_err(|e| OAuth2Error::InvalidConfig(e.to_string()))?;
        params.insert("claims".to_string(), serialized);
    }

    if let Some(ref additional) = input.additional_params {
        for (key, value) in additional {
            if is_reserved_authorization_param(key) {
                continue;
            }
            params.insert(key.clone(), value.clone());
        }
    }

    let endpoint = input
        .options
        .authorization_endpoint
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&input.authorization_endpoint);

    with_query_params(endpoint, &params)
}
