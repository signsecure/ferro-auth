//! `WWW-Authenticate` challenges of resource servers.

use std::sync::LazyLock;

use better_auth_core::error::{ApiError, Error, Result};
use better_auth_oauth2::{
    AccessTokenAuthorizationScheme, DPOP_SIGNING_ALGORITHMS, OAuth2Error,
    parse_access_token_authorization,
};
use http::StatusCode;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Value, json};
use url::Url;

use crate::error::challenge_headers;
use crate::utils::unique;

fn quote_auth_param(value: &str) -> Result<String> {
    if value.chars().any(|c| c.is_ascii_control()) {
        return Err(Error::msg("invalid WWW-Authenticate parameter"));
    }
    Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn serialize_challenge_scopes(scopes: &[String]) -> Result<String> {
    for scope in scopes {
        let is_token = !scope.is_empty()
            && scope
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e));
        if !is_token {
            return Err(Error::msg(format!(
                "invalid challenge scope: {}",
                Value::from(scope.as_str())
            )));
        }
    }
    Ok(unique(scopes).join(" "))
}

/// Replaces the characters an `error_description` may not have.
fn format_error_description(description: &str) -> Option<String> {
    static EXCLUDED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"[^\x20-\x21\x23-\x5b\x5d-\x7e]+"#).expect("the pattern is valid")
    });
    static SPACES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(" {2,}").expect("the pattern is valid"));
    let description = description.replace('"', "'");
    let description = EXCLUDED.replace_all(&description, " ");
    let description = SPACES.replace_all(&description, " ").trim().to_owned();
    (!description.is_empty()).then_some(description)
}

/// Builds a DPoP challenge.
///
/// # Errors
///
/// Fails when a parameter has control characters.
pub fn build_dpop_challenge_value(
    error: &str,
    description: Option<&str>,
    algorithms: Option<&[String]>,
    scope: Option<&str>,
) -> Result<String> {
    let mut params = vec![format!("DPoP error=\"{}\"", quote_auth_param(error)?)];
    if let Some(scope) = scope.filter(|scope| !scope.is_empty()) {
        params.push(format!("scope=\"{}\"", quote_auth_param(scope)?));
    }
    if let Some(description) = description.and_then(format_error_description) {
        params.push(format!("error_description=\"{description}\""));
    }
    let algorithms = match algorithms {
        Some(algorithms) => algorithms.join(" "),
        None => DPOP_SIGNING_ALGORITHMS.join(" "),
    };
    params.push(format!("algs=\"{}\"", quote_auth_param(&algorithms)?));
    Ok(params.join(", "))
}

/// What the challenge of a resource server depends on.
#[derive(Debug, Clone, Default)]
pub struct ResourceServerChallengeOptions<'a> {
    /// Metadata URLs of resources that are not URLs.
    pub resource_metadata_mappings: Option<&'a IndexMap<String, String>>,
    /// The accepted algorithms of DPoP proofs.
    pub dpop_signing_algorithms: Option<&'a [String]>,
    /// The scopes a client should request.
    pub challenge_scopes: Option<&'a [String]>,
    /// The `Authorization` header of the request, or `None` when the request
    /// is not known.
    pub authorization: Option<Option<&'a str>>,
}

/// The metadata URL of a resource.
fn resolve_resource_metadata_url(
    resource: &str,
    mappings: Option<&IndexMap<String, String>>,
) -> Result<String> {
    let url = Url::parse(resource).ok();
    if let Some(url) = url.filter(|url| url.origin().is_tuple()) {
        let path = url.path().strip_suffix('/').unwrap_or(url.path());
        let query = match url.query() {
            Some(query) if !query.is_empty() => format!("?{query}"),
            _ => String::new(),
        };
        return Ok(format!(
            "{}/.well-known/oauth-protected-resource{path}{query}",
            url.origin().ascii_serialization()
        ));
    }
    mappings
        .and_then(|mappings| mappings.get(resource))
        .filter(|url| !url.is_empty())
        .cloned()
        .ok_or_else(|| {
            let message = format!("missing resource_metadata mapping for {resource}");
            ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, message).into()
        })
}

fn challenge_error(
    status: StatusCode,
    message: &str,
    error: Option<&str>,
    description: Option<&str>,
    challenge: &str,
) -> Error {
    let mut body = json!({ "message": message });
    if let Some(error) = error {
        body["error"] = error.into();
        if let Some(description) = description.filter(|text| !text.is_empty()) {
            body["error_description"] = description.into();
        }
    }
    ApiError::from_status(status, Some(body))
        .with_headers(challenge_headers(challenge))
        .into()
}

fn build_bearer_challenge(
    resources: &[String],
    options: &ResourceServerChallengeOptions<'_>,
    params: impl Fn(String) -> Vec<Option<String>>,
) -> Result<String> {
    let challenges = resources
        .iter()
        .map(|resource| {
            let url = resolve_resource_metadata_url(resource, options.resource_metadata_mappings)?;
            let params: Vec<_> = params(quote_auth_param(&url)?)
                .into_iter()
                .flatten()
                .collect();
            Ok(format!("Bearer {}", params.join(", ")))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(challenges.join(", "))
}

struct ClientError {
    status: StatusCode,
    code: Option<String>,
    description: String,
    message: String,
    scope: Option<String>,
}

/// The parts of a verification error that clients get to see.
fn read_error(error: &Error) -> Option<ClientError> {
    if let Some(error) = error.as_api_error() {
        let field = |name| error.body.as_ref()?.get(name)?.as_str().map(str::to_owned);
        let message = error.to_string();
        let has_malformed_description = error.status == StatusCode::FORBIDDEN
            && error
                .body
                .as_ref()
                .and_then(|body| body.get("error_description"))
                .is_some_and(|description| !description.is_string());
        let description = if has_malformed_description {
            String::new()
        } else {
            field("error_description")
                .or_else(|| field("message"))
                .unwrap_or_else(|| message.clone())
        };
        return Some(ClientError {
            status: error.status,
            code: field("error"),
            description,
            message,
            scope: field("scope"),
        });
    }
    let Error::Other(source) = error else {
        return None;
    };
    let error: &OAuth2Error = source.downcast_ref()?;
    let message = error.to_string();
    let (status, code, description, scope) = match error {
        OAuth2Error::Unauthorized {
            error,
            error_description,
            ..
        } => (
            StatusCode::UNAUTHORIZED,
            error.clone(),
            error_description.clone(),
            None,
        ),
        OAuth2Error::DpopBinding { code, .. } => (
            StatusCode::UNAUTHORIZED,
            Some(code.as_str().to_owned()),
            None,
            None,
        ),
        OAuth2Error::InsufficientScope { scope, description } => (
            StatusCode::FORBIDDEN,
            Some("insufficient_scope".to_owned()),
            Some(description.clone()),
            Some(scope.clone()),
        ),
        _ => return None,
    };
    Some(ClientError {
        status,
        code,
        description: description.unwrap_or_else(|| message.clone()),
        message,
        scope,
    })
}

/// Turns a verification error into the response of a resource server.
///
/// Returns `None` when the error does not ask the client for other
/// credentials.
///
/// # Errors
///
/// Fails when a scope is malformed or the metadata URL of a resource is not
/// known.
pub fn create_resource_server_challenge(
    error: &Error,
    resources: &[String],
    options: &ResourceServerChallengeOptions<'_>,
) -> Result<Option<Error>> {
    let challenge_scope = options
        .challenge_scopes
        .map(serialize_challenge_scopes)
        .transpose()?
        .filter(|scope| !scope.is_empty());
    let Some(error) = read_error(error) else {
        return Ok(None);
    };
    let scheme = options
        .authorization
        .flatten()
        .and_then(|header| parse_access_token_authorization(Some(header)))
        .map(|authorization| authorization.scheme);
    let uses_dpop = scheme == Some(AccessTokenAuthorizationScheme::DPoP);
    let description = format_error_description(&error.description);
    let quoted_description = description.map(|text| format!("error_description=\"{text}\""));

    if error.status == StatusCode::UNAUTHORIZED {
        let is_invalid_token = error.code.as_deref() == Some("invalid_token");
        let is_dpop_error = error.code.as_deref() == Some("invalid_dpop_proof")
            || (is_invalid_token && error.description.contains("DPoP"));
        let can_use_dpop = options.authorization.is_none()
            || scheme == Some(AccessTokenAuthorizationScheme::Bearer);
        if uses_dpop || (can_use_dpop && is_dpop_error) {
            let code = error.code.as_deref().unwrap_or("invalid_token");
            let challenge = build_dpop_challenge_value(
                code,
                Some(&error.description),
                options.dpop_signing_algorithms,
                None,
            )?;
            return Ok(Some(challenge_error(
                StatusCode::UNAUTHORIZED,
                &error.message,
                Some(code),
                Some(&error.description),
                &challenge,
            )));
        }
        let scope = challenge_scope
            .as_deref()
            .map(quote_auth_param)
            .transpose()?;
        let challenge = build_bearer_challenge(resources, options, |metadata_url| {
            vec![
                is_invalid_token.then(|| "error=\"invalid_token\"".to_owned()),
                quoted_description.clone().filter(|_| is_invalid_token),
                Some(format!("resource_metadata=\"{metadata_url}\"")),
                scope.as_ref().map(|scope| format!("scope=\"{scope}\"")),
            ]
        })?;
        return Ok(Some(challenge_error(
            StatusCode::UNAUTHORIZED,
            &error.message,
            is_invalid_token.then_some("invalid_token"),
            Some(&error.description),
            &challenge,
        )));
    }

    let is_insufficient_scope = error.status == StatusCode::FORBIDDEN
        && error.code.as_deref() == Some("insufficient_scope")
        && error.scope.is_some();
    if !is_insufficient_scope {
        return Ok(None);
    }
    let scope = error
        .scope
        .filter(|scope| !scope.is_empty())
        .or(challenge_scope);
    let challenge = if uses_dpop {
        build_dpop_challenge_value(
            "insufficient_scope",
            Some(&error.description),
            options.dpop_signing_algorithms,
            scope.as_deref(),
        )?
    } else {
        let scope = scope.as_deref().map(quote_auth_param).transpose()?;
        build_bearer_challenge(resources, options, |metadata_url| {
            vec![
                Some("error=\"insufficient_scope\"".to_owned()),
                scope.as_ref().map(|scope| format!("scope=\"{scope}\"")),
                Some(format!("resource_metadata=\"{metadata_url}\"")),
                quoted_description.clone(),
            ]
        })?
    };
    Ok(Some(challenge_error(
        StatusCode::FORBIDDEN,
        Some(error.description.as_str())
            .filter(|text| !text.is_empty())
            .unwrap_or(&error.message),
        Some("insufficient_scope"),
        Some(&error.description),
        &challenge,
    )))
}
