//! RP ID and WebAuthn expected-origin resolution helpers.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::types::BaseUrlConfig;
use serde_json::Value;
use url::Url;

use crate::types::{PasskeyOptions, PasskeyOrigin};
use crate::webauthn::decode_base64url;

/// Per-instance metadata stored in `AuthContext::extensions` at plugin init time
/// so one `PasskeyPlugin` instance can be safely shared across multiple `BetterAuth` instances.
#[derive(Debug, Clone, Copy)]
pub struct PasskeyInstanceMeta {
    pub base_url_from_request: bool,
    pub wildcard_covers_rp_id: bool,
}

/// Extracts the Relying Party ID from plugin options or `baseURL` (default `"localhost"`).
#[must_use]
pub fn get_rp_id(options: &PasskeyOptions, base_url: Option<&str>) -> String {
    if let Some(ref rp_id) = options.rp_id
        && !rp_id.is_empty()
    {
        return rp_id.clone();
    }
    if let Some(url_str) = base_url
        && let Ok(parsed) = Url::parse(url_str)
        && let Some(host) = parsed.host_str()
    {
        return host.to_owned();
    }
    "localhost".to_owned()
}

fn origin_of_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" { None } else { Some(origin) }
}

fn non_empty(origins: Vec<String>) -> Option<Vec<String>> {
    if origins.is_empty() {
        None
    } else {
        Some(origins)
    }
}

fn get_server_origins(ctx: &AuthEndpointContext) -> Vec<String> {
    let from_request = ctx
        .context
        .extensions
        .get::<PasskeyInstanceMeta>()
        .is_some_and(|m| m.base_url_from_request);

    if from_request {
        if let Some(ref req) = ctx.request
            && let Some(origin) = origin_of_url(&req.uri().to_string())
        {
            return vec![origin];
        }
        return Vec::new();
    }

    if !ctx.context.base_url.is_empty()
        && let Some(origin) = origin_of_url(&ctx.context.base_url)
    {
        return vec![origin];
    }
    Vec::new()
}

fn get_reported_origin(client_data_json: Option<&Value>) -> Option<String> {
    let b64 = client_data_json?.as_str()?;
    let bytes = decode_base64url(b64).ok()?;
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    parsed
        .get("origin")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Computes the expected WebAuthn origins from server configuration.
///
/// Returns:
/// - `None` when no server-side origin is configured (`ORIGIN_NOT_CONFIGURED`, 500)
/// - `Some(vec![])` when a wildcard host covers `rpID` and the reported origin is not trusted (400)
/// - `Some(non_empty)` with the exact allowed origins
#[must_use]
pub fn get_expected_origins(
    options: &PasskeyOptions,
    ctx: &AuthEndpointContext,
    client_data_json: Option<&Value>,
) -> Option<Vec<String>> {
    if let Some(ref origin) = options.origin {
        let configured: Vec<String> = match origin {
            PasskeyOrigin::Single(s) => vec![s.clone()],
            PasskeyOrigin::Multiple(v) => v.clone(),
        };
        return non_empty(configured.into_iter().filter(|o| !o.is_empty()).collect());
    }

    let reported = get_reported_origin(client_data_json);
    let wildcard_covers = ctx
        .context
        .extensions
        .get::<PasskeyInstanceMeta>()
        .is_some_and(|m| m.wildcard_covers_rp_id);

    if wildcard_covers {
        return match reported {
            Some(ref rep) if ctx.context.trusted_origins.iter().any(|t| t == rep) => {
                Some(vec![rep.clone()])
            }
            _ => Some(Vec::new()),
        };
    }

    let mut base_origins = get_server_origins(ctx);
    if let Some(rep) = reported
        && !base_origins.contains(&rep)
        && ctx.context.trusted_origins.iter().any(|t| t == &rep)
    {
        base_origins.push(rep);
    }
    non_empty(base_origins)
}

/// Returns `true` if `options.rp_id` is set and a wildcard in `base_url.allowed_hosts`
/// covers `rp_id`.
#[must_use]
pub fn wildcard_host_covers_rp_id(
    options: &PasskeyOptions,
    base_url: Option<&BaseUrlConfig>,
) -> bool {
    let Some(ref rp_id) = options.rp_id else {
        return false;
    };
    if rp_id.is_empty() {
        return false;
    }
    let Some(BaseUrlConfig::Dynamic(dynamic)) = base_url else {
        return false;
    };

    dynamic.allowed_hosts.iter().any(|pattern| {
        let without_scheme = if let Some(idx) = pattern.find("://") {
            let prefix = &pattern[..idx];
            if !prefix.is_empty()
                && prefix
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic())
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-')
            {
                &pattern[idx + 3..]
            } else {
                pattern.as_str()
            }
        } else {
            pattern.as_str()
        };
        let hostname = without_scheme.split([':', '/']).next().unwrap_or("");
        let wildcard = hostname.rfind(['*', '?']);
        let Some(wildcard_idx) = wildcard else {
            return false;
        };
        let suffix = hostname[wildcard_idx + 1..].trim_start_matches('.');
        suffix.is_empty()
            || suffix == rp_id
            || suffix.ends_with(&format!(".{rp_id}"))
            || rp_id.ends_with(&format!(".{suffix}"))
    })
}
