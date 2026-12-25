//! The shapes of authorization requests and client metadata.

use std::sync::LazyLock;

use better_auth_utils::redirect_uri::{validate_redirect_uri_syntax, validate_safe_url};
use serde_json::Value;
use url::Url;

use crate::claims_request::{claims_request_input_schema, claims_request_parameter_schema};
use crate::validation::{
    CheckFailure, Schema, array, boolean, integer, never, number, object, one_of, record, string,
    union,
};

fn text_check(
    schema: Schema,
    check: impl Fn(&str) -> Vec<CheckFailure> + Send + Sync + 'static,
) -> Schema {
    schema.check(move |value| check(value.as_str().unwrap_or_default()))
}

fn url_check(schema: Schema, check: fn(&str) -> Result<Url, String>) -> Schema {
    text_check(schema, move |text| match check(text) {
        Ok(_) => vec![],
        Err(message) => vec![CheckFailure {
            fatal: message == "URL must be parseable",
            message,
            format: false,
        }],
    })
}

/// The syntax every redirect URI must have, whatever its transport.
pub fn redirect_uri_syntax_schema() -> Schema {
    url_check(string(), validate_redirect_uri_syntax)
}

/// A URL that uses HTTPS or points to a loopback host.
pub fn safe_url_schema() -> Schema {
    url_check(string(), validate_safe_url)
}

/// An RFC 8707 resource indicator: an absolute URI without a fragment.
pub fn resource_uri_schema() -> Schema {
    text_check(string(), |text| {
        let Ok(url) = Url::parse(text) else {
            return vec![CheckFailure {
                message: "resource must be an absolute URI".into(),
                fatal: true,
                format: false,
            }];
        };
        if text.contains('#') {
            return vec!["resource must not contain a fragment".into()];
        }
        if matches!(url.scheme(), "javascript" | "data" | "vbscript") {
            return vec!["resource cannot use javascript:, data:, or vbscript: scheme".into()];
        }
        vec![]
    })
}

const PROMPTS: [&str; 5] = ["none", "consent", "login", "create", "select_account"];

fn prompt_schema() -> Schema {
    text_check(string(), |text| {
        let tokens: Vec<_> = text
            .split(' ')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect();
        if tokens.is_empty() {
            return vec!["prompt must include at least one value".into()];
        }
        let mut failures = Vec::new();
        let mut prompts: Vec<&str> = Vec::new();
        for token in tokens {
            if !PROMPTS.contains(&token) {
                failures.push(format!("unsupported prompt value: {token}").into());
            } else if !prompts.contains(&token) {
                prompts.push(token);
            }
        }
        if prompts.contains(&"none") && prompts.len() > 1 {
            failures.push("prompt=none cannot be combined with other prompt values".into());
        }
        failures
    })
}

/// A JWK Set with at least one key.
pub fn client_jwks_schema() -> Schema {
    object(vec![("keys", array(record()).min(1))])
}

fn max_age_schema() -> Schema {
    union(vec![number(), string().trim().min(1)]).check(|value| {
        let number = match &*value {
            Value::String(text) => text.parse::<f64>().ok(),
            value => value.as_f64(),
        };
        let number = number.filter(|n| n.is_finite() && n.fract() == 0.0 && *n >= 0.0);
        match number {
            Some(number) => {
                *value = Value::from(number as u64);
                vec![]
            }
            None => vec![CheckFailure {
                message: "max_age must be a non-negative integer".into(),
                fatal: true,
                format: false,
            }],
        }
    })
}

fn dpop_jkt_schema() -> Schema {
    text_check(string(), |text| {
        let valid = text.len() == 43
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if valid {
            return vec![];
        }
        vec![CheckFailure {
            message: "dpop_jkt must be a base64url-encoded SHA-256 JWK thumbprint".into(),
            fatal: false,
            format: true,
        }]
    })
}

/// The parameters of an authorization request. Unknown ones are kept.
pub fn authorization_query_schema() -> &'static Schema {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        object(vec![
            ("response_type", enum_text(&["code"]).optional()),
            ("request", string().optional()),
            ("request_uri", string().optional()),
            ("redirect_uri", redirect_uri_syntax_schema().optional()),
            ("scope", string().optional()),
            ("state", string().optional()),
            ("client_id", client_id_schema()),
            ("prompt", prompt_schema().optional()),
            ("display", string().optional()),
            ("ui_locales", string().optional()),
            ("max_age", max_age_schema().optional()),
            ("acr_values", string().optional()),
            ("login_hint", string().optional()),
            ("id_token_hint", string().optional()),
            ("code_challenge", string().optional()),
            ("code_challenge_method", enum_text(&["S256"]).optional()),
            ("nonce", string().optional()),
            ("claims", claims_request_input_schema().optional()),
            ("dpop_jkt", dpop_jkt_schema().optional()),
            (
                "resource",
                union(vec![
                    resource_uri_schema(),
                    array(resource_uri_schema()).min(1),
                ])
                .optional(),
            ),
        ])
        .loose()
    });
    &SCHEMA
}

/// Text limited to these values, where a value of another type is a type
/// error instead of an unsupported value.
fn enum_text(values: &'static [&'static str]) -> Schema {
    crate::validation::text_of(values)
}

fn client_id_schema() -> Schema {
    text_check(string(), |text| {
        if text.is_empty() {
            vec!["client_id is required".into()]
        } else {
            vec![]
        }
    })
}

/// The value an authorization code stands for.
pub fn verification_value_schema() -> &'static Schema {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        let query = authorization_query_schema()
            .clone()
            .field("claims", claims_request_parameter_schema().optional());
        object(vec![
            ("type", one_of(&["authorization_code"])),
            ("query", query),
            ("sessionId", string()),
            ("userId", string()),
            ("referenceId", string().optional()),
            ("authTime", number().optional()),
            ("resource", array(string()).optional()),
        ])
        .loose()
    });
    &SCHEMA
}

fn not_blank(message: &'static str) -> Schema {
    string().refine(
        |value| value.as_str().is_some_and(|text| !text.trim().is_empty()),
        message,
    )
}

/// The body of a dynamic client registration.
pub fn client_registration_request_schema() -> &'static Schema {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        object(vec![
            (
                "redirect_uris",
                array(redirect_uri_syntax_schema()).min(1).optional(),
            ),
            ("scope", string().optional()),
            (
                "client_name",
                not_blank("client_name cannot be empty").optional(),
            ),
            ("client_uri", string().optional()),
            ("logo_uri", string().optional()),
            ("contacts", array(string().min(1)).min(1).optional()),
            ("tos_uri", string().optional()),
            ("policy_uri", string().optional()),
            ("software_id", string().optional()),
            ("software_version", string().optional()),
            ("software_statement", string().optional()),
            (
                "post_logout_redirect_uris",
                array(redirect_uri_syntax_schema()).min(1).optional(),
            ),
            ("backchannel_logout_uri", safe_url_schema().optional()),
            ("backchannel_logout_session_required", boolean().optional()),
            (
                "token_endpoint_auth_method",
                string().trim().min(1).optional(),
            ),
            ("jwks", client_jwks_schema().optional()),
            ("jwks_uri", string().optional()),
            (
                "grant_types",
                array(string().trim().min(1)).min(1).optional(),
            ),
            ("response_types", array(one_of(&["code"])).optional()),
            ("application_type", one_of(&["web", "native"]).optional()),
            ("subject_type", one_of(&["public", "pairwise"]).optional()),
            ("dpop_bound_access_tokens", boolean().optional()),
            ("resources", array(resource_uri_schema()).optional()),
            (
                "skip_consent",
                never("skip_consent cannot be set during dynamic client registration").optional(),
            ),
        ])
    });
    &SCHEMA
}

/// The metadata of a registered client, including unknown members.
pub fn oauth_client_metadata_schema() -> &'static Schema {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        client_registration_request_schema()
            .clone()
            .omit("skip_consent")
            .field("client_id", not_blank("client_id cannot be empty"))
            .field("client_secret", string().optional())
            .field("client_secret_expires_at", integer().min(0).optional())
            .field("client_id_issued_at", integer().min(0).optional())
            .loose()
    });
    &SCHEMA
}
