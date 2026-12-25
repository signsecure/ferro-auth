//! Validation of requests with OAuth error responses.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointContextPatch, HookEndpointContext, MiddlewareOutcome,
};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::error::bad_request;
use crate::utils::Fields;
use crate::validation::{Issue, IssueCode, PathSegment, Schema};

/// The OAuth error of an invalid field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldErrorCode {
    /// The same error whatever is wrong.
    Always(&'static str),
    /// Errors by what is wrong. Anything else gets the default error.
    By {
        /// The error of a missing field.
        missing: Option<&'static str>,
        /// The error of a value that is not one of the allowed ones.
        invalid: Option<&'static str>,
    },
}

/// The errors of fields by their names.
pub type FieldErrorCodes = &'static [(&'static str, FieldErrorCode)];

/// An OAuth error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthEndpointError {
    /// The error code.
    pub error: String,
    /// The description.
    pub error_description: String,
}

impl From<OAuthEndpointError> for Error {
    fn from(error: OAuthEndpointError) -> Self {
        bad_request(&error.error, error.error_description)
    }
}

/// Turns the first validation issue into an OAuth error.
pub fn map_issues_to_oauth_error(
    issues: &[Issue],
    codes: FieldErrorCodes,
    default_error: &str,
) -> OAuthEndpointError {
    let Some(issue) = issues.first() else {
        return OAuthEndpointError {
            error: default_error.to_owned(),
            error_description: "Invalid request.".into(),
        };
    };
    let code = match issue.path.first() {
        Some(PathSegment::Key(field)) => codes
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, code)| *code),
        _ => None,
    };
    let error = match code {
        Some(FieldErrorCode::Always(error)) => Some(error),
        Some(FieldErrorCode::By { missing, .. }) if issue.is_missing_value() => missing,
        Some(FieldErrorCode::By { invalid, .. })
            if matches!(issue.code, IssueCode::InvalidValue { .. }) =>
        {
            invalid
        }
        _ => None,
    };
    OAuthEndpointError {
        error: error.unwrap_or(default_error).to_owned(),
        error_description: describe_issue(issue),
    }
}

/// Whether a required value is absent.
pub fn is_missing_value_issue(issue: &Issue) -> bool {
    issue.is_missing_value()
}

fn describe_issue(issue: &Issue) -> String {
    let field = issue.dot_path();
    if field.is_empty() {
        return issue.message.clone();
    }
    match &issue.code {
        IssueCode::InvalidType { .. } if issue.is_missing_value() => {
            format!("{field} is required")
        }
        IssueCode::InvalidType { .. } if issue.message.ends_with("received array") => {
            format!("{field} must not appear more than once")
        }
        IssueCode::InvalidType { expected } => format!("{field} must be a {expected}"),
        IssueCode::InvalidValue { values } if !values.is_empty() => {
            format!("{field} must be one of: {}", values.join(", "))
        }
        _ => format!("{field}: {}", issue.message),
    }
}

/// Validates an input that upstream defaults to an empty object.
fn parse(schema: &Schema, input: &Value) -> Result<Fields, Vec<Issue>> {
    match input {
        Value::Null => schema.parse_object(Some(&Value::Object(Map::new()))),
        input => schema.parse_object(Some(input)),
    }
}

/// Validates a body and answers issues with an OAuth error.
pub(crate) fn validate_oauth_body(
    schema: &'static Schema,
    codes: FieldErrorCodes,
    default_error: &'static str,
) -> AuthMiddleware {
    validate_with(schema, Slot::Body, move |issues| {
        map_issues_to_oauth_error(&issues, codes, default_error).into()
    })
}

/// Validates a query and answers issues with an OAuth error.
pub(crate) fn validate_oauth_query(schema: &'static Schema) -> AuthMiddleware {
    validate_with(schema, Slot::Query, |issues| {
        map_issues_to_oauth_error(&issues, &[], "invalid_request").into()
    })
}

/// Validates a body and answers issues with the usual validation error.
pub(crate) fn validate_body(schema: &'static Schema) -> AuthMiddleware {
    validate_with(schema, Slot::Body, |issues| {
        validation_error("body", &issues)
    })
}

/// Validates a query and answers issues with the usual validation error.
pub(crate) fn validate_query(schema: &'static Schema) -> AuthMiddleware {
    validate_with(schema, Slot::Query, |issues| {
        validation_error("query", &issues)
    })
}

#[derive(Clone, Copy)]
enum Slot {
    Body,
    Query,
}

fn validate_with(
    schema: &'static Schema,
    slot: Slot,
    fail: impl Fn(Vec<Issue>) -> Error + Clone + Send + Sync + 'static,
) -> AuthMiddleware {
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let ctx: &AuthEndpointContext = &ctx.endpoint;
        let input = match slot {
            Slot::Body => ctx.body.clone(),
            Slot::Query => Value::Object(ctx.query.clone().into_iter().collect()),
        };
        let parsed = parse(schema, &input).map_err(&fail);
        async move {
            let parsed = parsed?;
            let patch = match slot {
                Slot::Body => EndpointContextPatch {
                    body: Some(Value::Object(parsed)),
                    ..EndpointContextPatch::default()
                },
                Slot::Query => EndpointContextPatch {
                    query: Some(parsed.into_iter().collect::<IndexMap<_, _>>()),
                    ..EndpointContextPatch::default()
                },
            };
            Ok(MiddlewareOutcome::Patch(Box::new(patch)))
        }
    })
}

fn validation_error(slot: &str, issues: &[Issue]) -> Error {
    let messages: Vec<_> = issues
        .iter()
        .map(|issue| match issue.dot_path() {
            path if path.is_empty() => format!("[{slot}] {}", issue.message),
            path => format!("[{slot}.{path}] {}", issue.message),
        })
        .collect();
    let body = json!({ "message": messages.join("; "), "code": "VALIDATION_ERROR" });
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into()
}
