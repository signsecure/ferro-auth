//! Checks the body and query of a call before its endpoint runs.

use std::sync::Arc;

use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointContextPatch, HookEndpointContext, MiddlewareOutcome,
};
use better_auth_oauth2::{RESERVED_AUTHORIZATION_PARAMS, is_reserved_authorization_param};
use better_auth_utils::is_valid_email;
use http::StatusCode;
use serde_json::{Map, Value, json};

use super::call_state::is_from_client;

/// What an object does with keys it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// Leaves them out.
    Strip,
    /// Passes them on.
    Keep,
    /// Fails.
    Reject,
}

/// The shape of a value.
#[derive(Debug, Clone)]
pub(crate) enum Type {
    String,
    /// A string with at least one character.
    NonEmpty,
    Email,
    Boolean,
    Number,
    /// Only `true`.
    True,
    /// An object with any keys.
    Record,
    Array(Box<Type>),
    /// Extra query parameters for the authorization URL of a provider.
    AuthorizationParams,
    Object(Vec<Field>, Unknown),
    /// The first type that fits.
    Union(Vec<Type>),
}

/// A property of an object.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    name: &'static str,
    ty: Type,
    is_required: bool,
}

/// A property that must be present.
pub(crate) fn required(name: &'static str, ty: Type) -> Field {
    Field {
        name,
        ty,
        is_required: true,
    }
}

/// A property that may be absent.
pub(crate) fn optional(name: &'static str, ty: Type) -> Field {
    Field {
        is_required: false,
        ..required(name, ty)
    }
}

/// An object that drops keys it does not know.
pub(crate) fn object(fields: impl IntoIterator<Item = Field>) -> Type {
    Type::Object(fields.into_iter().collect(), Unknown::Strip)
}

struct Issue {
    path: Vec<String>,
    message: String,
}

fn type_name(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

/// Where a value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// JSON, which has types of its own.
    Body,
    /// A URL, where every value is text. Its `true` and `false` count as
    /// booleans where one is expected.
    Query,
}

struct Check {
    place: Place,
    path: Vec<String>,
    issues: Vec<Issue>,
}

impl Check {
    fn new(place: Place) -> Self {
        Self {
            place,
            path: Vec::new(),
            issues: Vec::new(),
        }
    }

    fn fail(&mut self, message: impl Into<String>) {
        self.issues.push(Issue {
            path: self.path.clone(),
            message: message.into(),
        });
    }

    fn expected(&mut self, expected: &str, value: Option<&Value>) {
        self.fail(format!(
            "Invalid input: expected {expected}, received {}",
            type_name(value)
        ));
    }

    fn at<T>(&mut self, key: impl Into<String>, check: impl FnOnce(&mut Self) -> T) -> T {
        self.path.push(key.into());
        let result = check(self);
        self.path.pop();
        result
    }

    /// Checks a value and returns what the endpoint receives.
    fn value(&mut self, ty: &Type, value: Option<&Value>) -> Value {
        let flag = match value.and_then(Value::as_str) {
            Some("true") => Some(Value::Bool(true)),
            Some("false") => Some(Value::Bool(false)),
            _ => None,
        };
        let expects_flag = matches!(ty, Type::Boolean | Type::True);
        let flag = flag.filter(|_| expects_flag && self.place == Place::Query);
        match (ty, flag.as_ref().or(value)) {
            (Type::String, Some(value @ Value::String(_)))
            | (Type::Boolean, Some(value @ Value::Bool(_)))
            | (Type::Number, Some(value @ Value::Number(_)))
            | (Type::True, Some(value @ Value::Bool(true)))
            | (Type::Record, Some(value @ Value::Object(_))) => value.clone(),
            (Type::NonEmpty, Some(value @ Value::String(text))) => {
                if text.is_empty() {
                    self.fail("Too small: expected string to have >=1 characters");
                }
                value.clone()
            }
            (Type::Email, Some(value @ Value::String(text))) => {
                if !is_valid_email(text) {
                    self.fail("Invalid email address");
                }
                value.clone()
            }
            (Type::Array(item), Some(Value::Array(values))) => {
                let values = values.iter().enumerate();
                let checked = values
                    .map(|(index, value)| {
                        self.at(index.to_string(), |check| check.value(item, Some(value)))
                    })
                    .collect();
                Value::Array(checked)
            }
            (Type::Object(fields, unknown), Some(Value::Object(value))) => {
                Value::Object(self.fields(fields, *unknown, value))
            }
            (Type::AuthorizationParams, Some(value @ Value::Object(params))) => {
                for (name, value) in params {
                    self.at(name.as_str(), |check| {
                        check.value(&Type::String, Some(value))
                    });
                }
                if params
                    .keys()
                    .any(|name| is_reserved_authorization_param(name))
                {
                    self.fail(format!(
                        "additionalParams cannot include reserved OAuth parameters: {}",
                        RESERVED_AUTHORIZATION_PARAMS.join(", ")
                    ));
                }
                value.clone()
            }
            (Type::Union(types), value) => {
                for ty in types {
                    let mut check = Check::new(self.place);
                    let checked = check.value(ty, value);
                    if check.issues.is_empty() {
                        return checked;
                    }
                }
                self.fail("Invalid input");
                Value::Null
            }
            (Type::True, _) => {
                self.fail("Invalid input: expected true");
                Value::Null
            }
            (ty, value) => {
                let expected = match ty {
                    Type::Boolean => "boolean",
                    Type::Number => "number",
                    Type::Record | Type::AuthorizationParams => "record",
                    Type::Array(_) => "array",
                    Type::Object(..) => "object",
                    _ => "string",
                };
                self.expected(expected, value);
                Value::Null
            }
        }
    }

    fn fields(
        &mut self,
        fields: &[Field],
        unknown: Unknown,
        value: &Map<String, Value>,
    ) -> Map<String, Value> {
        let mut checked = Map::new();
        for field in fields {
            let current = value.get(field.name);
            let is_absent = current.is_none() && !field.is_required;
            if is_absent {
                continue;
            }
            let result = self.at(field.name, |check| check.value(&field.ty, current));
            checked.insert(field.name.into(), result);
        }
        let is_known = |key: &str| fields.iter().any(|field| field.name == key);
        let others = value.iter().filter(|(key, _)| !is_known(key));
        match unknown {
            Unknown::Strip => {}
            Unknown::Keep => {
                checked.extend(others.map(|(key, value)| (key.clone(), value.clone())));
            }
            Unknown::Reject => {
                let keys: Vec<String> = others.map(|(key, _)| format!("\"{key}\"")).collect();
                if !keys.is_empty() {
                    let noun = if keys.len() == 1 { "key" } else { "keys" };
                    self.fail(format!("Unrecognized {noun}: {}", keys.join(", ")));
                }
            }
        }
        checked
    }
}

fn validation_error(message: impl Into<String>) -> ApiError {
    let body = json!({ "message": message.into(), "code": "VALIDATION_ERROR" });
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(body))
}

/// Checks a value.
fn validate(ty: &Type, value: Option<&Value>, place: Place) -> Result<Value, ApiError> {
    let name = match place {
        Place::Body => "body",
        Place::Query => "query",
    };
    let mut check = Check::new(place);
    let checked = check.value(ty, value);
    if check.issues.is_empty() {
        return Ok(checked);
    }
    let messages: Vec<String> = check
        .issues
        .into_iter()
        .map(|issue| {
            let mut path = vec![name.to_owned()];
            path.extend(issue.path);
            format!("[{}] {}", path.join("."), issue.message)
        })
        .collect();
    Err(validation_error(messages.join("; ")))
}

/// What the input of an endpoint must look like.
#[derive(Debug, Clone, Default)]
pub(crate) struct Input {
    body: Option<(Type, bool)>,
    query: Option<Type>,
    requires_headers: bool,
}

impl Input {
    /// Any input.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Requires a body.
    pub(crate) fn body(mut self, ty: Type) -> Self {
        self.body = Some((ty, true));
        self
    }

    /// Checks the body, if there is one.
    pub(crate) fn optional_body(mut self, ty: Type) -> Self {
        self.body = Some((ty, false));
        self
    }

    /// Checks the query.
    pub(crate) fn query(mut self, ty: Type) -> Self {
        self.query = Some(ty);
        self
    }

    /// Requires request headers.
    pub(crate) fn headers(mut self) -> Self {
        self.requires_headers = true;
        self
    }

    fn check(&self, ctx: &HookEndpointContext) -> Result<MiddlewareOutcome, ApiError> {
        let mut patch = EndpointContextPatch::default();
        if let Some((ty, is_required)) = &self.body {
            let body = Some(&ctx.body).filter(|body| !body.is_null());
            if body.is_some() || *is_required {
                patch.body = Some(validate(ty, body, Place::Body)?);
            }
        }
        if let Some(ty) = &self.query {
            let query: Map<String, Value> = ctx.query.clone().into_iter().collect();
            let query = Value::Object(query);
            if let Value::Object(query) = validate(ty, Some(&query), Place::Query)? {
                patch.query = Some(query.into_iter().collect());
            }
        }
        if self.requires_headers && !is_from_client(ctx) {
            return Err(validation_error("Headers is required"));
        }
        Ok(MiddlewareOutcome::Patch(Box::new(patch)))
    }

    /// The middleware that checks the input.
    pub(crate) fn into_middleware(self) -> AuthMiddleware {
        let input = Arc::new(self);
        AsyncCallback::from_async(move |ctx: HookEndpointContext| {
            let input = input.clone();
            async move { Ok(input.check(&ctx)?) }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(ty: &Type, value: Value) -> String {
        let error = validate(ty, Some(&value), Place::Body).unwrap_err();
        error.message().to_owned()
    }

    #[test]
    fn reads_flags_from_text_in_queries_only() {
        let ty = Type::Union(vec![
            object([required("flag", Type::True)]),
            object([required("other", Type::Boolean)]),
        ]);
        let check = |value: Value, place| validate(&ty, Some(&value), place).ok();
        for place in [Place::Body, Place::Query] {
            let given = json!({ "flag": true });
            assert_eq!(check(given.clone(), place), Some(given));
            assert_eq!(check(json!({ "flag": false }), place), None);
            for text in ["", "1", "True", "yes"] {
                assert_eq!(check(json!({ "other": text }), place), None, "{text}");
            }
        }
        for (name, text, value) in [
            ("flag", "true", true),
            ("other", "true", true),
            ("other", "false", false),
        ] {
            let given = json!({ name: text });
            assert_eq!(check(given.clone(), Place::Body), None);
            assert_eq!(check(given, Place::Query), Some(json!({ name: value })));
        }
        assert_eq!(check(json!({ "flag": "false" }), Place::Query), None);
        let text = object([required("text", Type::String)]);
        let given = json!({ "text": "true" });
        let checked = validate(&text, Some(&given), Place::Query);
        assert_eq!(checked.unwrap(), given);
    }

    #[test]
    fn describes_what_is_wrong() {
        let ty = object([
            required("email", Type::Email),
            required("password", Type::NonEmpty),
            optional("rememberMe", Type::Boolean),
        ]);
        assert_eq!(
            message(
                &ty,
                json!({ "email": 1, "password": "", "rememberMe": "x" })
            ),
            "[body.email] Invalid input: expected string, received number; \
             [body.password] Too small: expected string to have >=1 characters; \
             [body.rememberMe] Invalid input: expected boolean, received string"
        );
        assert_eq!(
            message(&ty, json!({ "email": "nope", "password": "x" })),
            "[body.email] Invalid email address"
        );
        let error = validate(&ty, None, Place::Body).unwrap_err();
        assert_eq!(
            error.message(),
            "[body] Invalid input: expected object, received undefined"
        );
        assert_eq!(error.code(), Some("VALIDATION_ERROR"));
    }

    #[test]
    fn handles_unknown_keys() {
        let fields = || vec![required("a", Type::String)];
        let value = json!({ "a": "x", "b": 2 });
        let check = |unknown| {
            let ty = Type::Object(fields(), unknown);
            validate(&ty, Some(&value), Place::Body)
        };
        assert_eq!(check(Unknown::Strip).unwrap(), json!({ "a": "x" }));
        assert_eq!(check(Unknown::Keep).unwrap(), value);
        assert_eq!(
            check(Unknown::Reject).unwrap_err().message(),
            "[body] Unrecognized key: \"b\""
        );
    }
}
