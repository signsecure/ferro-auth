//! Checks the body and query of a call before its endpoint runs.

use std::borrow::Cow;
use std::sync::Arc;

use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType, DBFields};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointContextPatch, HookEndpointContext, MiddlewareOutcome,
};
use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::route::is_from_client;

/// The shape of a value.
#[derive(Debug, Clone)]
pub(crate) enum Type {
    /// Any value, but not a missing one.
    Any,
    String,
    /// A string with at least one character, and the message without any.
    NonEmpty(Option<&'static str>),
    /// Any value, converted to text the way JavaScript does it.
    Text,
    /// Any value as text, and the message when that is empty.
    NonEmptyText(&'static str),
    Boolean,
    Number,
    /// A date in text form.
    Date,
    /// Text that starts with a whole number. The endpoint receives the number,
    /// or null when there is none.
    IntegerText,
    /// One of these strings.
    Enum(&'static [&'static str]),
    /// An object with any keys and values of one type.
    Record(Box<Type>),
    Array(Box<Type>),
    /// The value or null.
    Nullable(Box<Type>),
    /// An object, without the keys it does not know.
    Object(Vec<Field>),
    /// The first type that fits.
    Union(Vec<Type>),
    /// The only type that fits.
    OneOf(Vec<Type>),
    /// An object that fits all of these, with the keys any of them knows.
    All(Vec<Type>),
}

impl Type {
    pub(crate) fn array(item: Type) -> Self {
        Self::Array(Box::new(item))
    }

    pub(crate) fn record(value: Type) -> Self {
        Self::Record(Box::new(value))
    }

    pub(crate) fn nullable(self) -> Self {
        Self::Nullable(Box::new(self))
    }

    /// One role, or a list of them.
    pub(crate) fn roles() -> Self {
        Self::Union(vec![Self::String, Self::array(Self::String)])
    }

    /// A number, which may be text.
    pub(crate) fn number_like() -> Self {
        Self::Union(vec![Self::String, Self::Number])
    }

    /// The actions by resource.
    pub(crate) fn permissions() -> Self {
        Self::record(Self::array(Self::String))
    }

    /// What a client may compare a field with.
    pub(crate) fn filter_value() -> Self {
        Self::Union(vec![
            Self::String,
            Self::Number,
            Self::Boolean,
            Self::array(Self::String),
            Self::array(Self::Number),
        ])
    }
}

/// The comparisons of the database adapters.
pub(crate) const WHERE_OPERATORS: &[&str] = &[
    "eq",
    "ne",
    "lt",
    "lte",
    "gt",
    "gte",
    "in",
    "not_in",
    "contains",
    "starts_with",
    "ends_with",
];

/// A property of an object.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    name: Cow<'static, str>,
    ty: Type,
    is_required: bool,
}

impl Field {
    pub(crate) fn optional(mut self) -> Self {
        self.is_required = false;
        self
    }
}

/// A property that must be present.
pub(crate) fn required(name: impl Into<Cow<'static, str>>, ty: Type) -> Field {
    Field {
        name: name.into(),
        ty,
        is_required: true,
    }
}

/// A property that may be absent.
pub(crate) fn optional(name: impl Into<Cow<'static, str>>, ty: Type) -> Field {
    required(name, ty).optional()
}

/// An object that drops keys it does not know.
pub(crate) fn object(fields: impl IntoIterator<Item = Field>) -> Type {
    Type::Object(fields.into_iter().collect())
}

/// An object with the additional fields that clients may set, which replace
/// other fields of the same name.
pub(crate) fn object_with(fields: impl IntoIterator<Item = Field>, additional: &DBFields) -> Type {
    let additional = client_fields(additional);
    let is_replaced = |field: &Field| additional.iter().any(|it| it.name == field.name);
    let mut fields: Vec<_> = fields.into_iter().filter(|it| !is_replaced(it)).collect();
    fields.extend(additional);
    Type::Object(fields)
}

/// The same object without required fields.
pub(crate) fn partial(ty: Type) -> Type {
    match ty {
        Type::Object(fields) => object(fields.into_iter().map(Field::optional)),
        ty => ty,
    }
}

fn field_type(field: &DBFieldAttribute) -> Type {
    match field.field_type {
        DBFieldType::String => Type::String,
        DBFieldType::Number => Type::Number,
        DBFieldType::Boolean => Type::Boolean,
        DBFieldType::Date => Type::Date,
        DBFieldType::StringArray => Type::array(Type::String),
        DBFieldType::NumberArray => Type::array(Type::Number),
        DBFieldType::Json | DBFieldType::Enum(_) => Type::Any,
    }
}

/// The additional fields that clients may set.
pub(crate) fn client_fields(fields: &DBFields) -> Vec<Field> {
    let allowed = fields
        .iter()
        .filter(|(_, field)| field.input != Some(false));
    allowed
        .map(|(name, field)| {
            let ty = field_type(field);
            if field.required == Some(false) {
                optional(name.clone(), ty.nullable())
            } else {
                required(name.clone(), ty)
            }
        })
        .collect()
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

/// Converts a value to text the way JavaScript does it.
fn to_text(value: Option<&Value>) -> String {
    match value {
        None => "undefined".into(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => {
            let items = items.iter().map(|item| match item {
                Value::Null => String::new(),
                item => to_text(Some(item)),
            });
            items.collect::<Vec<_>>().join(",")
        }
        Some(Value::Object(_)) => "[object Object]".into(),
        Some(Value::Number(number)) => match number.as_f64() {
            Some(float) if number.is_f64() => float.to_string(),
            _ => number.to_string(),
        },
        Some(value) => value.to_string(),
    }
}

/// The whole number a text starts with.
fn parse_int(text: &str) -> Option<i64> {
    let text = text.trim_start();
    let digits_from = usize::from(text.starts_with(['+', '-']));
    let digits = text[digits_from..].chars().take_while(char::is_ascii_digit);
    text[..digits_from + digits.count()].parse().ok()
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

    /// What a value becomes when it fits a type.
    fn fits(&self, ty: &Type, value: Option<&Value>) -> Option<Value> {
        let mut check = Self::new(self.place);
        let checked = check.value(ty, value);
        check.issues.is_empty().then_some(checked)
    }

    /// Checks a value and returns what the endpoint receives.
    fn value(&mut self, ty: &Type, value: Option<&Value>) -> Value {
        let flag = match value.and_then(Value::as_str) {
            Some("true") => Some(Value::Bool(true)),
            Some("false") => Some(Value::Bool(false)),
            _ => None,
        };
        let is_flag = matches!(ty, Type::Boolean) && self.place == Place::Query;
        let flag = flag.filter(|_| is_flag);
        match (ty, flag.as_ref().or(value)) {
            (Type::Text, value) => Value::String(to_text(value)),
            (Type::NonEmptyText(message), value) => {
                let text = to_text(value);
                if text.is_empty() {
                    self.fail(*message);
                }
                Value::String(text)
            }
            (Type::Nullable(_), Some(Value::Null)) => Value::Null,
            (Type::Nullable(ty), value) => self.value(ty, value),
            (Type::Any, Some(value))
            | (Type::String, Some(value @ Value::String(_)))
            | (Type::Boolean, Some(value @ Value::Bool(_)))
            | (Type::Number, Some(value @ Value::Number(_))) => value.clone(),
            (Type::Any, None) => {
                self.fail("Invalid input");
                Value::Null
            }
            (Type::Date, Some(value @ Value::String(text))) => {
                if better_auth_core::db::parse_date(text).is_none() {
                    self.fail("Invalid input: expected date, received Invalid Date");
                }
                value.clone()
            }
            (Type::IntegerText, Some(Value::String(text))) => parse_int(text).into(),
            (Type::NonEmpty(message), Some(value @ Value::String(text))) => {
                if text.is_empty() {
                    let default = "Too small: expected string to have >=1 characters";
                    self.fail(message.unwrap_or(default));
                }
                value.clone()
            }
            (Type::Enum(options), value) => {
                let text = value.and_then(Value::as_str);
                match text.filter(|text| options.contains(text)) {
                    Some(text) => text.into(),
                    None => {
                        let options: Vec<_> = options.iter().map(|it| format!("{it:?}")).collect();
                        let options = options.join("|");
                        self.fail(format!("Invalid option: expected one of {options}"));
                        Value::Null
                    }
                }
            }
            (Type::Array(item), Some(Value::Array(values))) => {
                let values = values.iter().enumerate();
                let checked = values.map(|(index, value)| {
                    self.at(index.to_string(), |check| check.value(item, Some(value)))
                });
                Value::Array(checked.collect())
            }
            (Type::Record(item), Some(Value::Object(values))) => {
                let checked = values.iter().map(|(key, value)| {
                    let value = self.at(key, |check| check.value(item, Some(value)));
                    (key.clone(), value)
                });
                Value::Object(checked.collect())
            }
            (Type::Object(fields), Some(Value::Object(value))) => {
                Value::Object(self.fields(fields, value))
            }
            (Type::Union(types), value) => {
                let fitting = types.iter().find_map(|ty| self.fits(ty, value));
                fitting.unwrap_or_else(|| {
                    self.fail("Invalid input");
                    Value::Null
                })
            }
            (Type::OneOf(types), value) => {
                let mut fitting = types.iter().filter_map(|ty| self.fits(ty, value));
                match (fitting.next(), fitting.next()) {
                    (Some(value), None) => value,
                    _ => {
                        self.fail("Invalid input");
                        Value::Null
                    }
                }
            }
            (Type::All(types), value) => {
                let mut merged = Map::new();
                for ty in types {
                    if let Value::Object(checked) = self.value(ty, value) {
                        merged.extend(checked);
                    }
                }
                Value::Object(merged)
            }
            (ty, value) => {
                let expected = match ty {
                    Type::Boolean => "boolean",
                    Type::Number => "number",
                    Type::Date => "date",
                    Type::Record(_) => "record",
                    Type::Array(_) => "array",
                    Type::Object(_) => "object",
                    _ => "string",
                };
                self.expected(expected, value);
                Value::Null
            }
        }
    }

    fn fields(&mut self, fields: &[Field], value: &Map<String, Value>) -> Map<String, Value> {
        let mut checked = Map::new();
        for field in fields {
            let current = value.get(field.name.as_ref());
            if current.is_none() && !field.is_required {
                continue;
            }
            let result = self.at(field.name.as_ref(), |check| check.value(&field.ty, current));
            checked.insert(field.name.clone().into_owned(), result);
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
    let messages = check.issues.into_iter().map(|issue| {
        let mut path = vec![name.to_owned()];
        path.extend(issue.path);
        format!("[{}] {}", path.join("."), issue.message)
    });
    let messages: Vec<String> = messages.collect();
    Err(validation_error(messages.join("; ")))
}

/// What the input of an endpoint must look like.
#[derive(Debug, Clone, Default)]
pub(crate) struct Input {
    body: Option<Type>,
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
        self.body = Some(ty);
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

    async fn check(&self, ctx: &HookEndpointContext) -> Result<MiddlewareOutcome> {
        let mut patch = EndpointContextPatch::default();
        if let Some(ty) = &self.body {
            let body = Some(&ctx.body).filter(|body| !body.is_null());
            patch.body = Some(validate(ty, body, Place::Body)?);
        }
        if let Some(ty) = &self.query {
            let query: Map<String, Value> = ctx.query.clone().into_iter().collect();
            let query = Value::Object(query);
            if let Value::Object(query) = validate(ty, Some(&query), Place::Query)? {
                patch.query = Some(query.into_iter().collect());
            }
        }
        if self.requires_headers && !is_from_client(&ctx.endpoint).await {
            return Err(validation_error("Headers is required").into());
        }
        Ok(MiddlewareOutcome::Patch(Box::new(patch)))
    }

    /// The middleware that checks the input.
    pub(crate) fn into_middleware(self) -> AuthMiddleware {
        let input = Arc::new(self);
        AsyncCallback::from_async(move |ctx: HookEndpointContext| {
            let input = input.clone();
            async move { input.check(&ctx).await }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(ty: &Type, value: Value, place: Place) -> Result<Value, String> {
        validate(ty, Some(&value), place).map_err(|error| error.message().to_owned())
    }

    fn body(ty: &Type, value: Value) -> Result<Value, String> {
        check(ty, value, Place::Body)
    }

    #[test]
    fn converts_ids_to_text() {
        let ty = object([required("id", Type::Text)]);
        for (id, text) in [
            (json!("a"), "a"),
            (json!(12), "12"),
            (json!(1.5), "1.5"),
            (json!(true), "true"),
            (json!(null), "null"),
            (json!(["a", null, 1]), "a,,1"),
        ] {
            assert_eq!(body(&ty, json!({ "id": id })), Ok(json!({ "id": text })));
        }
        assert_eq!(body(&ty, json!({})), Ok(json!({ "id": "undefined" })));
        let optional = object([optional("id", Type::Text)]);
        assert_eq!(body(&optional, json!({})), Ok(json!({})));
    }

    #[test]
    fn combines_types() {
        let permissions = |name| object([required(name, Type::permissions())]);
        let ty = Type::All(vec![
            object([optional("role", Type::String)]),
            Type::OneOf(vec![permissions("permission"), permissions("permissions")]),
        ]);
        let list = json!({ "a": ["b"] });
        assert_eq!(
            body(&ty, json!({ "role": "x", "permissions": list, "y": 1 })),
            Ok(json!({ "role": "x", "permissions": list }))
        );
        for wrong in [
            json!({}),
            json!({ "permissions": list, "permission": list }),
            json!({ "permissions": { "a": "b" } }),
        ] {
            assert_eq!(body(&ty, wrong), Err("[body] Invalid input".into()));
        }
    }

    #[test]
    fn describes_what_is_wrong() {
        let ty = object([
            required("list", Type::permissions()),
            required("order", Type::Enum(&["asc", "desc"])),
            required("name", Type::NonEmpty(Some("name cannot be empty"))),
            required("at", Type::Date),
        ]);
        let value = json!({ "list": { "a": "b" }, "order": "up", "name": "", "at": 1 });
        assert_eq!(
            body(&ty, value).unwrap_err(),
            "[body.list.a] Invalid input: expected array, received string; \
             [body.order] Invalid option: expected one of \"asc\"|\"desc\"; \
             [body.name] name cannot be empty; \
             [body.at] Invalid input: expected date, received number"
        );
    }

    #[test]
    fn reads_values_from_queries() {
        let ty = object([
            optional("limit", Type::Union(vec![Type::Number, Type::IntegerText])),
            optional("filter", Type::filter_value()),
            optional("flag", Type::Boolean),
        ]);
        let query = json!({ "limit": "12px", "filter": "true", "flag": "true" });
        assert_eq!(
            check(&ty, query, Place::Query),
            Ok(json!({ "limit": 12, "filter": "true", "flag": true }))
        );
        assert_eq!(
            check(&ty, json!({ "limit": "x" }), Place::Query),
            Ok(json!({ "limit": null }))
        );
        assert!(check(&ty, json!({ "flag": "true" }), Place::Body).is_err());
    }

    #[test]
    fn takes_client_fields_from_the_schema() {
        let fields = DBFields::from_iter([
            ("a".to_owned(), DBFieldAttribute::string()),
            ("b".to_owned(), DBFieldAttribute::number().required(false)),
            ("c".to_owned(), DBFieldAttribute::string().input(false)),
        ]);
        let ty = object(client_fields(&fields));
        let value = json!({ "a": "x", "b": null, "c": "y" });
        assert_eq!(body(&ty, value), Ok(json!({ "a": "x", "b": null })));
        assert!(body(&ty, json!({ "b": 1 })).is_err());
    }
}
