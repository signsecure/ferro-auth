//! OpenAPI 3.1 schema generator and Scalar API Reference plugin.
//!
//! Ported from `packages/better-auth/src/plugins/open-api/`.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::routes;
use better_auth_core::api::{EndpointOptions, HIDE_METADATA, create_auth_endpoint};
use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType, FieldDefault};
use better_auth_core::db::{DbValue, get_auth_tables};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{
    AuthContext, AuthResponse, BetterAuthOptions, EndpointDef, EndpointResponse, HttpMethod, Plugin,
};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

/// Scalar UI theme options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScalarTheme {
    /// Default theme.
    #[default]
    Default,
    /// Alternate theme.
    Alternate,
    /// Moon theme.
    Moon,
    /// Purple theme.
    Purple,
    /// Solarized theme.
    Solarized,
    /// Blue Planet theme.
    BluePlanet,
    /// Saturn theme.
    Saturn,
    /// Kepler theme.
    Kepler,
    /// Mars theme.
    Mars,
    /// Deep Space theme.
    DeepSpace,
    /// Laserwave theme.
    Laserwave,
    /// No theme.
    None,
}

impl ScalarTheme {
    /// Returns the Scalar theme identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Alternate => "alternate",
            Self::Moon => "moon",
            Self::Purple => "purple",
            Self::Solarized => "solarized",
            Self::BluePlanet => "bluePlanet",
            Self::Saturn => "saturn",
            Self::Kepler => "kepler",
            Self::Mars => "mars",
            Self::DeepSpace => "deepSpace",
            Self::Laserwave => "laserwave",
            Self::None => "none",
        }
    }
}

/// Options for the [`open_api`] plugin.
#[derive(Debug, Clone, Default)]
pub struct OpenAPIOptions {
    /// Path to the Scalar API reference page. Defaults to `"/reference"`.
    pub path: Option<String>,
    /// Disables the default Scalar HTML reference page (returns 404). Defaults to `false`.
    pub disable_default_reference: bool,
    /// Scalar UI theme. Defaults to [`ScalarTheme::Default`].
    pub theme: Option<ScalarTheme>,
    /// Optional CSP `nonce` attribute attached to `<script>` tags.
    pub nonce: Option<String>,
}

/// The OpenAPI 3.1 + Scalar documentation plugin.
#[derive(Debug, Clone)]
pub struct OpenAPIPlugin {
    options: Arc<OpenAPIOptions>,
}

/// Creates a new [`OpenAPIPlugin`].
pub fn open_api(options: OpenAPIOptions) -> OpenAPIPlugin {
    OpenAPIPlugin {
        options: Arc::new(options),
    }
}

fn db_value_to_json(v: &DbValue) -> Value {
    match v {
        DbValue::Null => Value::Null,
        DbValue::Bool(b) => Value::Bool(*b),
        DbValue::Integer(i) => json!(i),
        DbValue::Float(f) => json!(f),
        DbValue::String(s) => Value::String(s.clone()),
        DbValue::Date(d) => Value::String(d.to_rfc3339()),
        DbValue::Array(arr) => Value::Array(arr.iter().map(db_value_to_json).collect()),
        DbValue::Object(obj) => Value::Object(
            obj.iter()
                .map(|(k, v)| (k.clone(), db_value_to_json(v)))
                .collect(),
        ),
    }
}

fn field_schema(field: &DBFieldAttribute) -> Value {
    let mut obj = Map::new();
    match &field.field_type {
        DBFieldType::String => {
            obj.insert("type".to_owned(), json!("string"));
        }
        DBFieldType::Number => {
            obj.insert("type".to_owned(), json!("number"));
        }
        DBFieldType::Boolean => {
            obj.insert("type".to_owned(), json!("boolean"));
        }
        DBFieldType::Date => {
            obj.insert("type".to_owned(), json!("string"));
            obj.insert("format".to_owned(), json!("date-time"));
        }
        DBFieldType::Json => {
            // OpenAPI 3.1 / JSON Schema 2020-12 has no `"type": "json"`; an empty schema `{}`
            // accepts any valid JSON value.
        }
        DBFieldType::StringArray => {
            obj.insert("type".to_owned(), json!("array"));
            obj.insert("items".to_owned(), json!({ "type": "string" }));
        }
        DBFieldType::NumberArray => {
            obj.insert("type".to_owned(), json!("array"));
            obj.insert("items".to_owned(), json!({ "type": "number" }));
        }
        DBFieldType::Enum(values) => {
            obj.insert("type".to_owned(), json!("string"));
            obj.insert("enum".to_owned(), json!(values));
        }
    }
    if let Some(FieldDefault::Value(ref val)) = field.default_value {
        obj.insert("default".to_owned(), db_value_to_json(val));
    }
    if field.input == Some(false) {
        obj.insert("readOnly".to_owned(), json!(true));
    }
    Value::Object(obj)
}

fn db_field_to_request_body_property(field: &DBFieldAttribute) -> Value {
    let mut obj = Map::new();
    match &field.field_type {
        DBFieldType::Date => {
            obj.insert("type".to_owned(), json!("string"));
            obj.insert("format".to_owned(), json!("date-time"));
            return Value::Object(obj);
        }
        DBFieldType::Json => {
            return Value::Object(obj);
        }
        DBFieldType::StringArray => {
            obj.insert("type".to_owned(), json!("array"));
            obj.insert("items".to_owned(), json!({ "type": "string" }));
            return Value::Object(obj);
        }
        DBFieldType::NumberArray => {
            obj.insert("type".to_owned(), json!("array"));
            obj.insert("items".to_owned(), json!({ "type": "number" }));
            return Value::Object(obj);
        }
        DBFieldType::Enum(values) => {
            obj.insert("type".to_owned(), json!("string"));
            obj.insert("enum".to_owned(), json!(values));
            return Value::Object(obj);
        }
        DBFieldType::String => {
            obj.insert("type".to_owned(), json!("string"));
        }
        DBFieldType::Number => {
            obj.insert("type".to_owned(), json!("number"));
        }
        DBFieldType::Boolean => {
            obj.insert("type".to_owned(), json!("boolean"));
        }
    }
    if let Some(FieldDefault::Value(ref val)) = field.default_value {
        obj.insert("default".to_owned(), db_value_to_json(val));
    }
    Value::Object(obj)
}

fn get_user_input_request_body_fields(
    options: &BetterAuthOptions,
) -> (Map<String, Value>, Vec<String>) {
    let mut fields: IndexMap<String, DBFieldAttribute> =
        options.user.model.additional_fields.clone();
    for plugin in &options.plugins {
        if let Some(schema) = plugin.schema()
            && let Some(user_table) = schema.get("user")
        {
            for (k, v) in &user_table.fields {
                fields.insert(k.clone(), v.clone());
            }
        }
    }
    let mut properties = Map::new();
    let mut required = Vec::new();
    for (key, field) in &fields {
        if field.input == Some(false) {
            continue;
        }
        properties.insert(key.clone(), db_field_to_request_body_property(field));
        if field.required == Some(true) && field.default_value.is_none() {
            required.push(key.clone());
        }
    }
    (properties, required)
}

fn apply_user_input_fields(
    path: &str,
    body: Option<Value>,
    options: &BetterAuthOptions,
) -> Option<Value> {
    if path != "/sign-up/email" && path != "/update-user" {
        return body;
    }
    let (input_props, input_required) = get_user_input_request_body_fields(options);
    if input_props.is_empty() {
        return body;
    }
    let mut body_val = body.unwrap_or_else(|| {
        json!({
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {}
                    }
                }
            }
        })
    });
    let schema = body_val
        .pointer_mut("/content/application~1json/schema")
        .and_then(Value::as_object_mut);
    if let Some(schema) = schema {
        schema.entry("type").or_insert_with(|| json!("object"));
        let props = schema
            .entry("properties")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(props_map) = props.as_object_mut() {
            for (k, v) in input_props {
                props_map.entry(k).or_insert(v);
            }
        }
        if path == "/sign-up/email" {
            let mut req_set: Vec<String> = schema
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            for key in input_required {
                if !req_set.contains(&key) {
                    req_set.push(key);
                }
            }
            if !req_set.is_empty() {
                schema.insert("required".to_owned(), json!(req_set));
            }
        }
    }
    Some(body_val)
}

fn default_core_request_body(path: &str) -> Option<Value> {
    match path {
        "/sign-up/email" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "email": { "type": "string" },
                            "password": { "type": "string" },
                            "image": { "type": "string" },
                            "callbackURL": { "type": "string" },
                            "rememberMe": { "type": "boolean" }
                        },
                        "required": ["name", "email", "password"]
                    }
                }
            }
        })),
        "/sign-in/email" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "email": { "type": "string" },
                            "password": { "type": "string" },
                            "callbackURL": { "type": "string" },
                            "rememberMe": { "type": "boolean" }
                        },
                        "required": ["email", "password"]
                    }
                }
            }
        })),
        "/sign-in/social" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "provider": { "type": "string" },
                            "callbackURL": { "type": "string" },
                            "newUserCallbackURL": { "type": "string" },
                            "errorCallbackURL": { "type": "string" },
                            "disableRedirect": { "type": "boolean" },
                            "idToken": {
                                "type": "object",
                                "properties": {
                                    "token": { "type": "string" },
                                    "nonce": { "type": "string" },
                                    "accessToken": { "type": "string" },
                                    "refreshToken": { "type": "string" },
                                    "expiresAt": { "type": "number" }
                                },
                                "required": ["token"]
                            },
                            "scopes": {
                                "type": "array",
                                "items": { "type": "string" }
                            },
                            "requestSignUp": { "type": "boolean" },
                            "loginHint": { "type": "string" }
                        },
                        "required": ["provider"]
                    }
                }
            }
        })),
        "/update-user" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "image": { "type": ["string", "null"] }
                        }
                    }
                }
            }
        })),
        "/change-email" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "newEmail": { "type": "string", "format": "email" },
                            "callbackURL": { "type": "string" }
                        },
                        "required": ["newEmail"]
                    }
                }
            }
        })),
        "/change-password" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "newPassword": { "type": "string" },
                            "currentPassword": { "type": "string" },
                            "revokeOtherSessions": { "type": "boolean" }
                        },
                        "required": ["newPassword", "currentPassword"]
                    }
                }
            }
        })),
        "/set-password" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "newPassword": { "type": "string" }
                        },
                        "required": ["newPassword"]
                    }
                }
            }
        })),
        "/reset-password" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "newPassword": { "type": "string" },
                            "token": { "type": "string" }
                        },
                        "required": ["newPassword"]
                    }
                }
            }
        })),
        "/request-password-reset" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "email": { "type": "string", "format": "email" },
                            "redirectTo": { "type": "string" }
                        },
                        "required": ["email"]
                    }
                }
            }
        })),
        "/verify-password" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "password": { "type": "string" }
                        },
                        "required": ["password"]
                    }
                }
            }
        })),
        "/send-verification-email" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "email": { "type": "string", "format": "email" },
                            "callbackURL": { "type": "string" }
                        },
                        "required": ["email"]
                    }
                }
            }
        })),
        "/delete-user" => Some(json!({
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "callbackURL": { "type": "string" },
                            "password": { "type": "string" },
                            "token": { "type": "string" }
                        }
                    }
                }
            }
        })),
        "/revoke-session" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "token": { "type": "string" }
                        },
                        "required": ["token"]
                    }
                }
            }
        })),
        "/link-social" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "provider": { "type": "string" },
                            "callbackURL": { "type": "string" },
                            "scopes": { "type": "array", "items": { "type": "string" } },
                            "disableRedirect": { "type": "boolean" }
                        },
                        "required": ["provider"]
                    }
                }
            }
        })),
        "/unlink-account" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "providerId": { "type": "string" },
                            "accountId": { "type": "string" }
                        },
                        "required": ["providerId"]
                    }
                }
            }
        })),
        "/refresh-token" | "/get-access-token" => Some(json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "providerId": { "type": "string" },
                            "accountId": { "type": "string" },
                            "userId": { "type": "string" }
                        },
                        "required": ["providerId"]
                    }
                }
            }
        })),
        _ => None,
    }
}

fn default_core_parameters(path: &str) -> Vec<Value> {
    match path {
        "/verify-email" => vec![
            json!({ "name": "token", "in": "query", "required": true, "schema": { "type": "string" } }),
            json!({ "name": "callbackURL", "in": "query", "required": false, "schema": { "type": "string" } }),
        ],
        "/account-info" => vec![
            json!({ "name": "accountId", "in": "query", "required": false, "schema": { "type": "string" } }),
            json!({ "name": "userId", "in": "query", "required": false, "schema": { "type": "string" } }),
        ],
        "/delete-user/callback" => vec![
            json!({ "name": "token", "in": "query", "required": true, "schema": { "type": "string" } }),
            json!({ "name": "callbackURL", "in": "query", "required": false, "schema": { "type": "string" } }),
        ],
        "/reset-password/:token" => vec![
            json!({ "name": "callbackURL", "in": "query", "required": false, "schema": { "type": "string" } }),
        ],
        _ => Vec::new(),
    }
}

fn default_core_responses(path: &str) -> Option<Map<String, Value>> {
    match path {
        "/get-session" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": ["object", "null"],
                                "properties": {
                                    "session": { "$ref": "#/components/schemas/Session" },
                                    "user": { "$ref": "#/components/schemas/User" }
                                },
                                "required": ["session", "user"]
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/sign-in/social" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "redirect": { "type": "boolean" },
                                    "token": { "type": "string" },
                                    "url": { "type": "string" },
                                    "user": { "$ref": "#/components/schemas/User" }
                                },
                                "required": ["redirect"]
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/sign-up/email" | "/sign-in/email" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "token": { "type": ["string", "null"] },
                                    "user": { "$ref": "#/components/schemas/User" }
                                },
                                "required": ["user"]
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/sign-out"
        | "/revoke-session"
        | "/revoke-sessions"
        | "/revoke-other-sessions"
        | "/delete-user"
        | "/change-password"
        | "/set-password"
        | "/reset-password"
        | "/request-password-reset"
        | "/send-verification-email"
        | "/verify-password"
        | "/unlink-account" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "status": { "type": "boolean" },
                                    "success": { "type": "boolean" }
                                }
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/list-sessions" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "array",
                                "items": { "$ref": "#/components/schemas/Session" }
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/list-accounts" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "array",
                                "items": { "$ref": "#/components/schemas/Account" }
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/account-info" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "user": { "type": "object" },
                                    "data": { "type": "object" },
                                    "account": { "type": "object" }
                                },
                                "required": ["user", "data"]
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        "/ok" => {
            let mut m = Map::new();
            m.insert(
                "200".to_owned(),
                json!({
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": { "ok": { "type": "boolean" } },
                                "required": ["ok"]
                            }
                        }
                    }
                }),
            );
            Some(m)
        }
        _ => None,
    }
}

fn default_error_responses(custom: Option<&Map<String, Value>>) -> Value {
    let mut responses = Map::new();
    let msg_schema_req = json!({
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": { "message": { "type": "string" } },
                    "required": ["message"]
                }
            }
        }
    });
    let msg_schema_opt = json!({
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": { "message": { "type": "string" } }
                }
            }
        }
    });
    let mut r400 = msg_schema_req.clone();
    r400["description"] =
        json!("Bad Request. Usually due to missing parameters, or invalid parameters.");
    responses.insert("400".to_owned(), r400);

    let mut r401 = msg_schema_req;
    r401["description"] = json!("Unauthorized. Due to missing or invalid authentication.");
    responses.insert("401".to_owned(), r401);

    let mut r403 = msg_schema_opt.clone();
    r403["description"] = json!(
        "Forbidden. You do not have permission to access this resource or to perform this action."
    );
    responses.insert("403".to_owned(), r403);

    let mut r404 = msg_schema_opt.clone();
    r404["description"] = json!("Not Found. The requested resource was not found.");
    responses.insert("404".to_owned(), r404);

    let mut r429 = msg_schema_opt.clone();
    r429["description"] =
        json!("Too Many Requests. You have exceeded the rate limit. Try again later.");
    responses.insert("429".to_owned(), r429);

    let mut r500 = msg_schema_opt;
    r500["description"] =
        json!("Internal Server Error. This is a problem with the server that you cannot fix.");
    responses.insert("500".to_owned(), r500);

    if let Some(custom) = custom {
        for (k, v) in custom {
            responses.insert(k.clone(), v.clone());
        }
    }
    Value::Object(responses)
}

fn to_openapi_path(path: &str) -> String {
    path.split('/')
        .map(|part| {
            if let Some(param) = part.strip_prefix(':') {
                format!("{{{param}}}")
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn unique_operation_id(
    operation_id: Option<&str>,
    method: &str,
    used: &mut HashSet<String>,
) -> Option<String> {
    let op = operation_id?;
    if used.insert(op.to_owned()) {
        return Some(op.to_owned());
    }
    let mut chars = method.chars();
    let suffix = match chars.next() {
        Some(first) => format!(
            "{}{}",
            first.to_ascii_uppercase(),
            chars.as_str().to_ascii_lowercase()
        ),
        None => String::new(),
    };
    let mut candidate = format!("{op}{suffix}");
    let mut idx = 2usize;
    while !used.insert(candidate.clone()) {
        candidate = format!("{op}{suffix}{idx}");
        idx += 1;
    }
    Some(candidate)
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn collect_parameters(raw_path: &str, is_core: bool, openapi: Option<&Value>) -> Vec<Value> {
    let mut params: Vec<Value> = openapi
        .and_then(|o| o.get("parameters"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut existing: HashSet<String> = params
        .iter()
        .filter_map(|p| {
            let loc = p.get("in")?.as_str()?;
            let name = p.get("name")?.as_str()?;
            Some(format!("{loc}:{name}"))
        })
        .collect();

    if is_core {
        for p in default_core_parameters(raw_path) {
            if let (Some(loc), Some(name)) = (
                p.get("in").and_then(Value::as_str),
                p.get("name").and_then(Value::as_str),
            ) && existing.insert(format!("{loc}:{name}"))
            {
                params.push(p);
            }
        }
    }

    for segment in raw_path.split('/') {
        if let Some(name) = segment.strip_prefix(':')
            && existing.insert(format!("path:{name}"))
        {
            params.push(json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }));
        }
    }
    params
}

fn core_endpoints() -> IndexMap<String, EndpointDef> {
    let list = [
        ("signInSocial", routes::sign_in::sign_in_social()),
        ("callbackOAuth", routes::callback::callback_oauth()),
        ("getSession", routes::session::get_session()),
        ("signOut", routes::sign_out::sign_out()),
        ("signUpEmail", routes::sign_up::sign_up_email()),
        ("signInEmail", routes::sign_in::sign_in_email()),
        ("resetPassword", routes::password::reset_password()),
        ("verifyPassword", routes::password::verify_password()),
        ("verifyEmail", routes::email_verification::verify_email()),
        (
            "sendVerificationEmail",
            routes::email_verification::send_verification_email(),
        ),
        ("changeEmail", routes::update_user::change_email()),
        ("changePassword", routes::update_user::change_password()),
        ("setPassword", routes::update_user::set_password()),
        ("updateSession", routes::update_session::update_session()),
        ("updateUser", routes::update_user::update_user()),
        ("deleteUser", routes::update_user::delete_user()),
        (
            "requestPasswordReset",
            routes::password::request_password_reset(),
        ),
        (
            "requestPasswordResetCallback",
            routes::password::request_password_reset_callback(),
        ),
        ("listSessions", routes::session::list_sessions()),
        ("revokeSession", routes::session::revoke_session()),
        ("revokeSessions", routes::session::revoke_sessions()),
        (
            "revokeOtherSessions",
            routes::session::revoke_other_sessions(),
        ),
        ("linkSocialAccount", routes::account::link_social_account()),
        ("listUserAccounts", routes::account::list_user_accounts()),
        (
            "deleteUserCallback",
            routes::update_user::delete_user_callback(),
        ),
        ("unlinkAccount", routes::account::unlink_account()),
        ("refreshToken", routes::account::refresh_token()),
        ("getAccessToken", routes::account::get_access_token()),
        ("accountInfo", routes::account::account_info()),
        ("ok", routes::ok::ok()),
        ("error", routes::error::error()),
    ];
    list.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

fn add_endpoint_operations(
    paths: &mut Map<String, Value>,
    endpoint: &EndpointDef,
    default_tag: &str,
    is_core: bool,
    options: &BetterAuthOptions,
    used_op_ids: &mut HashSet<String>,
) {
    let Some(raw_path) = endpoint.path.as_deref().filter(|p| !p.is_empty()) else {
        return;
    };
    if endpoint.metadata.server_only {
        return;
    }
    if options.disabled_paths.iter().any(|p| p == raw_path) {
        return;
    }

    let openapi = endpoint.metadata.openapi.as_ref();
    let openapi_path = to_openapi_path(raw_path);
    let parameters = collect_parameters(raw_path, is_core, openapi);

    let custom_tags: Vec<String> = openapi
        .and_then(|o| o.get("tags"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let tags: Vec<String> = if is_core {
        let mut t = vec!["Default".to_owned()];
        t.extend(custom_tags);
        t
    } else if !custom_tags.is_empty() {
        custom_tags
    } else {
        vec![default_tag.to_owned()]
    };

    let op_id_base = endpoint.operation_id.as_deref().or_else(|| {
        openapi
            .and_then(|o| o.get("operationId"))
            .and_then(Value::as_str)
    });
    let description = openapi
        .and_then(|o| o.get("description"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut merged_custom_responses = default_core_responses(raw_path).unwrap_or_default();
    if let Some(resp_obj) = openapi
        .and_then(|o| o.get("responses"))
        .and_then(Value::as_object)
    {
        for (k, v) in resp_obj {
            merged_custom_responses.insert(k.clone(), v.clone());
        }
    }

    let methods: Vec<&str> = if endpoint.methods.is_empty() {
        vec!["GET"]
    } else {
        endpoint
            .methods
            .iter()
            .filter_map(|m| match m {
                HttpMethod::Get => Some("GET"),
                HttpMethod::Post => Some("POST"),
                HttpMethod::Put => Some("PUT"),
                HttpMethod::Patch => Some("PATCH"),
                HttpMethod::Delete => Some("DELETE"),
                _ => None,
            })
            .collect()
    };

    for method in methods {
        let mut op = Map::new();
        op.insert("tags".to_owned(), json!(tags));
        if let Some(ref desc) = description {
            op.insert("description".to_owned(), Value::String(desc.clone()));
        }
        if let Some(op_id) = unique_operation_id(op_id_base, method, used_op_ids) {
            op.insert("operationId".to_owned(), Value::String(op_id));
        }
        op.insert("security".to_owned(), json!([{ "bearerAuth": [] }]));
        op.insert("parameters".to_owned(), Value::Array(parameters.clone()));

        if matches!(method, "POST" | "PATCH" | "PUT") {
            let raw_body = openapi
                .and_then(|o| o.get("requestBody"))
                .cloned()
                .or_else(|| {
                    if is_core {
                        default_core_request_body(raw_path)
                    } else {
                        None
                    }
                });
            let body = if is_core {
                apply_user_input_fields(raw_path, raw_body, options)
            } else {
                raw_body
            };
            if let Some(body) = body {
                op.insert("requestBody".to_owned(), body);
            } else if is_core {
                op.insert(
                    "requestBody".to_owned(),
                    json!({
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {}
                                }
                            }
                        }
                    }),
                );
            }
        }

        op.insert(
            "responses".to_owned(),
            default_error_responses(
                (!merged_custom_responses.is_empty()).then_some(&merged_custom_responses),
            ),
        );

        let entry = paths
            .entry(openapi_path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(path_obj) = entry.as_object_mut() {
            path_obj.insert(method.to_ascii_lowercase(), Value::Object(op));
        }
    }
}

/// Generates a full OpenAPI 3.1.1 specification for the given auth context and options.
pub fn generate_openapi_schema(ctx: &AuthContext, options: &BetterAuthOptions) -> Result<Value> {
    let mut table_options = options.clone();
    table_options.session.store_session_in_database = Some(true);
    let tables = get_auth_tables(&table_options)?;

    let mut schemas = Map::new();
    for (key, table) in &tables {
        let model_name = capitalize(key);
        let mut required: Vec<String> = vec!["id".to_owned()];
        let mut properties = Map::new();
        properties.insert(
            "id".to_owned(),
            json!({ "type": "string", "readOnly": true }),
        );
        for (field_key, field) in &table.fields {
            properties.insert(field_key.clone(), field_schema(field));
            if field.required != Some(false)
                && field.returned != Some(false)
                && !required.contains(field_key)
            {
                required.push(field_key.clone());
            }
        }
        schemas.insert(
            model_name,
            json!({
                "type": "object",
                "properties": properties,
                "required": required,
            }),
        );
    }

    let mut paths = Map::new();
    let mut used_op_ids = HashSet::new();

    let base_endpoints = core_endpoints();
    let base_keys: HashSet<String> = base_endpoints.keys().cloned().collect();
    for (_, endpoint) in &base_endpoints {
        add_endpoint_operations(
            &mut paths,
            endpoint,
            "Default",
            true,
            options,
            &mut used_op_ids,
        );
    }

    for plugin in &options.plugins {
        if plugin.id() == "open-api" {
            continue;
        }
        let plugin_tag = capitalize(plugin.id());
        for (name, endpoint) in plugin.endpoints() {
            if base_keys.contains(&name) {
                continue;
            }
            add_endpoint_operations(
                &mut paths,
                &endpoint,
                &plugin_tag,
                false,
                options,
                &mut used_op_ids,
            );
        }
    }

    Ok(json!({
        "openapi": "3.1.1",
        "info": {
            "title": "Better Auth",
            "description": "API Reference for your Better Auth Instance",
            "version": "1.1.0"
        },
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "apiKeyCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "apiKeyCookie",
                    "description": "API Key authentication via cookie"
                },
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Bearer token authentication"
                }
            }
        },
        "security": [
            {
                "apiKeyCookie": [],
                "bearerAuth": []
            }
        ],
        "servers": [
            {
                "url": ctx.base_url
            }
        ],
        "tags": [
            {
                "name": "Default",
                "description": "Default endpoints that are included with Better Auth by default. These endpoints are not part of any plugin."
            }
        ],
        "paths": paths
    }))
}

/// Validates that a CSP nonce contains only safe nonce characters (`A-Za-z0-9+/=_-`).
fn is_valid_csp_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

fn escape_html_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes JSON for safe embedding inside an HTML `<script>` element so `</script>`
/// or line separators can never break out of the script context.
fn escape_script_json(value: &Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn render_scalar_html(api_reference: &Value, theme: ScalarTheme, nonce: Option<&str>) -> String {
    let nonce_attr = nonce
        .filter(|n| is_valid_csp_nonce(n))
        .map(|n| format!("nonce=\"{}\"", escape_html_attr(n)))
        .unwrap_or_default();
    let spec_json = escape_script_json(api_reference);
    format!(
        r#"<!doctype html>
<html>
  <head>
    <title>Scalar API Reference</title>
    <meta charset="utf-8" />
    <meta
      name="viewport"
      content="width=device-width, initial-scale=1" />
  </head>
  <body>
    <script
      id="api-reference"
      type="application/json">
    {spec_json}
    </script>
	 <script {nonce_attr}>
      var configuration = {{
	   	theme: "{theme}",
        metaData: {{
			title: "Better Auth API",
			description: "API Reference for your Better Auth Instance",
		}}
      }}

      document.getElementById('api-reference').dataset.configuration =
        JSON.stringify(configuration)
    </script>
	  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference" {nonce_attr}></script>
  </body>
</html>"#,
        theme = theme.as_str(),
    )
}

#[async_trait]
impl Plugin for OpenAPIPlugin {
    fn id(&self) -> &str {
        "open-api"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();

        let generate_schema = create_auth_endpoint(
            "/open-api/generate-schema",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("generateOpenAPISchema".to_owned()),
                metadata: Default::default(),
                middlewares: Vec::new(),
            },
            |ctx| {
                Box::pin(async move { generate_openapi_schema(&ctx.context, &ctx.context.options) })
            },
        );
        endpoints.insert("generateOpenAPISchema".to_owned(), generate_schema);

        let ref_path = self
            .options
            .path
            .clone()
            .unwrap_or_else(|| "/reference".to_owned());
        let opts = self.options.clone();
        let reference = create_auth_endpoint(
            ref_path,
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("openAPIReference".to_owned()),
                metadata: HIDE_METADATA,
                middlewares: Vec::new(),
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    if opts.disable_default_reference {
                        return Err(ApiError::from_status(StatusCode::NOT_FOUND, None).into());
                    }
                    let schema = generate_openapi_schema(&ctx.context, &ctx.context.options)?;
                    let html = render_scalar_html(
                        &schema,
                        opts.theme.unwrap_or_default(),
                        opts.nonce.as_deref(),
                    );
                    let mut response = AuthResponse::new(Bytes::from(html));
                    *response.status_mut() = StatusCode::OK;
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
                    Ok(EndpointResponse::Response(response))
                })
            },
        );
        endpoints.insert("openAPIReference".to_owned(), reference);

        endpoints
    }
}
