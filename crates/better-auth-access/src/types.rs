//! Types for Better Auth's role-based access control (RBAC) system.
//!
//! Ported from `packages/better-auth/src/plugins/access/types.ts`.

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;

/// A map of resource names to the list of actions defined for each resource.
pub type Statements = IndexMap<String, Vec<String>>;

/// A subset of statements mapping resource names to requested or permitted actions.
pub type Subset = IndexMap<String, Vec<String>>;

/// A permission request mapping resource names to [`ActionRequest`]s.
pub type PermissionRequest = IndexMap<String, ActionRequest>;

/// Alias matching upstream's `RoleAuthorizeRequest`.
pub type RoleAuthorizeRequest = PermissionRequest;

/// Logical connector used to combine multiple resources or multiple actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Connector {
    /// Every requested item must be authorized (default).
    #[default]
    And,
    /// At least one requested item must be authorized.
    Or,
}

impl Connector {
    /// Normalizes an arbitrary string to a [`Connector`], matching upstream's
    /// `normalizeConnector(connector)`: only `"OR"` maps to [`Connector::Or`],
    /// and every other value falls back to [`Connector::And`].
    #[must_use]
    pub fn from_str_lossy(value: &str) -> Self {
        if value == "OR" { Self::Or } else { Self::And }
    }
}

/// Requested actions for a single resource in a [`PermissionRequest`].
///
/// Mirrors upstream's union:
/// `string[] | { actions: string[]; connector: "OR" | "AND" }`,
/// plus [`ActionRequest::Raw`] for validating untyped JSON requests at runtime.
#[derive(Debug, Clone, PartialEq)]
pub enum ActionRequest {
    /// Simple list of required actions (evaluated with [`Connector::And`]).
    Actions(Vec<String>),
    /// Actions with an explicit per-resource connector (`AND` or `OR`).
    WithConnector {
        actions: Vec<String>,
        connector: Connector,
    },
    /// Raw JSON value (for runtime validation of untyped requests such as
    /// non-string action values or unknown connector strings).
    Raw(Value),
}

impl ActionRequest {
    /// Creates an array-form action request (implicit `AND`).
    #[must_use]
    pub fn actions<I, S>(actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Actions(actions.into_iter().map(Into::into).collect())
    }

    /// Creates an object-form action request with [`Connector::And`].
    #[must_use]
    pub fn and<I, S>(actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::WithConnector {
            actions: actions.into_iter().map(Into::into).collect(),
            connector: Connector::And,
        }
    }

    /// Creates an object-form action request with [`Connector::Or`].
    #[must_use]
    pub fn or<I, S>(actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::WithConnector {
            actions: actions.into_iter().map(Into::into).collect(),
            connector: Connector::Or,
        }
    }

    /// Creates an object-form action request with the given connector.
    #[must_use]
    pub fn with_connector<I, S>(actions: I, connector: Connector) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::WithConnector {
            actions: actions.into_iter().map(Into::into).collect(),
            connector,
        }
    }
}

impl From<Vec<String>> for ActionRequest {
    fn from(actions: Vec<String>) -> Self {
        Self::Actions(actions)
    }
}

impl From<Vec<&str>> for ActionRequest {
    fn from(actions: Vec<&str>) -> Self {
        Self::Actions(actions.into_iter().map(str::to_owned).collect())
    }
}

impl From<&[&str]> for ActionRequest {
    fn from(actions: &[&str]) -> Self {
        Self::Actions(actions.iter().map(|s| (*s).to_owned()).collect())
    }
}

impl<const N: usize> From<[&str; N]> for ActionRequest {
    fn from(actions: [&str; N]) -> Self {
        Self::Actions(actions.into_iter().map(str::to_owned).collect())
    }
}

impl From<Value> for ActionRequest {
    fn from(value: Value) -> Self {
        Self::Raw(value)
    }
}

impl Serialize for ActionRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Actions(actions) => actions.serialize(serializer),
            Self::WithConnector { actions, connector } => {
                #[derive(Serialize)]
                struct Obj<'a> {
                    actions: &'a [String],
                    connector: Connector,
                }
                Obj {
                    actions,
                    connector: *connector,
                }
                .serialize(serializer)
            }
            Self::Raw(value) => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ActionRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(Self::Raw(value))
    }
}

/// Result of an authorization check, matching upstream's `AuthorizeResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeResult {
    /// The request was authorized (`{ "success": true }`).
    Success,
    /// The request was denied with an explanation (`{ "success": false, "error": "..." }`).
    Error(String),
}

impl AuthorizeResult {
    /// Returns `true` if the authorization check succeeded.
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    /// Returns `true` if the authorization check failed.
    #[must_use]
    pub fn is_error(&self) -> bool {
        matches!(self, Self::Error(_))
    }

    /// Returns the error message if authorization failed.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Success => None,
            Self::Error(msg) => Some(msg.as_str()),
        }
    }
}

impl Serialize for AuthorizeResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            success: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a str>,
        }
        match self {
            Self::Success => Wire {
                success: true,
                error: None,
            }
            .serialize(serializer),
            Self::Error(msg) => Wire {
                success: false,
                error: Some(msg.as_str()),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AuthorizeResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            success: bool,
            #[serde(default)]
            error: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        match (wire.success, wire.error) {
            (true, None) => Ok(Self::Success),
            (true, Some(_)) => Err(serde::de::Error::custom(
                "AuthorizeResult cannot have success=true with an error message",
            )),
            (false, Some(err)) => Ok(Self::Error(err)),
            (false, None) => Err(serde::de::Error::custom(
                "AuthorizeResult with success=false must include an error message",
            )),
        }
    }
}

/// Errors raised when constructing or validating access-control definitions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccessError {
    /// A role statement references a resource not configured in [`AccessControl`](crate::AccessControl).
    #[error("Unknown resource in role definition: {0}")]
    UnknownResource(String),
    /// A role statement references an action not allowed for the given resource.
    #[error("Unknown action \"{action}\" for resource \"{resource}\"")]
    UnknownAction { resource: String, action: String },
    /// An authorization request was structurally invalid (mirrors upstream `BetterAuthError`).
    #[error("Invalid access control request")]
    InvalidRequest,
}

impl From<AccessError> for better_auth_core::BetterAuthError {
    fn from(err: AccessError) -> Self {
        Self::new(err.to_string())
    }
}
