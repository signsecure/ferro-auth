//! Role-based access control (RBAC) authorization logic and helpers.
//!
//! Ported from `packages/better-auth/src/plugins/access/access.ts`, with multi-role
//! helpers supporting Better Auth's `admin` and `organization` plugins.

use std::collections::HashSet;

use better_auth_core::BetterAuthError;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{
    AccessError, ActionRequest, AuthorizeResult, Connector, PermissionRequest, Statements, Subset,
};

struct NormalizedActionRequest {
    actions: Vec<Value>,
    connector: Connector,
}

fn unknown_resource_response(requested_resource: &str) -> AuthorizeResult {
    AuthorizeResult::Error(format!(
        "You are not allowed to access resource: {requested_resource}"
    ))
}

fn unauthorized_resource_response(requested_resource: &str) -> AuthorizeResult {
    AuthorizeResult::Error(format!(
        "unauthorized to access resource \"{requested_resource}\""
    ))
}

fn normalize_action_request(
    requested_actions: &ActionRequest,
) -> Result<NormalizedActionRequest, AccessError> {
    match requested_actions {
        ActionRequest::Actions(actions) => Ok(NormalizedActionRequest {
            actions: actions.iter().cloned().map(Value::String).collect(),
            connector: Connector::And,
        }),
        ActionRequest::WithConnector { actions, connector } => Ok(NormalizedActionRequest {
            actions: actions.iter().cloned().map(Value::String).collect(),
            connector: *connector,
        }),
        ActionRequest::Raw(value) => match value {
            Value::Array(items) => Ok(NormalizedActionRequest {
                actions: items.clone(),
                connector: Connector::And,
            }),
            Value::Object(map) => {
                let connector = map
                    .get("connector")
                    .and_then(Value::as_str)
                    .map(Connector::from_str_lossy)
                    .unwrap_or(Connector::And);
                let actions = match map.get("actions") {
                    Some(Value::Array(items)) => items.clone(),
                    _ => Vec::new(),
                };
                Ok(NormalizedActionRequest { actions, connector })
            }
            _ => Err(AccessError::InvalidRequest),
        },
    }
}

fn has_allowed_action(allowed_actions: &[String], requested_action: &Value) -> bool {
    match requested_action.as_str() {
        Some(action) => allowed_actions.iter().any(|allowed| allowed == action),
        None => false,
    }
}

fn is_resource_authorized(
    allowed_actions: &[String],
    normalized: &NormalizedActionRequest,
) -> bool {
    if normalized.actions.is_empty() {
        return false;
    }

    match normalized.connector {
        Connector::Or => normalized
            .actions
            .iter()
            .any(|action| has_allowed_action(allowed_actions, action)),
        Connector::And => normalized
            .actions
            .iter()
            .all(|action| has_allowed_action(allowed_actions, action)),
    }
}

/// An RBAC role containing its allowed resource statements.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Role {
    /// Allowed actions per resource for this role.
    pub statements: Statements,
}

impl Role {
    /// Creates a new role with the given statements.
    #[must_use]
    pub fn new(statements: Statements) -> Self {
        Self { statements }
    }

    /// Returns a reference to the role's statements.
    #[must_use]
    pub fn statements(&self) -> &Statements {
        &self.statements
    }

    /// Authorizes a [`PermissionRequest`] against this role using the given top-level
    /// [`Connector`] (`AND` or `OR`).
    ///
    /// Mirrors `role.authorize(request, connector)` in upstream Better Auth.
    /// If a raw JSON action request is structurally invalid (neither an array nor an object),
    /// returns `AuthorizeResult::Error("Invalid access control request")`.
    /// Use [`Role::try_authorize`] if you want a [`BetterAuthError`] on invalid raw requests.
    #[must_use]
    pub fn authorize(&self, request: &PermissionRequest, connector: Connector) -> AuthorizeResult {
        match self.try_authorize(request, connector) {
            Ok(result) => result,
            Err(err) => AuthorizeResult::Error(err.message),
        }
    }

    /// Authorizes a [`PermissionRequest`] using the default [`Connector::And`].
    #[must_use]
    pub fn authorize_and(&self, request: &PermissionRequest) -> AuthorizeResult {
        self.authorize(request, Connector::And)
    }

    /// Authorizes a [`Subset`] (plain `resource -> Vec<String>` map) with the given connector.
    #[must_use]
    pub fn authorize_subset(&self, request: &Subset, connector: Connector) -> AuthorizeResult {
        let converted = subset_to_permission_request(request);
        self.authorize(&converted, connector)
    }

    /// Fallible authorization that returns `Err(BetterAuthError)` when a raw JSON action request
    /// is neither an array nor an object, matching upstream's `throw new BetterAuthError("Invalid access control request")`.
    pub fn try_authorize(
        &self,
        request: &PermissionRequest,
        connector: Connector,
    ) -> Result<AuthorizeResult, BetterAuthError> {
        let mut has_authorized_resource = false;

        for (requested_resource, requested_actions) in request {
            let Some(allowed_actions) = self.statements.get(requested_resource) else {
                if connector == Connector::And {
                    return Ok(unknown_resource_response(requested_resource));
                }
                continue;
            };

            let normalized = normalize_action_request(requested_actions)?;
            let is_authorized = is_resource_authorized(allowed_actions, &normalized);

            if is_authorized {
                has_authorized_resource = true;
            }

            if is_authorized && connector == Connector::Or {
                return Ok(AuthorizeResult::Success);
            }
            if !is_authorized && connector == Connector::And {
                return Ok(unauthorized_resource_response(requested_resource));
            }
        }

        if has_authorized_resource {
            Ok(AuthorizeResult::Success)
        } else {
            Ok(AuthorizeResult::Error("Not authorized".to_string()))
        }
    }

    /// Authorizes an untyped JSON object request (`{ "project": ["create", 1] }`, etc.).
    pub fn try_authorize_json(
        &self,
        request: &Value,
        connector: Connector,
    ) -> Result<AuthorizeResult, BetterAuthError> {
        let Some(obj) = request.as_object() else {
            return Err(BetterAuthError::new("Invalid access control request"));
        };
        let mut perm_request = PermissionRequest::with_capacity(obj.len());
        for (resource, actions) in obj {
            perm_request.insert(resource.clone(), ActionRequest::Raw(actions.clone()));
        }
        self.try_authorize(&perm_request, connector)
    }
}

/// Creates a standalone [`Role`] from a [`Statements`] map, matching upstream `role(statements)`.
#[must_use]
pub fn role(statements: Statements) -> Role {
    Role::new(statements)
}

/// Access control registry holding the universe of configured resources and actions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccessControl {
    statements: Statements,
}

impl AccessControl {
    /// Creates a new [`AccessControl`] instance with the given statement definitions.
    #[must_use]
    pub fn new(statements: Statements) -> Self {
        Self { statements }
    }

    /// Returns the statements configured on this [`AccessControl`] instance.
    #[must_use]
    pub fn statements(&self) -> &Statements {
        &self.statements
    }

    /// Creates a new [`Role`] with the provided statements **without** validating them against
    /// this [`AccessControl`]'s configured statements.
    ///
    /// Prefer [`AccessControl::try_new_role`] whenever role definitions come from untrusted or
    /// unvalidated configuration. This unchecked constructor exists for upstream parity with
    /// `ac.newRole(statements)` when dynamic/custom statement records are intentionally allowed.
    #[must_use]
    pub fn new_role_unchecked(&self, statements: Statements) -> Role {
        role(statements)
    }

    /// Creates a new [`Role`] with the provided statements without validating them against this
    /// [`AccessControl`]'s statement schema.
    ///
    /// Alias of [`AccessControl::new_role_unchecked`] matching upstream `ac.newRole(statements)`.
    /// Prefer [`AccessControl::try_new_role`] when you want unknown resources or actions rejected.
    #[must_use]
    pub fn new_role(&self, statements: Statements) -> Role {
        self.new_role_unchecked(statements)
    }

    /// Validates that every resource and action in `statements` is declared in this
    /// [`AccessControl`] before creating the [`Role`].
    ///
    /// Recommended over [`AccessControl::new_role_unchecked`] / [`AccessControl::new_role`] to
    /// prevent typos or unauthorized resources/actions from silently entering a role definition.
    pub fn try_new_role(&self, statements: Statements) -> Result<Role, AccessError> {
        for (resource, actions) in &statements {
            let Some(allowed_actions) = self.statements.get(resource) else {
                return Err(AccessError::UnknownResource(resource.clone()));
            };
            for action in actions {
                if !allowed_actions.iter().any(|allowed| allowed == action) {
                    return Err(AccessError::UnknownAction {
                        resource: resource.clone(),
                        action: action.clone(),
                    });
                }
            }
        }
        Ok(role(statements))
    }
}

/// Creates an [`AccessControl`] instance, matching upstream `createAccessControl(statements)`.
#[must_use]
pub fn create_access_control(statements: Statements) -> AccessControl {
    AccessControl::new(statements)
}

/// Converts a plain [`Subset`] into a [`PermissionRequest`].
#[must_use]
pub fn subset_to_permission_request(subset: &Subset) -> PermissionRequest {
    subset
        .iter()
        .map(|(k, v)| (k.clone(), ActionRequest::Actions(v.clone())))
        .collect()
}

/// Splits a comma-separated admin role string using plain `.split(',')` without trimming
/// whitespace or dropping empty segments.
///
/// Matches upstream `packages/better-auth/src/plugins/admin/has-permission.ts` (`role.split(",")`).
#[must_use]
pub fn parse_admin_role_list(roles: &str) -> Vec<&str> {
    roles.split(',').collect()
}

/// Splits a comma-separated organization role string into trimmed, non-empty role names.
///
/// Matches upstream `packages/better-auth/src/plugins/organization/roles.ts` (`parseRoleList`).
#[must_use]
pub fn parse_organization_role_list(roles: &str) -> Vec<&str> {
    roles
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Splits a comma-separated role string (such as `"admin,editor"`) into trimmed, non-empty role
/// names.
///
/// Equivalent to [`parse_organization_role_list`]. For the `admin` plugin's untrimmed
/// `split(",")` semantics, use [`parse_admin_role_list`].
#[must_use]
pub fn parse_role_list(roles: &str) -> Vec<&str> {
    parse_organization_role_list(roles)
}

/// Merges two [`Statements`] maps, deduplicating actions while preserving insertion order.
///
/// Used by dynamic access control (e.g., `organization` plugin merging DB-stored role
/// permissions with static role definitions).
#[must_use]
pub fn merge_statements(base: &Statements, extra: &Statements) -> Statements {
    let mut merged = base.clone();
    for (resource, actions) in extra {
        let entry = merged.entry(resource.clone()).or_default();
        let mut seen: HashSet<String> = entry.iter().cloned().collect();
        for action in actions {
            if seen.insert(action.clone()) {
                entry.push(action.clone());
            }
        }
    }
    merged
}

/// Checks whether at least one of the provided `roles` authorizes `request` under `connector`.
///
/// Matches how Better Auth's `admin` and `organization` plugins evaluate multi-role users:
/// a user with roles `["user", "admin"]` is authorized if ANY of their roles authorizes the
/// requested permission.
#[must_use]
pub fn has_permission(
    roles: &[&Role],
    request: &PermissionRequest,
    connector: Connector,
) -> AuthorizeResult {
    let mut last_error: Option<String> = None;
    for r in roles {
        match r.authorize(request, connector) {
            AuthorizeResult::Success => return AuthorizeResult::Success,
            AuthorizeResult::Error(err) => last_error = Some(err),
        }
    }
    AuthorizeResult::Error(last_error.unwrap_or_else(|| "Not authorized".to_string()))
}

/// Convenience helper for checking a plain [`Subset`] across multiple roles.
#[must_use]
pub fn has_permission_subset(
    roles: &[&Role],
    request: &Subset,
    connector: Connector,
) -> AuthorizeResult {
    let converted = subset_to_permission_request(request);
    has_permission(roles, &converted, connector)
}

/// Evaluates permissions for a list of role names against a role registry map.
///
/// Unknown role names are ignored (matching upstream `const _role = acRoles[role]; _role?.authorize(...)`).
#[must_use]
pub fn has_permission_for_role_names(
    role_names: &[&str],
    role_registry: &IndexMap<String, Role>,
    request: &PermissionRequest,
    connector: Connector,
) -> AuthorizeResult {
    let resolved: Vec<&Role> = role_names
        .iter()
        .filter_map(|name| role_registry.get(*name))
        .collect();
    has_permission(&resolved, request, connector)
}

/// Evaluates permissions for a comma-separated role string using organization role parsing
/// (trimmed, empty entries dropped).
#[must_use]
pub fn has_permission_for_role_list(
    roles_csv: &str,
    role_registry: &IndexMap<String, Role>,
    request: &PermissionRequest,
    connector: Connector,
) -> AuthorizeResult {
    let names = parse_organization_role_list(roles_csv);
    has_permission_for_role_names(&names, role_registry, request, connector)
}

/// Evaluates permissions for a comma-separated admin role string using upstream admin parsing
/// (plain `.split(',')`, no trimming).
#[must_use]
pub fn has_permission_for_admin_role_list(
    roles_csv: &str,
    role_registry: &IndexMap<String, Role>,
    request: &PermissionRequest,
    connector: Connector,
) -> AuthorizeResult {
    let names = parse_admin_role_list(roles_csv);
    has_permission_for_role_names(&names, role_registry, request, connector)
}
