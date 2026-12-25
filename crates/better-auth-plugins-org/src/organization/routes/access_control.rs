//! Lets organizations manage roles of their own.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_access::{AccessControl, Statements, Subset, statements};
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{
    CreateArgs, FindManyArgs, FindOneArgs, Operator, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::error::{ApiError, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{EndpointDef, SessionWithUser};
use http::StatusCode;
use serde_json::{Value, json};

use super::{Call, ERRORS, ORGANIZATION_ID, active_organization, endpoint, record};
use crate::organization::has_permission::{PermissionCheck, has_permission};
use crate::organization::roles::{has_role, parse_role_list};
use crate::organization::{Member, OrganizationOptions, OrganizationRole};
use crate::route::{Route, bad_request, body_str, fail, forbidden, now, query_str, required_str};
use crate::validation::{Input, Type, object, object_with, optional, partial, required};

const ROLE: &str = "organizationRole";

pub(super) fn all(options: &Arc<OrganizationOptions>) -> Vec<(&'static str, EndpointDef)> {
    vec![
        ("createOrgRole", create_role(options)),
        ("deleteOrgRole", delete_role(options)),
        ("listOrgRoles", list_roles(options)),
        ("getOrgRole", get_role(options)),
        ("updateOrgRole", update_role(options)),
    ]
}

/// The name of a role in the form it is stored in. Members have their roles in
/// a comma-separated list, so a name must not have commas.
fn normalize_role_name(name: &str) -> Result<String> {
    let name = name.trim().to_lowercase();
    if parse_role_list(&[&name]) == [name.as_str()] {
        Ok(name)
    } else {
        Err(bad_request(ERRORS.INVALID_ROLE_NAME))
    }
}

/// What an endpoint does with roles.
struct Purpose {
    /// Completes the logs, for example `create a role`.
    label: &'static str,
    /// The action of the `ac` resource it needs.
    action: &'static str,
    no_organization: RawError,
    not_allowed: RawError,
}

const CREATE: Purpose = Purpose {
    label: "create a role",
    action: "create",
    no_organization: ERRORS.YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE,
    not_allowed: ERRORS.YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE,
};
const DELETE: Purpose = Purpose {
    label: "delete a role",
    action: "delete",
    no_organization: ERRORS.NO_ACTIVE_ORGANIZATION,
    not_allowed: ERRORS.YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE,
};
const LIST: Purpose = Purpose {
    label: "list roles",
    action: "read",
    no_organization: ERRORS.NO_ACTIVE_ORGANIZATION,
    not_allowed: ERRORS.YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE,
};
const READ: Purpose = Purpose {
    label: "read a role",
    action: "read",
    no_organization: ERRORS.NO_ACTIVE_ORGANIZATION,
    not_allowed: ERRORS.YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE,
};
const UPDATE: Purpose = Purpose {
    label: "update a role",
    action: "update",
    no_organization: ERRORS.NO_ACTIVE_ORGANIZATION,
    not_allowed: ERRORS.YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE,
};

impl Call {
    fn log(&self, message: &str, details: Value) {
        let message = format!("[Dynamic Access Control] {message}");
        self.ctx.context.logger.error(&message, &[details.into()]);
    }

    fn access_control(&self) -> Result<&AccessControl> {
        self.options.ac.as_ref().ok_or_else(|| {
            let docs = "https://better-auth.com/docs/plugins/organization#dynamic-access-control";
            let message = "The organization plugin is missing a pre-defined ac instance.";
            self.log(message, json!({ "docs": docs }));
            fail(StatusCode::NOT_IMPLEMENTED, ERRORS.MISSING_AC_INSTANCE)
        })
    }

    /// The organization the input names, or the active one.
    fn organization_for(
        &self,
        purpose: &Purpose,
        input: Option<&Value>,
        session: &SessionWithUser,
    ) -> Result<String> {
        let id = match input {
            Some(id) => id.as_str().filter(|id| !id.is_empty()),
            None => active_organization(session),
        };
        id.map(str::to_owned).ok_or_else(|| {
            let message = format!(
                "The session is missing an active organization id to {}. Either set an active \
                 org id, or pass an organizationId in the request.",
                purpose.label
            );
            self.log(&message, Value::Null);
            bad_request(purpose.no_organization)
        })
    }

    /// The membership of the caller, if it permits the purpose.
    async fn member_for(
        &self,
        purpose: &Purpose,
        session: &SessionWithUser,
        organization_id: &str,
    ) -> Result<Member> {
        let user_id = &session.user.id;
        let details = json!({ "userId": user_id, "organizationId": organization_id });
        let member = self.adapter.check_membership(user_id, organization_id);
        let member = member.await?.ok_or_else(|| {
            let label = purpose.label;
            let message = format!("The user is not a member of the organization to {label}.");
            self.log(&message, details.clone());
            forbidden(ERRORS.YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION)
        })?;
        if !self.is_allowed(&member, ("ac", purpose.action)).await? {
            let message = format!(
                "The user is not permitted to {}. If this is unexpected, please make sure the \
                 role associated to that member has the \"ac\" resource with the \"{}\" \
                 permission.",
                purpose.label, purpose.action
            );
            self.log(&message, details);
            return Err(forbidden(purpose.not_allowed));
        }
        Ok(member)
    }

    async fn find_role(
        &self,
        organization_id: &str,
        by: Where,
    ) -> Result<Option<OrganizationRole>> {
        let conditions = [Where::eq(ORGANIZATION_ID, organization_id), by];
        let args = FindOneArgs::new(ROLE, conditions);
        let found = self.ctx.context.adapter.find_one(args).await?;
        Ok(found.map(OrganizationRole))
    }

    async fn require_role(&self, organization_id: &str, by: Where) -> Result<OrganizationRole> {
        let role = self.find_role(organization_id, by.clone()).await?;
        role.ok_or_else(|| {
            let message = "The role name/id does not exist in the database.";
            let details = json!({ by.field: by.value, "organizationId": organization_id });
            self.log(message, details);
            bad_request(ERRORS.ROLE_NOT_FOUND)
        })
    }

    /// A role with its permissions as an object, and without the fields that are
    /// never returned.
    fn role_json(&self, role: OrganizationRole) -> Result<Value> {
        let permission: Value = serde_json::from_str(role.permission())?;
        let mut role = Value::from(self.adapter.role_output(role));
        role["permission"] = permission;
        Ok(role)
    }

    /// Fails when a role with this name is part of the configuration.
    fn check_predefined(&self, name: &str, taken: RawError) -> Result<()> {
        if !self.options.roles().contains_key(name) {
            return Ok(());
        }
        let message = format!("The role name \"{name}\" is taken by a pre-defined role.");
        self.log(&message, Value::Null);
        Err(bad_request(taken))
    }

    async fn check_name(&self, organization_id: &str, name: &str) -> Result<()> {
        let existing = self.find_role(organization_id, Where::eq("role", name));
        if existing.await?.is_none() {
            return Ok(());
        }
        let message = format!("The role name \"{name}\" is taken by a role in the database.");
        self.log(&message, json!({ "organizationId": organization_id }));
        Err(bad_request(ERRORS.ROLE_NAME_IS_ALREADY_TAKEN))
    }

    /// Fails unless the resources exist and the member has every permission,
    /// since nobody can give others more than they have.
    async fn check_permissions(
        &self,
        ac: &AccessControl,
        member: &Member,
        permissions: &Subset,
        purpose: &Purpose,
    ) -> Result<()> {
        let mut resources = permissions.keys();
        if !resources.all(|resource| ac.statements().contains_key(resource)) {
            let message = "The provided permission includes an invalid resource.";
            let provided: Vec<_> = permissions.keys().collect();
            let valid: Vec<_> = ac.statements().keys().collect();
            let details = json!({ "providedResources": provided, "validResources": valid });
            self.log(message, details);
            return Err(bad_request(ERRORS.INVALID_RESOURCE));
        }
        let mut missing = Vec::new();
        for (resource, actions) in permissions {
            for action in actions {
                let check = PermissionCheck {
                    organization_id: member.organization_id(),
                    role: member.role(),
                    options: &self.options,
                    permissions: Some(&statements! { resource => [action] }),
                    allow_creator_all_permissions: false,
                    use_memory_cache: true,
                };
                if !has_permission(check, &self.ctx).await? {
                    missing.push(format!("{resource}:{action}"));
                }
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let label = purpose.label;
        let message = format!(
            "The user is missing permissions necessary to {label} with those set of permissions."
        );
        self.log(&message, json!({ "missingPermissions": missing }));
        let body = json!({
            "message": purpose.not_allowed.message,
            "code": purpose.not_allowed.code,
            "missingPermissions": missing,
        });
        Err(ApiError::from_status(StatusCode::FORBIDDEN, Some(body)).into())
    }
}

/// The name or the id of a role.
fn name_or_id() -> Type {
    let non_empty = |name| object([required(name, Type::NonEmpty(None))]);
    Type::Union(vec![non_empty("roleName"), non_empty("roleId")])
}

/// A condition from the name or id, whichever the input has.
fn role_condition(name: Option<&str>, id: Option<&str>) -> Result<Where> {
    match (name, id) {
        (Some(name), _) => Ok(Where::eq("role", name)),
        (None, Some(id)) => Ok(Where::eq("id", id)),
        (None, None) => Err(bad_request(ERRORS.ROLE_NOT_FOUND)),
    }
}

fn create_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let additional = object_with([], options.additional_fields(ROLE));
    let route = Route::post("/organization/create-role")
        .input(
            Input::new()
                .body(object([
                    optional(ORGANIZATION_ID, Type::String),
                    required("role", Type::String),
                    required("permission", Type::permissions()),
                    optional("additionalFields", additional),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, create)
}

async fn create(call: Call) -> Result<Value> {
    let session = call.session()?;
    let ac = call.access_control()?;
    let id = call.organization_for(&CREATE, call.ctx.body.get(ORGANIZATION_ID), &session)?;
    let name = normalize_role_name(required_str(&call.ctx, "role"))?;
    call.check_predefined(&name, ERRORS.ROLE_NAME_IS_ALREADY_TAKEN)?;
    let member = call.member_for(&CREATE, &session, &id).await?;

    let maximum = &call
        .options
        .dynamic_access_control
        .maximum_roles_per_organization;
    if let Some(maximum) = maximum {
        let maximum = maximum.resolve(|| id.clone()).await?;
        let args = WhereArgs::new(ROLE, [Where::eq(ORGANIZATION_ID, id.as_str())]);
        let count = call.ctx.context.adapter.count(args).await?;
        if count >= maximum {
            let message = format!(
                "Failed to create a new role, the organization has too many roles. Maximum \
                 allowed roles is {maximum}."
            );
            call.log(
                &message,
                json!({ "organizationId": id, "rolesInDB": count }),
            );
            return Err(bad_request(ERRORS.TOO_MANY_ROLES));
        }
    }
    let permission = &call.ctx.body["permission"];
    let permissions: Statements = serde_json::from_value(permission.clone())?;
    call.check_permissions(ac, &member, &permissions, &CREATE)
        .await?;
    call.check_name(&id, &name).await?;

    let mut data = record! {
        "createdAt" => now(),
        "organizationId" => id,
        "permission" => permission.to_string(),
        "role" => name,
    };
    data.extend(record(&call.ctx.body["additionalFields"]));
    let args = CreateArgs::new(ROLE, data);
    let created = call.ctx.context.adapter.create(args).await?;
    let created = call.role_json(OrganizationRole(created))?;
    let statements = ac.new_role(permissions).statements;
    Ok(json!({ "success": true, "roleData": created, "statements": statements }))
}

fn delete_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let body = Type::All(vec![
        object([optional(ORGANIZATION_ID, Type::String)]),
        name_or_id(),
    ]);
    let route = Route::post("/organization/delete-role")
        .input(Input::new().body(body).headers())
        .with(session_middleware());
    endpoint(route, options, delete)
}

async fn delete(call: Call) -> Result<Value> {
    let session = call.session()?;
    let id = call.organization_for(&DELETE, call.ctx.body.get(ORGANIZATION_ID), &session)?;
    call.member_for(&DELETE, &session, &id).await?;
    let name = body_str(&call.ctx, "roleName");
    if let Some(name) = name {
        call.check_predefined(name, ERRORS.CANNOT_DELETE_A_PRE_DEFINED_ROLE)?;
    }
    let by = role_condition(name, body_str(&call.ctx, "roleId"))?;
    let role = call.require_role(&id, by.clone()).await?;

    let of_organization = Where::eq(ORGANIZATION_ID, id.as_str());
    let holders = [
        of_organization.clone(),
        Where::new("role", Operator::Contains, role.role()),
    ];
    let adapter = &call.ctx.context.adapter;
    let holders = adapter
        .find_many(FindManyArgs::new("member", holders))
        .await?;
    // For example, `admin` also finds members with the role `sub-admin`.
    let is_assigned = |member| has_role(Member(member).role(), role.role());
    if holders.into_iter().any(is_assigned) {
        let message = "Cannot delete a role that is assigned to members.";
        let details = json!({ "role": role.role(), "organizationId": id });
        call.log(message, details);
        return Err(bad_request(ERRORS.ROLE_IS_ASSIGNED_TO_MEMBERS));
    }
    adapter
        .delete(WhereArgs::new(ROLE, [of_organization, by]))
        .await?;
    Ok(json!({ "success": true }))
}

fn list_roles(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-roles")
        .input(
            Input::new()
                .query(object([optional(ORGANIZATION_ID, Type::String)]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = call.organization_for(&LIST, call.ctx.query.get(ORGANIZATION_ID), &session)?;
        call.member_for(&LIST, &session, &id).await?;
        let args = FindManyArgs::new(ROLE, [Where::eq(ORGANIZATION_ID, id)]);
        let roles = call.ctx.context.adapter.find_many(args).await?;
        let roles = roles
            .into_iter()
            .map(|role| call.role_json(OrganizationRole(role)));
        Ok(Value::Array(roles.collect::<Result<_>>()?))
    })
}

fn get_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let query = Type::All(vec![
        object([optional(ORGANIZATION_ID, Type::String)]),
        name_or_id(),
    ]);
    let route = Route::get("/organization/get-role")
        .input(Input::new().query(query).headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = call.organization_for(&READ, call.ctx.query.get(ORGANIZATION_ID), &session)?;
        call.member_for(&READ, &session, &id).await?;
        let name = query_str(&call.ctx, "roleName");
        let by = role_condition(name, query_str(&call.ctx, "roleId"))?;
        call.role_json(call.require_role(&id, by).await?)
    })
}

fn update_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let fields = [
        optional("permission", Type::permissions()),
        optional("roleName", Type::String),
    ];
    let data = object_with(fields, options.additional_fields(ROLE));
    let body = Type::All(vec![
        object([
            optional(ORGANIZATION_ID, Type::String),
            required("data", partial(data)),
        ]),
        name_or_id(),
    ]);
    let route = Route::post("/organization/update-role")
        .input(Input::new().body(body).headers())
        .with(session_middleware());
    endpoint(route, options, update)
}

async fn update(call: Call) -> Result<Value> {
    let session = call.session()?;
    let ac = call.access_control()?;
    let id = call.organization_for(&UPDATE, call.ctx.body.get(ORGANIZATION_ID), &session)?;
    let member = call.member_for(&UPDATE, &session, &id).await?;
    let name = body_str(&call.ctx, "roleName");
    let by = role_condition(name, body_str(&call.ctx, "roleId"))?;
    let mut role = call.require_role(&id, by.clone()).await?;

    let mut changes = record(&call.ctx.body["data"]);
    if let Some(permission) = changes.get_mut("permission") {
        let new = Value::from(permission.clone());
        let permissions: Statements = serde_json::from_value(new.clone())?;
        call.check_permissions(ac, &member, &permissions, &UPDATE)
            .await?;
        *permission = new.to_string().into();
    }
    let new_name = changes.shift_remove("roleName");
    let new_name = new_name.as_ref().and_then(DbValue::as_str);
    if let Some(name) = new_name.filter(|name| !name.is_empty()) {
        let name = normalize_role_name(name)?;
        call.check_predefined(&name, ERRORS.ROLE_NAME_IS_ALREADY_TAKEN)?;
        call.check_name(&id, &name).await?;
        changes.insert("role".to_owned(), name.into());
    }
    let conditions = [Where::eq(ORGANIZATION_ID, id), by];
    let args = UpdateArgs::new(ROLE, conditions, changes.clone());
    call.ctx.context.adapter.update_many(args).await?;
    role.extend(changes);
    Ok(json!({ "success": true, "roleData": call.role_json(role)? }))
}
