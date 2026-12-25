//! Organization-owned API key authorization.

use better_auth_access::Subset;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{FindOneArgs, Where};
use better_auth_core::error::{ApiError, Result};
use better_auth_plugins_org::organization::{OrganizationPlugin, PermissionCheck, has_permission};
use http::StatusCode;

use crate::error_codes::API_KEY_ERROR_CODES;

/// Permission actions for organization-owned API keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyPermissionAction {
    Create,
    Read,
    Update,
    Delete,
}

impl ApiKeyPermissionAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Checks whether `user_id` is a member of `organization_id` with permission to
/// perform `required_action` on organization API keys.
pub async fn check_org_api_key_permission(
    ctx: &AuthEndpointContext,
    user_id: &str,
    organization_id: &str,
    required_action: ApiKeyPermissionAction,
) -> Result<()> {
    let Some(org_plugin) = ctx.context.get_plugin_as::<OrganizationPlugin>() else {
        return Err(ApiError::from(
            StatusCode::INTERNAL_SERVER_ERROR,
            API_KEY_ERROR_CODES.ORGANIZATION_PLUGIN_REQUIRED,
        )
        .into());
    };

    let member = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            "member",
            [
                Where::eq("userId", user_id),
                Where::eq("organizationId", organization_id),
            ],
        ))
        .await?;

    let Some(member) = member else {
        return Err(ApiError::from(
            StatusCode::FORBIDDEN,
            API_KEY_ERROR_CODES.USER_NOT_MEMBER_OF_ORGANIZATION,
        )
        .into());
    };

    let role = member
        .get("role")
        .and_then(DbValue::as_str)
        .unwrap_or_default();

    let mut permissions = Subset::new();
    permissions.insert(
        "apiKey".to_owned(),
        vec![required_action.as_str().to_owned()],
    );

    let allowed = has_permission(
        PermissionCheck {
            organization_id,
            role,
            options: org_plugin.organization_options(),
            permissions: Some(&permissions),
            allow_creator_all_permissions: true,
            use_memory_cache: false,
        },
        ctx,
    )
    .await
    .unwrap_or(false);

    if !allowed {
        return Err(ApiError::from(
            StatusCode::FORBIDDEN,
            API_KEY_ERROR_CODES.INSUFFICIENT_API_KEY_PERMISSIONS,
        )
        .into());
    }

    Ok(())
}
