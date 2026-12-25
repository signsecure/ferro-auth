//! Who may manage resources.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;

use crate::error::unauthorized;
use crate::types::{OAuthOptions, ResourceAction, ResourcePrivilegesInput};
use crate::utils::current_session;

/// Fails if the signed-in user may not do `action`.
pub(crate) async fn assert_resource_privileges(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    action: ResourceAction,
    resource_id: Option<&str>,
) -> Result<()> {
    let session = current_session(ctx).await.ok_or_else(unauthorized)?;
    let Some(resource_privileges) = &opts.resource_privileges else {
        return Ok(());
    };
    let input = ResourcePrivilegesInput {
        headers: ctx.headers.clone(),
        action,
        user: Some(session.user),
        session: Some(session.session),
        resource_id: resource_id.map(str::to_owned),
    };
    if resource_privileges(input).await? == Some(true) {
        Ok(())
    } else {
        Err(unauthorized())
    }
}
