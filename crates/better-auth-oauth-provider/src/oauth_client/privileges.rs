//! Who may manage clients.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::SessionWithUser;

use crate::error::unauthorized;
use crate::types::{
    Client, ClientAction, ClientPrivilegesInput, ClientReferenceInput, OAuthOptions,
};
use crate::utils::current_session;

/// Returns the session if its user may do `action`.
pub(crate) async fn assert_client_privileges(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    action: ClientAction,
    client_id: Option<&str>,
) -> Result<SessionWithUser> {
    let session = current_session(ctx).await.ok_or_else(unauthorized)?;
    let is_allowed = match &opts.client_privileges {
        None => action != ClientAction::ConfigureClientCredentialsScopes,
        Some(client_privileges) => {
            let input = ClientPrivilegesInput {
                headers: ctx.headers.clone(),
                action,
                user: Some(session.user.clone()),
                session: Some(session.session.clone()),
                client_id: client_id.map(str::to_owned),
            };
            client_privileges(input).await? == Some(true)
        }
    };
    if is_allowed {
        Ok(session)
    } else {
        Err(unauthorized())
    }
}

/// The reference that owns the clients of a user.
pub(crate) async fn get_client_reference(
    opts: &OAuthOptions,
    session: &SessionWithUser,
) -> Result<Option<String>> {
    let Some(client_reference) = &opts.client_reference else {
        return Ok(None);
    };
    let input = ClientReferenceInput {
        user: Some(session.user.clone()),
        session: Some(session.session.clone()),
    };
    let reference = client_reference(input).await?;
    Ok(reference.filter(|reference| !reference.is_empty()))
}

/// Whether a client belongs to the user or to their reference.
pub(crate) async fn owns_client(
    opts: &OAuthOptions,
    session: &SessionWithUser,
    client: &Client,
) -> Result<bool> {
    if let Some(user_id) = client.user_id.as_deref().filter(|id| !id.is_empty()) {
        return Ok(user_id == session.user.id);
    }
    let Some(owner) = client.reference_id.as_deref().filter(|id| !id.is_empty()) else {
        return Ok(false);
    };
    let reference = get_client_reference(opts, session).await?;
    Ok(reference.as_deref() == Some(owner))
}
