//! State of the authorization that a request belongs to.

use std::sync::LazyLock;

use better_auth_core::context::{RequestState, define_request_state};
use better_auth_core::error::Result;
use chrono::{DateTime, Utc};

/// The authorization request a call continues.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OAuthProviderState {
    /// The query of the authorization request, without its signature.
    pub query: Option<String>,
    /// When the query was signed.
    pub signed_query_issued_at: Option<DateTime<Utc>>,
    /// The session that finished the page after login.
    pub post_login_cleared_for_session: Option<String>,
}

impl std::fmt::Debug for OAuthProviderState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cleared = self.post_login_cleared_for_session.as_ref();
        f.debug_struct("OAuthProviderState")
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("signed_query_issued_at", &self.signed_query_issued_at)
            .field(
                "post_login_cleared_for_session",
                &cleared.map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

static OAUTH_STATE: LazyLock<RequestState<Option<OAuthProviderState>>> =
    LazyLock::new(|| define_request_state(|| async { Ok(None) }));

/// The authorization request the current call continues, if any.
pub async fn get_oauth_provider_state() -> Result<Option<OAuthProviderState>> {
    OAUTH_STATE.get().await
}

pub(crate) fn set_oauth_provider_state(state: OAuthProviderState) -> Result<()> {
    OAUTH_STATE.set(Some(state))
}
