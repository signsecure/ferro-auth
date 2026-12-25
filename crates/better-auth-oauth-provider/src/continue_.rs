//! The endpoint pages call when they are done.

use better_auth_core::error::Result;
use serde_json::Value;

use crate::authorize::{AuthorizeSettings, resume_authorization};
use crate::error::bad_request;
use crate::state::get_oauth_provider_state;
use crate::types::{Provider, SharedContext};
use crate::utils::params::SearchParams;
use crate::utils::{body_fields, current_session, remove_prompt_from_query};

/// Resumes the authorization after an account was selected or created, or
/// after the page that follows the login.
pub(crate) async fn continue_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let body = body_fields(ctx);
    let is_set = |name: &str| body.get(name) == Some(&Value::Bool(true));
    let finished_prompt = if is_set("selected") {
        Some("select_account")
    } else if is_set("created") {
        Some("create")
    } else if is_set("postLogin") {
        None
    } else {
        return Err(bad_request("invalid_request", "Missing parameters"));
    };
    let state = get_oauth_provider_state().await?.unwrap_or_default();
    let query = match state.query.as_deref() {
        Some(query) if !query.is_empty() => SearchParams::parse(query),
        _ => return Err(bad_request("invalid_request", "missing oauth query")),
    };
    if let Some(prompt) = finished_prompt {
        let query = remove_prompt_from_query(&query, prompt);
        let settings = AuthorizeSettings::default();
        return resume_authorization(ctx, provider, &query, settings, true).await;
    }
    let session = current_session(ctx).await;
    let settings = AuthorizeSettings {
        post_login: session.is_some_and(|session| {
            state.post_login_cleared_for_session.as_deref() == Some(session.session.id.as_str())
        }),
        is_post_login_continuation: true,
        ..AuthorizeSettings::default()
    };
    resume_authorization(ctx, provider, &query, settings, true).await
}
