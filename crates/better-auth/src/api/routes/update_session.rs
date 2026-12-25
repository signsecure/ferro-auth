//! `POST /update-session`

use better_auth_core::error::{ApiError, BASE_ERROR_CODES};
use better_auth_core::types::{EndpointDef, SessionWithUser};
use chrono::Utc;
use http::StatusCode;
use serde_json::json;

use super::builder::{Route, bad_request, fail, require_session};
use super::session::{is_stateful, session_middleware};
use crate::api::validation::{Input, Type};
use crate::cookies::{delete_session_cookie, set_session_cookie};
use crate::db::{Action, body_record, parse_session_input, parse_session_output};

/// Changes additional fields of the current session.
pub fn update_session() -> EndpointDef {
    Route::post("/update-session")
        .operation("updateSession")
        .describe("Update the current session")
        .input(Input::new().body(Type::Record))
        .with(session_middleware())
        .handle(|ctx| async move {
            let current = require_session(&ctx)?;
            let options = &ctx.context.options;
            let body = body_record(&ctx.body)
                .ok_or_else(|| bad_request(BASE_ERROR_CODES.BODY_MUST_BE_AN_OBJECT))?;
            let mut changes = parse_session_input(options, &body, Action::Update).await?;
            if changes.is_empty() {
                let status = StatusCode::BAD_REQUEST;
                return Err(ApiError::with_message(status, "No fields to update").into());
            }
            let now = Utc::now();
            let additional = changes.clone();
            changes.insert("updatedAt".into(), now.into());
            let adapter = ctx.context.require_internal_adapter()?;
            let updated = adapter
                .update_session(&current.session.token, changes)
                .await?;
            let session = match updated {
                Some(session) => session,
                // The cached session was revoked. Writing it again would
                // extend it.
                None if is_stateful(&ctx) => {
                    delete_session_cookie(&ctx, false)?;
                    return Err(fail(
                        StatusCode::UNAUTHORIZED,
                        BASE_ERROR_CODES.FAILED_TO_GET_SESSION,
                    ));
                }
                None => {
                    let mut session = current.session;
                    session.updated_at = now;
                    for (name, value) in additional {
                        session.additional_fields.insert(name, value.into());
                    }
                    session
                }
            };
            let body = json!({ "session": parse_session_output(options, &session)? });
            let user = current.user;
            set_session_cookie(&ctx, SessionWithUser { session, user }, None).await?;
            Ok(body)
        })
}
