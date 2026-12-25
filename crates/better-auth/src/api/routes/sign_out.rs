//! `POST /sign-out`

use std::collections::HashSet;

use better_auth_core::error::{Error, Result};
use better_auth_core::types::{EndSessionUrlInput, EndpointDef, User};
use http::header::{HeaderValue, LOCATION};
use serde_json::{Value, json};
use url::Url;

use super::builder::{Ctx, Route, body_flag, body_str};
use crate::api::validation::{Input, Type, object, optional};
use crate::context::helpers::find_provider;
use crate::cookies::{delete_session_cookie, get_signed_cookie};

/// Ends the current session, and tells where to also end the session with the
/// provider the user signed in with.
pub fn sign_out() -> EndpointDef {
    Route::post("/sign-out")
        .operation("signOut")
        .describe("Sign out the current user")
        .input(
            Input::new()
                .optional_body(object([
                    optional("callbackURL", Type::String),
                    optional("disableRedirect", Type::Boolean),
                    optional("state", Type::String),
                ]))
                .headers(),
        )
        .handle(|ctx| Box::pin(end_session(ctx)))
}

async fn end_session(ctx: Ctx) -> Result<Value> {
    let context = &ctx.context;
    let logger = &context.logger;
    let token = get_signed_cookie(&ctx, &context.auth_cookies.session_token.name);
    let mut current = None;
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        let adapter = context.require_internal_adapter()?;
        // The cookies go in any case.
        current = adapter.find_session(&token).await.unwrap_or_else(|error| {
            logger.error("Failed to read session from database", &[error.into()]);
            None
        });
        if let Err(error) = adapter.delete_session(&token).await {
            logger.error("Failed to delete session from database", &[error.into()]);
        }
    }
    delete_session_cookie(&ctx, false)?;

    let url = match current {
        Some(current) => provider_logout_url(&ctx, &current.user).await,
        None => Ok(None),
    };
    let url = url.unwrap_or_else(|error| {
        logger.error("Failed to create provider logout URL", &[error.into()]);
        None
    });
    let Some(url) = url else {
        return Ok(json!({ "success": true }));
    };
    let redirects = body_flag(&ctx, "disableRedirect") != Some(true);
    if redirects && let Ok(location) = HeaderValue::try_from(url.as_str()) {
        ctx.set_header(LOCATION, location);
    }
    Ok(json!({ "success": true, "url": url.as_str(), "redirect": redirects }))
}

/// Where the provider the user signed in with last ends its session.
async fn provider_logout_url(ctx: &Ctx, user: &User) -> Result<Option<Url>> {
    let context = &ctx.context;
    let mut accounts = context
        .require_internal_adapter()?
        .find_accounts(&user.id)
        .await?;
    accounts.sort_by_key(|account| std::cmp::Reverse(account.updated_at));
    let mut seen = HashSet::new();
    for account in accounts {
        let Some(provider) = find_provider(context, &account.provider_id) else {
            continue;
        };
        if !seen.insert(account.provider_id.clone()) {
            continue;
        }
        let post_logout_redirect_uri = match body_str(ctx, "callbackURL") {
            Some(url) => {
                let base_url = Url::parse(&context.base_url).map_err(Error::other)?;
                Some(base_url.join(url).map_err(Error::other)?.into())
            }
            None => None,
        };
        let input = EndSessionUrlInput {
            id_token: account.id_token,
            post_logout_redirect_uri,
            state: ctx.body["state"].as_str().map(str::to_owned),
        };
        match provider.create_end_session_url(input).await {
            Ok(None) => {}
            Ok(url) => return Ok(url),
            Err(error) => {
                let id = &account.provider_id;
                let message = format!("Failed to create logout URL for provider \"{id}\"");
                context.logger.error(&message, &[error.into()]);
            }
        }
    }
    Ok(None)
}
