//! The consent endpoint, which the consent page calls.

use better_auth_core::db::adapter::{CreateArgs, UpdateArgs, Where};
use better_auth_core::error::Result;
use better_auth_core::record;
use chrono::Utc;
use serde_json::{Value, json};

use crate::authorize::{
    AuthorizeSettings, ResponseMode, format_error_url, get_error_url, get_issuer,
    resolve_trusted_redirect_uri, resume_authorization,
};
use crate::claims_request::{
    filter_claims_request_user_info_claims, get_requested_user_info_claims,
};
use crate::error::{bad_request, unauthorized};
use crate::standard_claims::get_supported_claims;
use crate::state::get_oauth_provider_state;
use crate::types::{Provider, SharedContext};
use crate::utils::params::SearchParams;
use crate::utils::{
    body_fields, current_session, find_consent, from_seconds, get_consent_reference_id,
    insert_list, is_session_fresh_for_signed_query, non_empty, parse_prompt,
    remove_max_age_from_query, remove_prompt_from_query, split_scopes,
};

/// Stores what the user decided and resumes the authorization.
pub(crate) async fn consent_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let state = get_oauth_provider_state().await?.unwrap_or_default();
    let mut query = match state.query.as_deref() {
        Some(query) if !query.is_empty() => SearchParams::parse(query),
        _ => return Err(bad_request("invalid_request", "missing oauth query")),
    };
    let body = body_fields(ctx);
    let requested_scopes = query.get("scope").map(split_scopes).unwrap_or_default();
    let supported_claims = get_supported_claims(provider);
    let claims_param = query.get("claims").map(Value::from);
    let requested_claims =
        get_requested_user_info_claims(claims_param.as_ref(), Some(&supported_claims));
    let client_id = match query.get("client_id") {
        Some(client_id) if !client_id.is_empty() => client_id.to_owned(),
        _ => return Err(bad_request("invalid_client", "client_id is required")),
    };

    let accepted_scopes = body
        .get("scope")
        .and_then(Value::as_str)
        .filter(|scope| !scope.is_empty())
        .map(split_scopes);
    if let Some(accepted) = &accepted_scopes
        && !accepted
            .iter()
            .all(|scope| requested_scopes.contains(scope))
    {
        return Err(bad_request(
            "invalid_request",
            "Scope not originally requested",
        ));
    }
    let accepted_claims = body
        .get("claims")
        .map(|claims| get_requested_user_info_claims(Some(claims), Some(&supported_claims)));
    if let Some(accepted) = &accepted_claims
        && !accepted
            .iter()
            .all(|claim| requested_claims.contains(claim))
    {
        return Err(bad_request(
            "invalid_request",
            "Claim not originally requested",
        ));
    }

    if body.get("accept") != Some(&Value::Bool(true)) {
        const ERROR: &str = "access_denied";
        const DESCRIPTION: &str = "User denied access";
        let redirect_uri = resolve_trusted_redirect_uri(
            ctx,
            provider,
            Some(&client_id),
            query.get("redirect_uri"),
        );
        let url = match redirect_uri.await {
            Some(redirect_uri) => format_error_url(
                &redirect_uri,
                ERROR,
                DESCRIPTION,
                query.get("state"),
                Some(&get_issuer(&ctx.context, provider)),
                ResponseMode::Query,
            )?,
            None => get_error_url(&ctx.context, ERROR, DESCRIPTION)?,
        };
        return Ok(json!({ "redirect": true, "url": url }));
    }

    let session = current_session(ctx).await.ok_or_else(unauthorized)?;
    let has_login_prompt = parse_prompt(query.get("prompt").unwrap_or_default()).contains(&"login");
    let is_fresh = is_session_fresh_for_signed_query(
        Some(session.session.created_at),
        state.signed_query_issued_at,
    );
    if has_login_prompt && !is_fresh {
        let settings = AuthorizeSettings::default();
        return resume_authorization(ctx, provider, &query, settings, true).await;
    }

    let has_accepted_scopes = accepted_scopes.is_some();
    let scopes = accepted_scopes.unwrap_or(requested_scopes);
    let claims = accepted_claims.clone().unwrap_or(requested_claims);
    let reference_id = get_consent_reference_id(provider, &session, &scopes).await?;
    let existing = find_consent(ctx, &client_id, &session.user.id, reference_id.as_deref()).await?;
    let now = from_seconds(Utc::now().timestamp());
    let resources = query.get_all("resource");
    let resources = non_empty(resources.into_iter().map(str::to_owned).collect());
    let mut consent = record! {
        "scopes" => scopes.clone(),
        "requestedUserInfoClaims" => claims.clone(),
        "updatedAt" => now,
    };
    insert_list(&mut consent, "resources", resources.as_deref());
    let adapter = &ctx.context.adapter;
    match existing {
        Some(existing) => {
            let filter = [Where::eq("id", existing.id.as_str())];
            adapter
                .update(UpdateArgs::new("oauthConsent", filter, consent))
                .await?;
        }
        None => {
            consent.insert("clientId".into(), client_id.into());
            consent.insert("userId".into(), session.user.id.as_str().into());
            consent.insert("referenceId".into(), reference_id.into());
            consent.insert("createdAt".into(), now.into());
            adapter
                .create(CreateArgs {
                    model: "oauthConsent".into(),
                    data: consent,
                    select: None,
                    force_allow_id: false,
                })
                .await?;
        }
    }

    if has_accepted_scopes {
        query.set("scope", scopes.join(" "));
    }
    if accepted_claims.is_some() {
        match filter_claims_request_user_info_claims(claims_param.as_ref(), &claims) {
            Some(request) => query.set("claims", Value::Object(request).to_string()),
            None => query.delete("claims"),
        }
    }
    let mut query = remove_prompt_from_query(&query, "consent");
    if has_login_prompt {
        query = remove_prompt_from_query(&query, "login");
        query = remove_max_age_from_query(&query);
    }
    let settings = AuthorizeSettings {
        post_login: state
            .post_login_cleared_for_session
            .is_some_and(|id| id == session.session.id),
        ..AuthorizeSettings::default()
    };
    resume_authorization(ctx, provider, &query, settings, true).await
}
