//! Protected resources and what tokens for them may contain.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{
    CreateArgs, FindManyArgs, FindOneArgs, Operator, UpdateArgs, Where,
};
use better_auth_core::db::{DbRecord, DbValue, from_record, to_record};
use better_auth_core::env::logger;
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_core::types::AuthContext;
use better_auth_plugins_auth::jwt::Algorithm;
use chrono::Utc;
use regex::Regex;
use serde_json::{Value, json};

use crate::error::bad_request;
use crate::provider::lock;
use crate::types::zod::resource_uri_schema;
use crate::types::{
    Claims, OAuthOptions, OAuthResource, OAuthResourceInput, Provider, ResourceSeedMode,
    ResourceSeedScope,
};
use crate::utils::{find_all, form_params, non_empty, to_audience_claim, unique};

/// The algorithms a resource can ask tokens to be signed with.
pub const JWS_ALGORITHMS: [&str; 5] = ["EdDSA", "ES256", "ES512", "PS256", "RS256"];

/// Tokens with more audiences than this are not looked up.
const MAX_AUD_VALUES: usize = 64;

const RESOURCE: &str = "oauthResource";
const CLIENT_RESOURCE: &str = "oauthClientResource";

pub(crate) fn parse_algorithm(name: &str) -> Option<Algorithm> {
    serde_json::from_value(name.into()).ok()
}

async fn check_identifier(opts: &OAuthOptions, identifier: &str) -> Result<Option<String>> {
    if let Some(validate) = &opts.identifier_validator {
        let is_valid = validate(identifier.to_owned()).await?;
        return Ok(
            (!is_valid).then(|| format!("resource identifier {identifier} failed validation"))
        );
    }
    let parsed = resource_uri_schema().parse(Some(&identifier.into()));
    Ok(parsed.err().map(|issues| {
        let reason = issues
            .first()
            .map_or("not an absolute URI", |issue| issue.message.as_str());
        format!("resource identifier {identifier} is invalid: {reason}")
    }))
}

pub(crate) async fn assert_identifier_valid(opts: &OAuthOptions, identifier: &str) -> Result<()> {
    match check_identifier(opts, identifier).await? {
        Some(reason) => Err(bad_request("invalid_target", reason)),
        None => Ok(()),
    }
}

/// What the requested resources require of a token.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedResourcePolicy {
    pub audience: Vec<String>,
    /// The lifetime of access tokens in seconds.
    pub access_token_ttl: Option<i64>,
    /// The lifetime of refresh tokens in seconds.
    pub refresh_token_ttl: Option<i64>,
    pub signing_algorithm: Option<String>,
    pub signing_key_id: Option<String>,
    pub custom_claims: Claims,
    pub requires_dpop: bool,
    pub effective_scopes: Vec<String>,
}

impl ResolvedResourcePolicy {
    pub fn audience_claim(&self) -> Option<Value> {
        to_audience_claim(&self.audience)
    }
}

/// Every `resource` parameter of a form body. The parsed body only has the
/// last one.
pub(crate) fn extract_repeated_resource_from_form(
    ctx: &AuthEndpointContext,
) -> Option<Vec<String>> {
    let form = form_params(ctx)?;
    let resources = form
        .get_all("resource")
        .into_iter()
        .filter(|resource| !resource.is_empty())
        .map(str::to_owned)
        .collect();
    non_empty(resources)
}

/// Whether every audience of a token is a known resource or one of
/// `implicit`.
pub(crate) async fn is_audience_claim_allowed(
    ctx: &AuthContext,
    provider: &Provider,
    audience: Option<&Value>,
    implicit: &str,
) -> Result<bool> {
    let audiences = match audience {
        None => return Ok(true),
        Some(Value::Array(values)) if values.len() > MAX_AUD_VALUES => return Ok(false),
        Some(Value::Array(values)) => values.iter().collect(),
        Some(value) => vec![value],
    };
    for audience in audiences {
        let Some(audience) = audience.as_str() else {
            return Ok(false);
        };
        if audience != implicit && get_resource(ctx, provider, audience).await?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn single_pin<'a>(
    pins: impl Iterator<Item = Option<&'a String>>,
    conflict: &str,
) -> Result<Option<String>> {
    let pins = unique(pins.flatten().filter(|pin| !pin.is_empty()));
    match pins.as_slice() {
        [] => Ok(None),
        [pin] => Ok(Some(pin.clone())),
        _ => Err(bad_request("invalid_request", conflict)),
    }
}

/// Combines the policies of the requested resources.
pub(crate) async fn resolve_resource_policy(
    ctx: &AuthContext,
    provider: &Provider,
    resources: Option<&[String]>,
    client_id: &str,
    requested_scopes: &[String],
) -> Result<ResolvedResourcePolicy> {
    let mut effective_scopes = requested_scopes.to_vec();
    let requested = resources.unwrap_or_default();
    let requested = unique(requested.iter().filter(|resource| !resource.is_empty()));
    if requested.is_empty() {
        return Ok(ResolvedResourcePolicy {
            effective_scopes,
            ..ResolvedResourcePolicy::default()
        });
    }
    let user_info = format!("{}/oauth2/userinfo", ctx.base_url);
    let mut rows = Vec::new();
    for identifier in &requested {
        if *identifier == user_info {
            continue;
        }
        let row = get_resource(ctx, provider, identifier)
            .await?
            .ok_or_else(|| {
                bad_request(
                    "invalid_target",
                    format!("requested resource {identifier} is not configured"),
                )
            })?;
        if row.disabled == Some(true) {
            return Err(bad_request(
                "invalid_target",
                format!("requested resource {identifier} is disabled"),
            ));
        }
        rows.push(row);
    }
    if enforces_per_client_resources(provider) && !rows.is_empty() {
        assert_client_linked(ctx, client_id, &rows).await?;
    }
    for row in &rows {
        let Some(allowed) = &row.allowed_scopes else {
            continue;
        };
        effective_scopes.retain(|scope| allowed.contains(scope));
        if effective_scopes.is_empty() {
            return Err(bad_request(
                "invalid_scope",
                format!(
                    "none of the requested scopes are allowed for resource {}",
                    row.identifier
                ),
            ));
        }
    }
    let signing_algorithm = single_pin(
        rows.iter().map(|row| row.signing_algorithm.as_ref()),
        "multi-resource request has conflicting signingAlgorithm pins; a single JWS signature cannot satisfy multiple algorithms",
    )?;
    let signing_key_id = single_pin(
        rows.iter().map(|row| row.signing_key_id.as_ref()),
        "multi-resource request has conflicting signingKeyId pins; a single JWS signature cannot satisfy multiple key ids",
    )?;
    let mut audience = requested;
    if effective_scopes.iter().any(|scope| scope == "openid") {
        audience.push(user_info);
    }
    Ok(ResolvedResourcePolicy {
        audience: unique(audience),
        access_token_ttl: rows.iter().filter_map(|row| row.access_token_ttl).min(),
        refresh_token_ttl: rows.iter().filter_map(|row| row.refresh_token_ttl).min(),
        signing_algorithm,
        signing_key_id,
        custom_claims: merge_custom_claims(rows.iter()),
        requires_dpop: rows
            .iter()
            .any(|row| row.dpop_bound_access_tokens_required == Some(true)),
        effective_scopes,
    })
}

fn merge_custom_claims<'a>(rows: impl Iterator<Item = &'a OAuthResource>) -> Claims {
    let mut merged = Claims::new();
    for row in rows {
        if let Some(Value::Object(claims)) = &row.custom_claims {
            merged.extend(claims.clone());
        }
    }
    merged
}

async fn assert_client_linked(
    ctx: &AuthContext,
    client_id: &str,
    resources: &[OAuthResource],
) -> Result<()> {
    let identifiers: Vec<String> = resources
        .iter()
        .map(|resource| resource.identifier.clone())
        .collect();
    let links = ctx
        .adapter
        .find_many(find_all(
            CLIENT_RESOURCE,
            [
                Where::eq("clientId", client_id),
                Where::new("resourceId", Operator::In, identifiers),
            ],
        ))
        .await?;
    let linked: HashSet<_> = links
        .iter()
        .filter_map(|link| link.get("resourceId")?.as_str())
        .collect();
    let unlinked: Vec<_> = resources
        .iter()
        .map(|resource| resource.identifier.as_str())
        .filter(|identifier| !linked.contains(identifier))
        .collect();
    if unlinked.is_empty() {
        return Ok(());
    }
    Err(bad_request(
        "invalid_target",
        format!(
            "client {client_id} is not linked to resource(s) {}",
            unlinked.join(", ")
        ),
    ))
}

pub(crate) async fn is_client_linked_to_any_resource(
    ctx: &AuthContext,
    client_id: &str,
    identifiers: &[String],
) -> Result<bool> {
    if identifiers.is_empty() {
        return Ok(false);
    }
    let mut query = FindManyArgs::new(
        CLIENT_RESOURCE,
        [
            Where::eq("clientId", client_id),
            Where::new("resourceId", Operator::In, identifiers.to_vec()),
        ],
    );
    query.limit = Some(1);
    Ok(!ctx.adapter.find_many(query).await?.is_empty())
}

/// The merged custom claims of resources.
pub(crate) async fn get_resource_custom_claims(
    ctx: &AuthContext,
    identifiers: &[String],
) -> Result<Claims> {
    if identifiers.is_empty() {
        return Ok(Claims::new());
    }
    let filter = Where::new("identifier", Operator::In, identifiers.to_vec());
    let rows = ctx.adapter.find_many(find_all(RESOURCE, [filter])).await?;
    let mut by_identifier = HashMap::new();
    for row in rows {
        let row: OAuthResource = from_record(row)?;
        by_identifier.insert(row.identifier.clone(), row);
    }
    Ok(merge_custom_claims(
        identifiers.iter().filter_map(|id| by_identifier.get(id)),
    ))
}

/// Whether clients can only use resources linked to them.
pub(crate) fn enforces_per_client_resources(opts: &OAuthOptions) -> bool {
    opts.enforce_per_client_resources.unwrap_or(true)
}

/// Forgets a cached resource after it changed.
pub(crate) fn invalidate_resource_cache(provider: &Provider, identifier: &str) {
    provider.cached_resource_rows().remove(identifier);
}

/// Finds a resource by its identifier.
pub(crate) async fn get_resource(
    ctx: &AuthContext,
    provider: &Provider,
    identifier: &str,
) -> Result<Option<OAuthResource>> {
    Box::pin(seed_resources_once(ctx, provider)).await?;
    let is_cached = provider.cached_resources.iter().any(|id| id == identifier);
    if is_cached && let Some(resource) = provider.cached_resource_rows().get(identifier) {
        return Ok(Some(resource.clone()));
    }
    let resource: Option<OAuthResource> = ctx
        .adapter
        .find_one(FindOneArgs::new(
            RESOURCE,
            [Where::eq("identifier", identifier)],
        ))
        .await?
        .map(from_record)
        .transpose()?;
    if is_cached && let Some(resource) = &resource {
        provider
            .cached_resource_rows()
            .insert(identifier.to_owned(), resource.clone());
    }
    Ok(resource)
}

/// A new row for a resource.
pub(crate) fn resource_row(input: &OAuthResourceInput) -> Result<DbRecord> {
    let now = Utc::now();
    let mut row = to_record(&OAuthResource {
        identifier: input.identifier.clone(),
        name: input.name.clone().unwrap_or(input.identifier.clone()),
        access_token_ttl: input.access_token_ttl,
        refresh_token_ttl: input.refresh_token_ttl,
        signing_algorithm: input.signing_algorithm.clone(),
        signing_key_id: input.signing_key_id.clone(),
        allowed_scopes: input.allowed_scopes.clone(),
        custom_claims: input.custom_claims.clone().map(Value::Object),
        dpop_bound_access_tokens_required: Some(
            input.dpop_bound_access_tokens_required.unwrap_or_default(),
        ),
        disabled: Some(input.disabled.unwrap_or_default()),
        policy_version: Some(1),
        metadata: input.metadata.clone().map(Value::Object),
        ..OAuthResource::default()
    })?;
    row.shift_remove("id");
    row.insert("createdAt".into(), now.into());
    row.insert("updatedAt".into(), now.into());
    Ok(row)
}

fn seed_update(input: &OAuthResourceInput, mode: ResourceSeedMode) -> Result<DbRecord> {
    if mode == ResourceSeedMode::Overwrite {
        let mut row = resource_row(input)?;
        row.shift_remove("identifier");
        row.shift_remove("createdAt");
        return Ok(row);
    }
    let mut update = to_record(input)?;
    update.shift_remove("identifier");
    update.insert("updatedAt".into(), Utc::now().into());
    Ok(update)
}

/// Logs why resources could not be stored at startup. A database that is not
/// migrated yet is expected.
pub(crate) fn log_startup_seed_failure(ctx: &AuthContext, error: better_auth_core::error::Error) {
    static MISSING_TABLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)no such table|relation.*does not exist|table.*does(?: not|n'?t) exist|model.*(?:does not exist|was not found in the schema)")
            .expect("valid pattern")
    });
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error.inner());
    for _ in 0..5 {
        let Some(cause) = current else { break };
        if MISSING_TABLE.is_match(&cause.to_string()) {
            ctx.logger.debug(
                "oauth-provider: oauthResource table not yet created; deferring resource seed to first access.",
                &[],
            );
            return;
        }
        current = cause.source();
    }
    ctx.logger.error(
        "oauth-provider: could not seed `resources` at startup; retrying on first resource access.",
        &[error.into()],
    );
}

/// Stores the configured resources.
///
/// Skips the inputs `is_complete` accepts and calls `on_seeded` for each
/// stored one.
pub async fn seed_resources(
    ctx: &AuthContext,
    opts: &OAuthOptions,
    is_complete: &(dyn Fn(&OAuthResourceInput) -> bool + Send + Sync),
    on_seeded: &(dyn Fn(&OAuthResourceInput) + Send + Sync),
) -> Result<()> {
    let mode = opts.resource_seed_mode;
    for configured in &opts.resources {
        if is_complete(configured) {
            continue;
        }
        if let Some(reason) = check_identifier(opts, &configured.identifier).await? {
            logger().warn(
                &format!(
                    "oauth-provider: skipping resource seed for {} — {reason}",
                    configured.identifier
                ),
                &[],
            );
            continue;
        }
        let mut input = configured.clone();
        if let Some(algorithm) = &configured.signing_algorithm
            && !JWS_ALGORITHMS.contains(&algorithm.as_str())
        {
            logger().warn(
                &format!(
                    "oauth-provider: dropping unsupported signingAlgorithm \"{algorithm}\" for resource {} — must be one of {}. Continuing without an algorithm override.",
                    input.identifier,
                    JWS_ALGORITHMS.join(", ")
                ),
                &[],
            );
            input.signing_algorithm = None;
        }
        let filter = || [Where::eq("identifier", input.identifier.as_str())];
        let find = || ctx.adapter.find_one(FindOneArgs::new(RESOURCE, filter()));
        if find().await?.is_none() {
            let created = ctx
                .adapter
                .create(CreateArgs {
                    model: RESOURCE.into(),
                    data: resource_row(&input)?,
                    select: None,
                    force_allow_id: false,
                })
                .await;
            let Err(error) = created else {
                on_seeded(configured);
                continue;
            };
            // Another process may have stored it in the meantime.
            if !matches!(find().await, Ok(Some(_))) {
                return Err(error);
            }
        }
        if mode != ResourceSeedMode::InsertOnly {
            if is_complete(configured) {
                continue;
            }
            ctx.adapter
                .update(UpdateArgs::new(
                    RESOURCE,
                    filter(),
                    seed_update(&input, mode)?,
                ))
                .await?;
        }
        on_seeded(configured);
    }
    Ok(())
}

static SEEDED_ENTRIES: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Forgets which resources this process stored.
#[doc(hidden)]
pub fn reset_seed_state_for_tests() {
    lock(&SEEDED_ENTRIES).clear();
}

/// Stores the configured resources unless that already happened.
pub async fn seed_resources_once(ctx: &AuthContext, provider: &Provider) -> Result<()> {
    if provider.resources.is_empty() {
        return Ok(());
    }
    if provider.resource_seed_scope == ResourceSeedScope::Process {
        let model = provider
            .schema
            .as_ref()
            .and_then(|schema| schema.get(RESOURCE)?.model_name.clone())
            .unwrap_or_else(|| RESOURCE.to_owned());
        let mode = match provider.resource_seed_mode {
            ResourceSeedMode::InsertOnly => "insertOnly",
            ResourceSeedMode::Merge => "merge",
            ResourceSeedMode::Overwrite => "overwrite",
        };
        let key = move |input: &OAuthResourceInput| json!([model, mode, input]).to_string();
        return seed_resources(
            ctx,
            provider,
            &|input| lock(&SEEDED_ENTRIES).contains(&key(input)),
            &|input| {
                lock(&SEEDED_ENTRIES).insert(key(input));
            },
        )
        .await;
    }
    let adapter = &ctx.adapter;
    if provider.is_seeded(adapter) {
        return Ok(());
    }
    seed_resources(ctx, provider, &|_| provider.is_seeded(adapter), &|_| {}).await?;
    provider.set_seeded(adapter);
    Ok(())
}

/// Tells whether clients need a link to each resource and why.
pub(crate) fn enforcement_message(opts: &OAuthOptions) -> String {
    let source = if opts.enforce_per_client_resources.is_some() {
        "explicit"
    } else {
        "default"
    };
    format!(
        "oauth-provider: enforcePerClientResources resolved to {} ({source})",
        enforces_per_client_resources(opts)
    )
}

/// Links a client to resources it is not linked to yet.
pub(crate) fn client_resource_row(client_id: &str, resource_id: &str) -> DbRecord {
    record! {
        "clientId" => client_id,
        "resourceId" => resource_id,
        "createdAt" => Utc::now(),
        "metadata" => DbValue::Null,
    }
}
