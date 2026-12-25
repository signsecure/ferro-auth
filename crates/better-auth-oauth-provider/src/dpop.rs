//! Helpers for DPoP-bound requests.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth::context::helpers::request_url;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::SecondaryStorage;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthContext, InternalAdapter};
use better_auth_oauth2::{
    DpopReplayAuthContext, DpopReplayReservation, DpopReplayReservations, DpopReplayStore,
    OAuth2Error, SecondaryStorageIncrement, create_dpop_replay_store_from_context,
};
use chrono::{DateTime, Utc};
use url::Url;

use crate::provider::lock;
use crate::utils::{get_auth_endpoint_url, header};

/// The DPoP proof of a request.
pub(crate) fn get_dpop_proof_jwt(ctx: &AuthEndpointContext) -> Option<&str> {
    header(&ctx.headers, "dpop")
}

/// The public URL of the endpoint that serves a request, which a DPoP proof
/// names. `path` is used when the request is not known.
pub(crate) fn get_endpoint_url(ctx: &AuthEndpointContext, path: &str) -> String {
    let base = get_auth_endpoint_url(&ctx.context, "");
    let requested = ctx.request.as_ref().and_then(|request| {
        let request_url = Url::parse(&request_url(request)).ok()?;
        let base_path = Url::parse(&base).ok()?;
        let base_path = base_path.path().trim_end_matches('/');
        let path = request_url.path().strip_prefix(base_path)?;
        path.starts_with('/').then(|| path.to_owned())
    });
    format!("{base}{}", requested.as_deref().unwrap_or(path))
}

/// Adds header names to an `Access-Control-Expose-Headers` value.
pub(crate) fn with_exposed_headers(exposed: &str, headers: &[&str]) -> String {
    let mut names: Vec<&str> = exposed
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    for header in headers {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(header)) {
            names.push(header);
        }
    }
    names.join(", ")
}

struct Reservations(Arc<dyn InternalAdapter>);

#[async_trait]
impl DpopReplayReservations for Reservations {
    async fn reserve_verification_value(
        &self,
        identifier: String,
        value: String,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, OAuth2Error> {
        self.0
            .reserve_verification_value(&identifier, &value, expires_at)
            .await
            .map_err(storage_error)
    }
}

struct Counter(Arc<dyn SecondaryStorage>);

#[async_trait]
impl SecondaryStorageIncrement for Counter {
    async fn increment(&self, key: String, ttl_seconds: i64) -> Result<i64, OAuth2Error> {
        let ttl = ttl_seconds.max(1).unsigned_abs();
        let count = self.0.increment(&key, ttl).await.map_err(storage_error)?;
        Ok(i64::try_from(count).unwrap_or(i64::MAX))
    }
}

fn storage_error(error: Error) -> OAuth2Error {
    OAuth2Error::InternalServerError(error.to_string())
}

/// The store that rejects DPoP proofs seen before, shared by every instance
/// that uses the same storage.
pub fn create_dpop_replay_store(ctx: &AuthContext) -> Result<Arc<dyn DpopReplayStore>> {
    let storage = ctx.secondary_storage.clone();
    Ok(create_dpop_replay_store_from_context(
        DpopReplayAuthContext {
            internal_adapter: Arc::new(Reservations(ctx.require_internal_adapter()?.clone())),
            secondary_storage: storage.map(|storage| Arc::new(Counter(storage)) as Arc<_>),
            store_in_database: ctx.options.verification.store_in_database == Some(true),
        },
    ))
}

/// Remembers what to reserve instead of reserving it.
#[derive(Default)]
pub(crate) struct DeferredReplayStore(Mutex<Option<DpopReplayReservation>>);

#[async_trait]
impl DpopReplayStore for DeferredReplayStore {
    async fn reserve(&self, reservation: DpopReplayReservation) -> Result<bool, OAuth2Error> {
        *lock(&self.0) = Some(reservation);
        Ok(true)
    }
}

impl DeferredReplayStore {
    /// Reserves the proof in the shared store. Returns `false` when it was
    /// used before.
    pub async fn commit(&self, ctx: &AuthContext) -> Result<bool> {
        let Some(mut reservation) = lock(&self.0).take() else {
            return Ok(true);
        };
        reservation.now = Utc::now();
        create_dpop_replay_store(ctx)?
            .reserve(reservation)
            .await
            .map_err(Error::other)
    }
}
