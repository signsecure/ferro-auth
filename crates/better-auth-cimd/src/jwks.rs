//! Key discovery for clients using private_key_jwt.
use crate::*;
use better_auth_oauth2::{JWKS_CACHE_TTL_MS, JWKS_MAX_STALE_MS, JWKS_REFETCH_COOLDOWN_MS, Jwks};
use http::{HeaderMap, Method};
use indexmap::IndexMap;
use std::sync::Mutex;
use tokio::{sync::watch, time::Instant};

type Flight = watch::Receiver<Option<Result<Jwks>>>;
#[derive(Default)]
struct KeyState {
    cached: Option<(Instant, Jwks)>,
    flight: Option<Flight>,
    starts: u64,
    started: bool,
    last_refresh: Option<Instant>,
    failure: Option<(Instant, CimdError)>,
}
impl KeyState {
    fn fallback(&self, err: CimdError, o: &CimdOptions) -> Result<Jwks> {
        if let Some((at, set)) = &self.cached {
            let age = at.elapsed();
            if age < Duration::from_millis(JWKS_MAX_STALE_MS)
                || (err.is_transient()
                    && o.metadata_stale_if_error.is_some_and(|limit| age <= limit))
            {
                return Ok(set.clone());
            }
        }
        Err(err)
    }
}
type Slot = Arc<Mutex<KeyState>>;
#[derive(Default)]
pub(crate) struct KeyCache(Mutex<IndexMap<String, Slot>>);
impl KeyCache {
    fn slot(&self, uri: &str, limit: usize) -> Result<Slot> {
        let mut map = self.0.lock().unwrap();
        let slot = map.shift_remove(uri).unwrap_or_default();
        if map.len() >= limit {
            let i = map
                .values()
                .position(|s| Arc::strong_count(s) == 1)
                .ok_or(CimdError::Limited("key cache at capacity"))?;
            map.shift_remove_index(i);
        }
        map.insert(uri.into(), slot.clone());
        Ok(slot)
    }
}
fn public_set(v: serde_json::Value) -> Result<Jwks> {
    if !valid_public_jwks(&v) {
        return Err(CimdError::Invalid("invalid public JWKS".into()));
    }
    serde_json::from_value(v).map_err(|_| CimdError::Invalid("invalid JWKS members".into()))
}

async fn fetch_keys(url: &Url, o: &CimdOptions) -> Result<Jwks> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "accept",
        "application/jwk-set+json, application/json"
            .parse()
            .unwrap(),
    );
    let response =
        fetch_client_metadata_resource(url, Method::GET, headers, o, o.max_jwks_response_bytes)
            .await?;
    public_set(
        serde_json::from_slice(&response.body)
            .map_err(|_| CimdError::Invalid("invalid JWKS JSON".into()))?,
    )
}

impl CimdService {
    /// Resolve the verification keys of a previously validated client.
    pub async fn client_jwks(&self, doc: &CimdMetadata) -> Result<Jwks> {
        self.resolve_keys(doc, false).await
    }
    /// Request a new key set after a key miss. Forced requests are limited per URI.
    pub async fn client_jwks_refresh(&self, doc: &CimdMetadata) -> Result<Jwks> {
        self.resolve_keys(doc, true).await
    }
    /// Fetch a discovered client's JWKS directly through the hardened CIMD transport
    /// without consulting or mutating `CimdService`'s internal key cache or cooldown state.
    pub async fn fetch_client_jwks_raw(&self, doc: &CimdMetadata) -> Result<Jwks> {
        if doc.token_endpoint_auth_method != "private_key_jwt"
            || doc.jwks.is_some() == doc.jwks_uri.is_some()
        {
            return Err(CimdError::Invalid(
                "expected private_key_jwt and exactly one key source".into(),
            ));
        }
        if let Some(set) = &doc.jwks {
            return public_set(set.clone());
        }
        let uri = doc.jwks_uri.as_deref().unwrap();
        let url = Url::parse(uri).map_err(|_| CimdError::Invalid("invalid jwks_uri".into()))?;
        let o = &self.options;
        if !o.local_test_url(&url)
            && (!better_auth_utils::host::is_public_routable_host(
                url.host_str().unwrap_or_default(),
            ) || url.scheme() != "https")
        {
            return Err(CimdError::Invalid("unsafe jwks_uri".into()));
        }
        o.check_jwks_uri(doc)?;
        fetch_keys(&url, o).await
    }
    async fn resolve_keys(&self, doc: &CimdMetadata, force: bool) -> Result<Jwks> {
        if doc.token_endpoint_auth_method != "private_key_jwt"
            || doc.jwks.is_some() == doc.jwks_uri.is_some()
        {
            return Err(CimdError::Invalid(
                "expected private_key_jwt and exactly one key source".into(),
            ));
        }
        if let Some(set) = &doc.jwks {
            return public_set(set.clone());
        }
        let uri = doc.jwks_uri.as_deref().unwrap();
        let url = Url::parse(uri).map_err(|_| CimdError::Invalid("invalid jwks_uri".into()))?;
        let o = &self.options;
        if !o.local_test_url(&url)
            && (!better_auth_utils::host::is_public_routable_host(
                url.host_str().unwrap_or_default(),
            ) || url.scheme() != "https")
        {
            return Err(CimdError::Invalid("unsafe jwks_uri".into()));
        }
        // Re-evaluate approval even if this key set is already cached.
        o.check_jwks_uri(doc)?;

        let slot = self.keys.slot(uri, o.max_cache_entries)?;
        let mut requested_at = None;
        loop {
            let (mut rx, older) = {
                let mut state = slot.lock().unwrap();
                let requested = *requested_at.get_or_insert(state.starts);
                if !force
                    && let Some((at, set)) = &state.cached
                    && at.elapsed() < Duration::from_millis(JWKS_CACHE_TTL_MS)
                {
                    return Ok(set.clone());
                }
                // A dropped worker closes the channel. Never leave the URI wedged.
                if state
                    .flight
                    .as_ref()
                    .is_some_and(|rx| rx.has_changed().is_err())
                {
                    state.flight = None;
                }
                if let Some(rx) = &state.flight {
                    // A refresh arriving mid-fetch must wait and re-evaluate instead
                    // of accepting keys from a request that predates the key miss.
                    (
                        rx.clone(),
                        force && state.starts == requested && state.started,
                    )
                } else {
                    let cooldown = Duration::from_millis(JWKS_REFETCH_COOLDOWN_MS);
                    if let Some((at, error)) = &state.failure
                        && at.elapsed() < cooldown
                    {
                        return state.fallback(error.clone(), o);
                    }
                    if force && state.last_refresh.is_some_and(|t| t.elapsed() < cooldown) {
                        if state.starts > requested
                            && let Some((_, keys)) = &state.cached
                        {
                            return Ok(keys.clone());
                        }
                        return Err(CimdError::Limited("JWKS refresh cooldown"));
                    }
                    let (tx, rx) = watch::channel(None);
                    state.flight = Some(rx.clone());
                    state.started = false;
                    let slot = slot.clone();
                    let url = url.clone();
                    let options = o.clone();
                    tokio::spawn(async move {
                        {
                            let mut state = slot.lock().unwrap();
                            state.starts += 1;
                            state.started = true;
                            if force {
                                state.last_refresh = Some(Instant::now());
                            }
                        }
                        let outcome = fetch_keys(&url, &options).await;
                        let mut state = slot.lock().unwrap();
                        let result = match outcome {
                            Ok(set) => {
                                state.cached = Some((Instant::now(), set.clone()));
                                state.failure = None;
                                Ok(set)
                            }
                            Err(err) => {
                                state.failure = Some((Instant::now(), err.clone()));
                                state.fallback(err, &options)
                            }
                        };
                        state.flight = None;
                        tx.send_replace(Some(result));
                    });
                    (rx, false)
                }
            };
            rx.changed()
                .await
                .map_err(|_| CimdError::Transport("key fetch cancelled"))?;
            if !older {
                return rx.borrow_and_update().clone().unwrap();
            }
        }
    }
}
