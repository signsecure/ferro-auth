use crate::{
    cache::{Entry, directives, now},
    *,
};
use http::Method;
use indexmap::IndexMap;
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::watch;

type Flight = watch::Receiver<Option<Result<Arc<Entry>>>>;
#[derive(Default)]
struct State {
    cache: IndexMap<String, Arc<Entry>>,
    flights: HashMap<String, (String, Flight)>,
    failed: IndexMap<String, u64>,
    transient: IndexMap<String, u64>,
    // A terminal response supersedes a stored client even when it has not
    // been possible to publish a replacement to its database.
    terminal: IndexMap<String, u64>,
    terminal_evicted_at: u64,
    starts: Vec<(String, u64)>,
}
fn put<T>(map: &mut IndexMap<String, T>, key: &str, val: T, cap: usize) {
    map.shift_remove(key);
    if map.len() >= cap {
        map.shift_remove_index(0);
    }
    map.insert(key.into(), val);
}
impl State {
    fn reject_stale(&mut self, id: &str, cap: usize) {
        if !self.terminal.contains_key(id) && self.terminal.len() >= cap {
            self.terminal_evicted_at = now();
        }
        put(&mut self.terminal, id, now(), cap);
        self.transient.shift_remove(id);
    }
    fn acquire(&mut self, o: &CimdOptions, id: &str, origin: &str, t: u64) -> Result<()> {
        let p = &o.metadata_fetch_policy;
        self.starts.retain(|(_, s)| t.saturating_sub(*s) < 60000);
        self.failed
            .retain(|_, s| t.saturating_sub(*s) < p.minimum_fetch_interval.as_millis() as u64);
        if self.failed.contains_key(id) {
            return Err(CimdError::Limited("per-client minimum interval"));
        }
        if self.flights.len() + self.failed.len() >= o.max_cache_entries {
            return Err(CimdError::Limited("client state at capacity"));
        }
        if self.flights.len() >= p.maximum_concurrent_fetches
            || self
                .flights
                .values()
                .filter(|(host, _)| host == origin)
                .count()
                >= p.maximum_concurrent_fetches_per_origin
        {
            return Err(CimdError::Limited("concurrency limit"));
        }
        if self.starts.len() >= p.maximum_fetches_per_minute
            || self
                .starts
                .iter()
                .filter(|(host, _)| host == origin)
                .count()
                >= p.maximum_fetches_per_origin_per_minute
        {
            return Err(CimdError::Limited("rate limit"));
        }
        let origins: std::collections::HashSet<_> =
            self.starts.iter().map(|(host, _)| host.as_str()).collect();
        if origins.len() >= o.max_cache_entries && !origins.contains(origin) {
            return Err(CimdError::Limited("origin state at capacity"));
        }
        self.starts.push((origin.into(), t));
        Ok(())
    }
}
// Owned by the spawned future even if it is dropped before its first poll.
struct FlightGuard {
    state: Arc<Mutex<State>>,
    id: String,
    // Keep followers asleep until Drop has released the slot on cancellation.
    sender: watch::Sender<Option<Result<Arc<Entry>>>>,
    completed: bool,
}
impl Drop for FlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.state.lock().unwrap().flights.remove(&self.id);
        }
    }
}
#[derive(Clone)]
pub struct CimdService {
    pub(crate) options: Arc<CimdOptions>,
    pub(crate) keys: Arc<crate::jwks::KeyCache>,
    state: Arc<Mutex<State>>,
}
impl CimdService {
    pub fn new(o: CimdOptions) -> Result<Self> {
        let p = &o.metadata_fetch_policy;
        if [
            p.maximum_concurrent_fetches,
            p.maximum_concurrent_fetches_per_origin,
            p.maximum_fetches_per_minute,
            p.maximum_fetches_per_origin_per_minute,
            o.max_response_bytes,
            o.max_jwks_response_bytes,
            o.max_cache_entries,
        ]
        .contains(&0)
            || o.timeout.is_zero()
            || o.min_ttl > o.max_ttl
            || o.metadata_stale_if_error
                .is_some_and(|d| d > Duration::from_secs(86400))
        {
            return Err(CimdError::Invalid("invalid CIMD limits".into()));
        }
        Ok(Self {
            options: Arc::new(o),
            keys: Default::default(),
            state: Default::default(),
        })
    }
    /// The options of the service.
    pub fn options(&self) -> &CimdOptions {
        &self.options
    }
    fn can_serve(&self, e: &Entry, t: u64) -> bool {
        self.options
            .metadata_stale_if_error
            .is_some_and(|d| t >= e.validated && t - e.validated <= d.as_millis() as u64)
            && !directives(&e.headers).any(|s| {
                matches!(
                    s.as_str(),
                    "must-revalidate" | "no-cache" | "proxy-revalidate"
                )
            })
    }
    pub async fn resolve(&self, id: &str) -> Result<CimdMetadata> {
        let e = self.resolve_entry(id, false).await?;
        Ok(e.metadata.clone())
    }
    pub(crate) fn stored_fallback(&self, client: &StoredClient, error: Option<&CimdError>) -> bool {
        let Some(bound) = self.options.metadata_stale_if_error else {
            return false;
        };
        let t = now();
        let id = &client.metadata.client_id;
        let mut state = self.state.lock().unwrap();
        if t < client.updated_at
            || t - client.updated_at > bound.as_millis() as u64
            || client.updated_at <= state.terminal_evicted_at
            || state.terminal.contains_key(id)
            || state.cache.get(id).is_some_and(|e| !self.can_serve(e, t))
        {
            return false;
        }
        if error.is_some_and(CimdError::is_transient) {
            put(&mut state.transient, id, t, self.options.max_cache_entries);
            return true;
        }
        let elapsed = state
            .transient
            .get(id)
            .map(|s| t.saturating_sub(*s))
            .unwrap_or(u64::MAX);
        match error {
            None => elapsed < 60000,
            Some(CimdError::Capacity | CimdError::Limited(_)) => elapsed <= 300000,
            _ => false,
        }
    }
    async fn cached(&self, id: &str) -> Option<Arc<Entry>> {
        {
            let mut s = self.state.lock().unwrap();
            if let Some(e) = s.cache.shift_remove(id) {
                s.cache.insert(id.into(), e.clone());
                return Some(e);
            }
        }
        let storage = self.options.secondary_storage.as_ref()?;
        let data = storage.get(&format!("cimd:{id}")).await.ok()??;
        let mut entry: Entry = serde_json::from_str(&data).ok()?;
        let raw = serde_json::to_value(&entry.metadata).ok()?;
        let doc = validate_cimd_metadata(id, raw, &self.options.validation)
            .ok()?
            .metadata;
        self.options.check_jwks_uri(&doc).ok()?;
        if entry.validated > now() {
            return None;
        }
        let ttl = cache_ttl(&entry.headers, &self.options, entry.validated)?;
        entry.expires = entry.expires.min(entry.validated.saturating_add(ttl));
        Some(Arc::new(entry))
    }
    pub(crate) async fn invalidate(&self, id: &str, entry: &Arc<Entry>, terminal: bool) {
        {
            let mut s = self.state.lock().unwrap();
            if s.cache.get(id).is_some_and(|e| !Arc::ptr_eq(e, entry)) {
                return;
            }
            put(&mut s.failed, id, now(), self.options.max_cache_entries);
            if terminal {
                s.reject_stale(id, self.options.max_cache_entries)
            }
            s.cache.shift_remove(id);
        };
        if let Some(storage) = &self.options.secondary_storage {
            let _ = storage.delete(&format!("cimd:{id}")).await;
        }
    }
    pub(crate) async fn resolve_entry(
        &self,
        id: &str,
        has_stored_client: bool,
    ) -> Result<Arc<Entry>> {
        let url = self.options.validate_url(id)?;
        let origin = url.origin().ascii_serialization();
        let stored = self.cached(id).await;
        let mut rx = {
            let mut s = self.state.lock().unwrap();
            let t = now();
            let old = s.cache.get(id).cloned().or(stored);
            let last = s
                .transient
                .get(id)
                .map(|v| t.saturating_sub(*v))
                .unwrap_or(u64::MAX);
            if let Some(e) = &old
                && (e.expires > t || (last < 60000 && self.can_serve(e, t)))
            {
                return Ok(e.clone());
            }
            if let Some((_, rx)) = s.flights.get(id) {
                rx.clone()
            } else {
                if let Err(err) = s.acquire(&self.options, id, &origin, t) {
                    if let Some(e) = old
                        && last <= 300000
                        && self.can_serve(&e, t)
                    {
                        return Ok(e);
                    }
                    return Err(err);
                }
                let (tx, rx) = watch::channel(None);
                s.flights.insert(id.into(), (origin, rx.clone()));
                let service = self.clone();
                let id = id.to_owned();
                let mut guard = FlightGuard {
                    sender: tx,
                    completed: false,
                    state: self.state.clone(),
                    id: id.clone(),
                };
                // The flight belongs to the service, so dropping one request cannot strand followers.
                tokio::spawn(async move {
                    let outcome = tokio::time::timeout(
                        service.options.timeout.saturating_mul(2),
                        service.refresh(&id, url, old.as_deref()),
                    )
                    .await
                    .unwrap_or(Err(CimdError::Transport("fetch lease expired")));
                    let mut s = service.state.lock().unwrap();
                    let t = now();
                    let cap = service.options.max_cache_entries;
                    let result = match outcome {
                        Ok((e, store)) => {
                            s.terminal.shift_remove(&id);
                            s.failed.shift_remove(&id);
                            s.transient.shift_remove(&id);
                            s.cache.shift_remove(&id);
                            if store {
                                put(&mut s.cache, &id, e.clone(), cap)
                            }
                            Ok(e)
                        }
                        Err(err) => {
                            if !matches!(err, CimdError::Capacity) {
                                put(&mut s.failed, &id, t, cap)
                            }
                            if let Some(e) = old
                                && service.can_serve(&e, t)
                                && (err.is_transient()
                                    || matches!(err, CimdError::Capacity) && last <= 300000)
                            {
                                if err.is_transient() {
                                    put(&mut s.transient, &id, t, cap)
                                }
                                tracing::warn!(
                                    "serving stale CIMD document after transient failure"
                                );
                                Ok(e)
                            } else {
                                if !err.is_transient()
                                    && !matches!(err, CimdError::Capacity | CimdError::Transport(_))
                                {
                                    s.cache.shift_remove(&id);
                                    if service.options.metadata_stale_if_error.is_some()
                                        && (has_stored_client || s.terminal.contains_key(&id))
                                    {
                                        s.reject_stale(&id, cap);
                                    }
                                }
                                Err(err)
                            }
                        }
                    };
                    s.flights.remove(&id);
                    guard.completed = true;
                    guard.sender.send_replace(Some(result));
                });
                rx
            }
        };
        rx.changed()
            .await
            .map_err(|_| CimdError::Transport("fetch cancelled"))?;
        rx.borrow_and_update().clone().unwrap()
    }
    async fn refresh(&self, id: &str, url: Url, old: Option<&Entry>) -> Result<(Arc<Entry>, bool)> {
        let result = self.fetch(id, url, old).await;
        if let Some(storage) = &self.options.secondary_storage {
            let key = format!("cimd:{id}");
            match &result {
                Ok((e, true)) => {
                    let hold = (e.expires.saturating_sub(now()) / 1000).max(3600).max(
                        self.options
                            .metadata_stale_if_error
                            .unwrap_or_default()
                            .as_secs(),
                    );
                    let _ = storage
                        .set(
                            &key,
                            &serde_json::to_string(e.as_ref()).unwrap(),
                            Some(hold),
                        )
                        .await;
                }
                Err(err)
                    if err.is_transient()
                        || matches!(err, CimdError::Capacity | CimdError::Transport(_)) => {}
                _ => {
                    let _ = storage.delete(&key).await;
                }
            }
        }
        result
    }
    async fn fetch(&self, id: &str, url: Url, old: Option<&Entry>) -> Result<(Arc<Entry>, bool)> {
        let o = &self.options;
        if o.is_metadata_document_url_allowed
            .as_ref()
            .is_some_and(|policy| {
                !std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| policy(id)))
                    .unwrap_or(false)
            })
        {
            return Err(CimdError::Invalid(
                "URL not permitted by fetch policy".into(),
            ));
        }
        let mut request = old.map(Entry::validators).unwrap_or_default();
        let conditional = !request.is_empty();
        request.insert("accept", "application/json".parse().unwrap());
        let response =
            fetch_client_metadata_resource(&url, Method::GET, request, o, o.max_response_bytes)
                .await?;
        let (metadata, mut headers) = if response.status == 304 {
            let cached = old
                .filter(|_| conditional)
                .ok_or_else(|| CimdError::Invalid("304 without a conditional validator".into()))?;
            (cached.metadata.clone(), cached.headers.clone())
        } else {
            let raw = serde_json::from_slice(&response.body)
                .map_err(|_| CimdError::Invalid("invalid JSON".into()))?;
            let validated =
                validate_cimd_metadata(id, raw, &o.validation).map_err(CimdError::Invalid)?;
            for warning in validated.warnings {
                tracing::warn!("{warning}")
            }
            (validated.metadata, CacheHeaders::new())
        };
        o.check_jwks_uri(&metadata)?;
        update_cache_headers(&mut headers, &response.headers);
        let validated = now();
        let ttl = cache_ttl(&headers, o, validated);
        Ok((
            Arc::new(Entry {
                metadata,
                validated,
                expires: validated.saturating_add(ttl.unwrap_or(0)),
                headers,
            }),
            ttl.is_some(),
        ))
    }
}
