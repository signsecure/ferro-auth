//! Storage adapter layer for API keys (database, secondary storage, fallback,
//! legacy metadata migration, and serialized reference-list locking).

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{
    DbAdapter, FindManyArgs, FindOneArgs, SortBy, SortDirection, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::db::{DbRecord, DbValue, SecondaryStorage, redact_secondary_storage_errors};
use better_auth_core::error::{Error, Result};
use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt};
use serde_json::Value;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{ApiKey, ApiKeyStorageMode, PredefinedApiKeyOptions};

const STORAGE_CONCURRENCY: usize = 10;
const DB_LIST_PAGE_SIZE: u64 = 500;

/// Default hold timeout (5 seconds) used in bounded lock mode (matching Cloudflare Workers).
pub const REF_LIST_LOCK_HOLD_MS: u64 = 5_000;

/// Converts a [`DbRecord`] returned by [`DbAdapter`] into an [`ApiKey`].
pub fn api_key_from_record(record: DbRecord) -> Result<ApiKey> {
    let get_str = |key: &str| -> Option<String> {
        match record.get(key) {
            Some(DbValue::String(s)) => Some(s.clone()),
            Some(DbValue::Integer(i)) => Some(i.to_string()),
            Some(DbValue::Float(f)) => Some(f.to_string()),
            _ => None,
        }
    };
    let get_i64 = |key: &str| -> Option<i64> {
        match record.get(key) {
            Some(DbValue::Integer(i)) => Some(*i),
            Some(DbValue::Float(f)) => Some(*f as i64),
            Some(DbValue::String(s)) => s.parse::<i64>().ok(),
            _ => None,
        }
    };
    let get_bool = |key: &str, default: bool| -> bool {
        match record.get(key) {
            Some(DbValue::Bool(b)) => *b,
            Some(DbValue::Integer(i)) => *i != 0,
            _ => default,
        }
    };
    let get_date = |key: &str| -> Option<DateTime<Utc>> {
        match record.get(key) {
            Some(DbValue::Date(d)) => Some(*d),
            Some(DbValue::String(s)) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc)),
            Some(DbValue::Integer(ms)) => DateTime::from_timestamp_millis(*ms),
            _ => None,
        }
    };

    let metadata = match record.get("metadata") {
        None | Some(DbValue::Null) => None,
        Some(other) => Some(Value::from(other.clone())),
    };

    let now = Utc::now();
    Ok(ApiKey {
        id: get_str("id").unwrap_or_default(),
        config_id: get_str("configId").unwrap_or_else(|| "default".to_owned()),
        name: get_str("name"),
        start: get_str("start"),
        prefix: get_str("prefix"),
        key: get_str("key").unwrap_or_default(),
        reference_id: get_str("referenceId").unwrap_or_default(),
        refill_interval: get_i64("refillInterval"),
        refill_amount: get_i64("refillAmount"),
        last_refill_at: get_date("lastRefillAt"),
        enabled: get_bool("enabled", true),
        rate_limit_enabled: get_bool("rateLimitEnabled", true),
        rate_limit_time_window: get_i64("rateLimitTimeWindow"),
        rate_limit_max: get_i64("rateLimitMax"),
        request_count: get_i64("requestCount").unwrap_or(0),
        remaining: get_i64("remaining"),
        last_request: get_date("lastRequest"),
        expires_at: get_date("expiresAt"),
        created_at: get_date("createdAt").unwrap_or(now),
        updated_at: get_date("updatedAt").unwrap_or(now),
        metadata,
        permissions: get_str("permissions"),
    })
}

/// Converts an [`ApiKey`] (excluding `id` if empty) into a [`DbRecord`] for creation.
pub fn api_key_to_create_record(api_key: &ApiKey) -> DbRecord {
    let mut rec = DbRecord::new();
    rec.insert(
        "configId".to_owned(),
        DbValue::from(api_key.config_id.clone()),
    );
    rec.insert(
        "name".to_owned(),
        api_key.name.clone().map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "start".to_owned(),
        api_key.start.clone().map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "prefix".to_owned(),
        api_key.prefix.clone().map_or(DbValue::Null, DbValue::from),
    );
    rec.insert("key".to_owned(), DbValue::from(api_key.key.clone()));
    rec.insert(
        "referenceId".to_owned(),
        DbValue::from(api_key.reference_id.clone()),
    );
    rec.insert(
        "refillInterval".to_owned(),
        api_key.refill_interval.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "refillAmount".to_owned(),
        api_key.refill_amount.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "lastRefillAt".to_owned(),
        api_key.last_refill_at.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert("enabled".to_owned(), DbValue::from(api_key.enabled));
    rec.insert(
        "rateLimitEnabled".to_owned(),
        DbValue::from(api_key.rate_limit_enabled),
    );
    rec.insert(
        "rateLimitTimeWindow".to_owned(),
        api_key
            .rate_limit_time_window
            .map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "rateLimitMax".to_owned(),
        api_key.rate_limit_max.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "requestCount".to_owned(),
        DbValue::from(api_key.request_count),
    );
    rec.insert(
        "remaining".to_owned(),
        api_key.remaining.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "lastRequest".to_owned(),
        api_key.last_request.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert(
        "expiresAt".to_owned(),
        api_key.expires_at.map_or(DbValue::Null, DbValue::from),
    );
    rec.insert("createdAt".to_owned(), DbValue::from(api_key.created_at));
    rec.insert("updatedAt".to_owned(), DbValue::from(api_key.updated_at));
    rec.insert(
        "permissions".to_owned(),
        api_key
            .permissions
            .clone()
            .map_or(DbValue::Null, DbValue::from),
    );
    if let Some(ref metadata) = api_key.metadata {
        rec.insert("metadata".to_owned(), DbValue::from(metadata.clone()));
    } else {
        rec.insert("metadata".to_owned(), DbValue::Null);
    }
    rec
}

/// Parses double-stringified metadata synchronously without updating the database.
pub fn parse_double_stringified_metadata(metadata: &Option<Value>) -> Option<Value> {
    match metadata {
        None | Some(Value::Null) => None,
        Some(Value::Object(obj)) => Some(Value::Object(obj.clone())),
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).ok(),
        Some(other) => Some(other.clone()),
    }
}

fn needs_metadata_migration(metadata: &Option<Value>) -> bool {
    matches!(metadata, Some(Value::String(_)))
}

/// Batch migrates double-stringified metadata for multiple API keys in parallel.
pub async fn batch_migrate_legacy_metadata(
    ctx: &AuthEndpointContext,
    api_keys: &[ApiKey],
    opts: &PredefinedApiKeyOptions,
) {
    if opts.storage != ApiKeyStorageMode::Database && !opts.fallback_to_database {
        return;
    }

    let keys_to_migrate: Vec<&ApiKey> = api_keys
        .iter()
        .filter(|k| needs_metadata_migration(&k.metadata))
        .collect();

    if keys_to_migrate.is_empty() {
        return;
    }

    let futs = keys_to_migrate.into_iter().map(|api_key| {
        let parsed = parse_double_stringified_metadata(&api_key.metadata);
        let id = api_key.id.clone();
        let adapter = ctx.context.adapter.clone();
        let logger = ctx.context.logger.clone();
        async move {
            let mut update = DbRecord::new();
            update.insert(
                "metadata".to_owned(),
                parsed.map_or(DbValue::Null, DbValue::from),
            );
            if let Err(err) = adapter
                .update(UpdateArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("id", id.clone())],
                    update,
                ))
                .await
            {
                logger.warn(
                    &format!("Failed to migrate double-stringified metadata for API key {id}:"),
                    &[err.into()],
                );
            }
        }
    });
    futures::future::join_all(futs).await;
}

/// Migrates double-stringified metadata for a single API key if needed.
pub async fn migrate_double_stringified_metadata(
    ctx: &AuthEndpointContext,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Option<Value> {
    let parsed = parse_double_stringified_metadata(&api_key.metadata);

    if needs_metadata_migration(&api_key.metadata)
        && (opts.storage == ApiKeyStorageMode::Database || opts.fallback_to_database)
    {
        let mut update = DbRecord::new();
        update.insert(
            "metadata".to_owned(),
            parsed.clone().map_or(DbValue::Null, DbValue::from),
        );
        if let Err(err) = ctx
            .context
            .adapter
            .update(UpdateArgs::new(
                API_KEY_TABLE_NAME,
                [Where::eq("id", api_key.id.clone())],
                update,
            ))
            .await
        {
            ctx.context.logger.warn(
                &format!(
                    "Failed to migrate double-stringified metadata for API key {}:",
                    api_key.id
                ),
                &[err.into()],
            );
        }
    }

    parsed
}

fn storage_key_by_hashed_key(hashed_key: &str) -> String {
    format!("api-key:{hashed_key}")
}

fn storage_key_by_id(id: &str) -> String {
    format!("api-key:by-id:{id}")
}

fn storage_key_by_reference_id(reference_id: &str) -> String {
    format!("api-key:by-ref:{reference_id}")
}

fn serialize_api_key(api_key: &ApiKey) -> Result<String> {
    Ok(serde_json::to_string(api_key)?)
}

fn deserialize_api_key(data: Option<String>) -> Option<ApiKey> {
    let raw = data?;
    serde_json::from_str::<ApiKey>(&raw).ok()
}

fn get_storage_instance(
    ctx: &AuthEndpointContext,
    opts: &PredefinedApiKeyOptions,
) -> Option<Arc<dyn SecondaryStorage>> {
    if let Some(ref custom) = opts.custom_storage {
        return Some(redact_secondary_storage_errors(custom.clone()));
    }
    ctx.context.secondary_storage.clone()
}

fn calculate_ttl(api_key: &ApiKey, now: DateTime<Utc>) -> Option<u64> {
    let expires_at = api_key.expires_at?;
    let ttl_secs = (expires_at.timestamp_millis() - now.timestamp_millis()) / 1000;
    if ttl_secs > 0 {
        Some(ttl_secs as u64)
    } else {
        None
    }
}

async fn get_api_key_from_storage(
    hashed_key: &str,
    storage: &Arc<dyn SecondaryStorage>,
) -> Result<Option<ApiKey>> {
    let data = storage.get(&storage_key_by_hashed_key(hashed_key)).await?;
    Ok(deserialize_api_key(data))
}

async fn get_api_key_by_id_from_storage(
    id: &str,
    storage: &Arc<dyn SecondaryStorage>,
) -> Result<Option<ApiKey>> {
    let data = storage.get(&storage_key_by_id(id)).await?;
    Ok(deserialize_api_key(data))
}

// =========================================================================
// Reference-list lock (serializes secondary-storage ref-list RMW per key)
// =========================================================================

struct RefListWaiter {
    id: u64,
    notify: Arc<Notify>,
}

struct RefListLockQueue {
    writers: VecDeque<RefListWaiter>,
    hold_until: Instant,
}

struct RefListLocksState {
    next_id: u64,
    queues: HashMap<String, RefListLockQueue>,
}

static REF_LIST_LOCKS: LazyLock<Mutex<RefListLocksState>> = LazyLock::new(|| {
    Mutex::new(RefListLocksState {
        next_id: 1,
        queues: HashMap::new(),
    })
});

struct LockReleaseGuard {
    ref_key: String,
    writer_id: u64,
    hold_duration: Duration,
    released: bool,
}

impl LockReleaseGuard {
    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut state = REF_LIST_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        let mut next_to_wake = None;
        let mut remove_queue = false;
        if let Some(queue) = state.queues.get_mut(&self.ref_key) {
            let was_front = queue
                .writers
                .front()
                .is_some_and(|w| w.id == self.writer_id);
            queue.writers.retain(|w| w.id != self.writer_id);
            if queue.writers.is_empty() {
                remove_queue = true;
            } else if was_front {
                queue.hold_until = Instant::now() + self.hold_duration;
                next_to_wake = queue.writers.front().map(|w| w.notify.clone());
            }
        }
        if remove_queue {
            state.queues.remove(&self.ref_key);
        }
        drop(state);
        if let Some(notify) = next_to_wake {
            notify.notify_one();
        }
    }
}

impl Drop for LockReleaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Serializes concurrent tasks touching the same `ref_key` in arrival order.
pub async fn with_ref_list_lock<T, Fut>(ref_key: &str, task: Fut) -> T
where
    Fut: Future<Output = T>,
{
    with_ref_list_lock_inner(ref_key, None, task).await
}

/// Like [`with_ref_list_lock`], but bounds how long any holder can stall queued
/// waiters (matching the Cloudflare Workers hold budget of `REF_LIST_LOCK_HOLD_MS`).
pub async fn with_ref_list_lock_bounded<T, Fut>(
    ref_key: &str,
    hold_timeout: Duration,
    task: Fut,
) -> T
where
    Fut: Future<Output = T>,
{
    with_ref_list_lock_inner(ref_key, Some(hold_timeout), task).await
}

async fn with_ref_list_lock_inner<T, Fut>(
    ref_key: &str,
    bounded_timeout: Option<Duration>,
    task: Fut,
) -> T
where
    Fut: Future<Output = T>,
{
    let hold_duration =
        bounded_timeout.unwrap_or_else(|| Duration::from_millis(REF_LIST_LOCK_HOLD_MS));
    let notify = Arc::new(Notify::new());

    let writer_id = {
        let mut state = REF_LIST_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let queue = state
            .queues
            .entry(ref_key.to_owned())
            .or_insert_with(|| RefListLockQueue {
                writers: VecDeque::new(),
                hold_until: Instant::now() + hold_duration,
            });
        queue.writers.push_back(RefListWaiter {
            id,
            notify: notify.clone(),
        });
        id
    };

    let mut guard = LockReleaseGuard {
        ref_key: ref_key.to_owned(),
        writer_id,
        hold_duration,
        released: false,
    };

    loop {
        let wait_deadline = {
            let mut state = REF_LIST_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
            let Some(queue) = state.queues.get_mut(ref_key) else {
                break;
            };
            if queue.writers.front().is_some_and(|w| w.id == writer_id) {
                queue.hold_until = Instant::now() + hold_duration;
                break;
            }
            if !queue.writers.iter().any(|w| w.id == writer_id) {
                // Evicted after deadline while stalled; re-enqueue at back.
                queue.writers.push_back(RefListWaiter {
                    id: writer_id,
                    notify: notify.clone(),
                });
            }
            if bounded_timeout.is_some() {
                let now = Instant::now();
                if now >= queue.hold_until {
                    // Front holder stalled past its hold budget; evict it and advance.
                    queue.writers.pop_front();
                    queue.hold_until = now + hold_duration;
                    if let Some(next) = queue.writers.front()
                        && next.id != writer_id
                    {
                        next.notify.notify_one();
                    }
                    continue;
                }
                Some(queue.hold_until)
            } else {
                None
            }
        };

        if let Some(deadline) = wait_deadline {
            tokio::select! {
                _ = notify.notified() => {}
                _ = tokio::time::sleep_until(deadline) => {}
            }
        } else {
            notify.notified().await;
        }
    }

    let result = task.await;
    guard.release();
    result
}

async fn modify_ref_list<F>(
    storage: &Arc<dyn SecondaryStorage>,
    ref_key: &str,
    modify: F,
) -> Result<()>
where
    F: FnOnce(Vec<String>) -> Vec<String>,
{
    let storage = storage.clone();
    let ref_key_owned = ref_key.to_owned();
    with_ref_list_lock(ref_key, async move {
        let ref_list_data = storage.get(&ref_key_owned).await?;
        let key_ids: Vec<String> = match ref_list_data {
            Some(s) => serde_json::from_str(&s).unwrap_or_default(),
            None => Vec::new(),
        };
        let next = modify(key_ids);
        if next.is_empty() {
            storage.delete(&ref_key_owned).await?;
        } else {
            let serialized = serde_json::to_string(&next)?;
            storage.set(&ref_key_owned, &serialized, None).await?;
        }
        Ok(())
    })
    .await
}

async fn set_api_key_in_storage(
    api_key: &ApiKey,
    storage: &Arc<dyn SecondaryStorage>,
    ttl: Option<u64>,
    opts: &PredefinedApiKeyOptions,
) -> Result<()> {
    let serialized = serialize_api_key(api_key)?;
    let ref_key = storage_key_by_reference_id(&api_key.reference_id);
    let key_hash_key = storage_key_by_hashed_key(&api_key.key);
    let id_key = storage_key_by_id(&api_key.id);

    if opts.fallback_to_database {
        tokio::try_join!(
            storage.set(&key_hash_key, &serialized, ttl),
            storage.set(&id_key, &serialized, ttl),
            storage.delete(&ref_key),
        )?;
        return Ok(());
    }

    tokio::try_join!(
        storage.set(&key_hash_key, &serialized, ttl),
        storage.set(&id_key, &serialized, ttl),
    )?;

    let api_key_id = api_key.id.clone();
    modify_ref_list(storage, &ref_key, |mut ids| {
        if !ids.contains(&api_key_id) {
            ids.push(api_key_id);
        }
        ids
    })
    .await
}

async fn delete_api_key_from_storage(
    api_key: &ApiKey,
    storage: &Arc<dyn SecondaryStorage>,
    opts: &PredefinedApiKeyOptions,
) -> Result<()> {
    let ref_key = storage_key_by_reference_id(&api_key.reference_id);
    let key_hash_key = storage_key_by_hashed_key(&api_key.key);
    let id_key = storage_key_by_id(&api_key.id);

    if opts.fallback_to_database {
        tokio::try_join!(
            storage.delete(&key_hash_key),
            storage.delete(&id_key),
            storage.delete(&ref_key),
        )?;
        return Ok(());
    }

    let api_key_id = api_key.id.clone();
    tokio::try_join!(
        storage.delete(&key_hash_key),
        storage.delete(&id_key),
        modify_ref_list(storage, &ref_key, |ids| {
            ids.into_iter().filter(|k| k != &api_key_id).collect()
        }),
    )?;
    Ok(())
}

/// Unified getter for an API key by hashed key across all storage modes.
pub async fn get_api_key(
    ctx: &AuthEndpointContext,
    hashed_key: &str,
    opts: &PredefinedApiKeyOptions,
) -> Result<Option<ApiKey>> {
    let storage = get_storage_instance(ctx, opts);

    match opts.storage {
        ApiKeyStorageMode::Database => {
            let rec = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("key", hashed_key)],
                ))
                .await?;
            rec.map(api_key_from_record).transpose()
        }
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            if let Some(ref storage) = storage
                && let Some(cached) = get_api_key_from_storage(hashed_key, storage).await?
            {
                return Ok(Some(cached));
            }
            let db_key = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("key", hashed_key)],
                ))
                .await?
                .map(api_key_from_record)
                .transpose()?;
            if let (Some(key), Some(storage)) = (&db_key, &storage) {
                let ttl = calculate_ttl(key, opts.now());
                set_api_key_in_storage(key, storage, ttl, opts).await?;
            }
            Ok(db_key)
        }
        ApiKeyStorageMode::SecondaryStorage => {
            let Some(ref storage) = storage else {
                return Ok(None);
            };
            get_api_key_from_storage(hashed_key, storage).await
        }
    }
}

/// Unified getter for an API key by ID across all storage modes.
pub async fn get_api_key_by_id(
    ctx: &AuthEndpointContext,
    id: &str,
    opts: &PredefinedApiKeyOptions,
) -> Result<Option<ApiKey>> {
    let storage = get_storage_instance(ctx, opts);

    match opts.storage {
        ApiKeyStorageMode::Database => {
            let rec = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(API_KEY_TABLE_NAME, [Where::eq("id", id)]))
                .await?;
            rec.map(api_key_from_record).transpose()
        }
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            if let Some(ref storage) = storage
                && let Some(cached) = get_api_key_by_id_from_storage(id, storage).await?
            {
                return Ok(Some(cached));
            }
            let db_key = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(API_KEY_TABLE_NAME, [Where::eq("id", id)]))
                .await?
                .map(api_key_from_record)
                .transpose()?;
            if let (Some(key), Some(storage)) = (&db_key, &storage) {
                let ttl = calculate_ttl(key, opts.now());
                set_api_key_in_storage(key, storage, ttl, opts).await?;
            }
            Ok(db_key)
        }
        ApiKeyStorageMode::SecondaryStorage => {
            let Some(ref storage) = storage else {
                return Ok(None);
            };
            get_api_key_by_id_from_storage(id, storage).await
        }
    }
}

/// Unified setter for an API key (no-op in `Database`-only mode where routes write via adapter).
pub async fn set_api_key(
    ctx: &AuthEndpointContext,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<()> {
    if opts.storage == ApiKeyStorageMode::Database {
        return Ok(());
    }
    let storage = get_storage_instance(ctx, opts).ok_or_else(|| {
        Error::msg("Secondary storage is required when storage mode is 'secondary-storage'")
    })?;
    let ttl = calculate_ttl(api_key, opts.now());
    set_api_key_in_storage(api_key, &storage, ttl, opts).await
}

/// Unified deleter for an API key in secondary storage (no-op in `Database`-only mode).
pub async fn delete_api_key_from_secondary(
    ctx: &AuthEndpointContext,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<()> {
    if opts.storage == ApiKeyStorageMode::Database {
        return Ok(());
    }
    let storage = get_storage_instance(ctx, opts).ok_or_else(|| {
        Error::msg("Secondary storage is required when storage mode is 'secondary-storage'")
    })?;
    delete_api_key_from_storage(api_key, &storage, opts).await
}

/// Pagination and sorting options for listing API keys.
#[derive(Debug, Clone, Default)]
pub struct ListApiKeysOptions {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub sort_by: Option<String>,
    pub sort_direction: Option<SortDirection>,
}

/// Result of listing API keys from a storage backend.
#[derive(Debug, Clone)]
pub struct ListApiKeysResult {
    pub api_keys: Vec<ApiKey>,
    pub total: usize,
}

fn compare_opt_ord<T: Ord>(a: Option<&T>, b: Option<&T>, asc: bool) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ord = match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(av), Some(bv)) => av.cmp(bv),
    };
    if asc { ord } else { ord.reverse() }
}

pub(crate) fn apply_sorting_and_pagination(
    mut api_keys: Vec<ApiKey>,
    sort_by: Option<&str>,
    sort_direction: Option<SortDirection>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> Vec<ApiKey> {
    if let Some(field) = sort_by {
        let asc = sort_direction.unwrap_or(SortDirection::Asc) == SortDirection::Asc;
        api_keys.sort_by(|a, b| match field {
            "id" => compare_opt_ord(Some(&a.id), Some(&b.id), asc),
            "configId" => compare_opt_ord(Some(&a.config_id), Some(&b.config_id), asc),
            "name" => compare_opt_ord(a.name.as_ref(), b.name.as_ref(), asc),
            "start" => compare_opt_ord(a.start.as_ref(), b.start.as_ref(), asc),
            "prefix" => compare_opt_ord(a.prefix.as_ref(), b.prefix.as_ref(), asc),
            "referenceId" => compare_opt_ord(Some(&a.reference_id), Some(&b.reference_id), asc),
            "createdAt" => compare_opt_ord(Some(&a.created_at), Some(&b.created_at), asc),
            "updatedAt" => compare_opt_ord(Some(&a.updated_at), Some(&b.updated_at), asc),
            "expiresAt" => compare_opt_ord(a.expires_at.as_ref(), b.expires_at.as_ref(), asc),
            "lastRequest" => compare_opt_ord(a.last_request.as_ref(), b.last_request.as_ref(), asc),
            "lastRefillAt" => {
                compare_opt_ord(a.last_refill_at.as_ref(), b.last_refill_at.as_ref(), asc)
            }
            "remaining" => compare_opt_ord(a.remaining.as_ref(), b.remaining.as_ref(), asc),
            "requestCount" => compare_opt_ord(Some(&a.request_count), Some(&b.request_count), asc),
            "enabled" => compare_opt_ord(Some(&a.enabled), Some(&b.enabled), asc),
            _ => std::cmp::Ordering::Equal,
        });
    }

    if let Some(off) = offset {
        if off >= api_keys.len() {
            return Vec::new();
        }
        api_keys = api_keys.split_off(off);
    }
    if let Some(lim) = limit {
        api_keys.truncate(lim);
    }
    api_keys
}

async fn find_many_from_db(
    adapter: &Arc<dyn DbAdapter>,
    reference_id: &str,
    pagination: &ListApiKeysOptions,
) -> Result<ListApiKeysResult> {
    if let Some(limit) = pagination.limit {
        let mut find_args =
            FindManyArgs::new(API_KEY_TABLE_NAME, [Where::eq("referenceId", reference_id)]);
        find_args.limit = Some(limit as u64);
        find_args.offset = pagination.offset.map(|v| v as u64);
        find_args.sort_by = pagination.sort_by.as_ref().map(|field| SortBy {
            field: field.clone(),
            direction: pagination.sort_direction.unwrap_or(SortDirection::Asc),
        });

        let count_args =
            WhereArgs::new(API_KEY_TABLE_NAME, [Where::eq("referenceId", reference_id)]);

        let (records, total) =
            tokio::try_join!(adapter.find_many(find_args), adapter.count(count_args))?;
        let api_keys = records
            .into_iter()
            .map(api_key_from_record)
            .collect::<Result<Vec<_>>>()?;
        return Ok(ListApiKeysResult {
            api_keys,
            total: total as usize,
        });
    }

    // Traverse all pages explicitly so the adapter's default 100-row cap never truncates results.
    let base_offset = pagination.offset.unwrap_or(0) as u64;
    let mut current_offset = base_offset;
    let mut records = Vec::new();
    loop {
        let mut find_args =
            FindManyArgs::new(API_KEY_TABLE_NAME, [Where::eq("referenceId", reference_id)]);
        find_args.limit = Some(DB_LIST_PAGE_SIZE);
        find_args.offset = Some(current_offset);
        find_args.sort_by = pagination.sort_by.as_ref().map(|field| SortBy {
            field: field.clone(),
            direction: pagination.sort_direction.unwrap_or(SortDirection::Asc),
        });

        let batch = adapter.find_many(find_args).await?;
        let batch_len = batch.len() as u64;
        records.extend(batch);
        if batch_len < DB_LIST_PAGE_SIZE {
            break;
        }
        current_offset += batch_len;
    }

    let api_keys = records
        .into_iter()
        .map(api_key_from_record)
        .collect::<Result<Vec<_>>>()?;
    let total = if base_offset == 0 {
        api_keys.len()
    } else {
        adapter
            .count(WhereArgs::new(
                API_KEY_TABLE_NAME,
                [Where::eq("referenceId", reference_id)],
            ))
            .await? as usize
    };
    Ok(ListApiKeysResult { api_keys, total })
}

async fn fetch_keys_by_ids_checked(
    ids: Vec<String>,
    storage: &Arc<dyn SecondaryStorage>,
) -> Result<(Vec<ApiKey>, usize)> {
    let results: Vec<Result<Option<ApiKey>>> = stream::iter(ids)
        .map(|id| {
            let storage = storage.clone();
            async move { get_api_key_by_id_from_storage(&id, &storage).await }
        })
        .buffered(STORAGE_CONCURRENCY)
        .collect()
        .await;

    let mut keys = Vec::new();
    let mut missing = 0usize;
    for res in results {
        match res? {
            Some(key) => keys.push(key),
            None => missing += 1,
        }
    }
    Ok((keys, missing))
}

async fn fetch_keys_by_ids(
    ids: Vec<String>,
    storage: &Arc<dyn SecondaryStorage>,
) -> Result<Vec<ApiKey>> {
    let (keys, _) = fetch_keys_by_ids_checked(ids, storage).await?;
    Ok(keys)
}

/// Lists API keys for a reference (`userId` or `organizationId`) across all storage modes.
pub async fn list_api_keys(
    ctx: &AuthEndpointContext,
    reference_id: &str,
    opts: &PredefinedApiKeyOptions,
    pagination: &ListApiKeysOptions,
) -> Result<ListApiKeysResult> {
    let storage = get_storage_instance(ctx, opts);

    match opts.storage {
        ApiKeyStorageMode::Database => {
            find_many_from_db(&ctx.context.adapter, reference_id, pagination).await
        }
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            let ref_key = storage_key_by_reference_id(reference_id);
            if let Some(ref storage) = storage
                && let Some(ref_list_data) = storage.get(&ref_key).await?
                && let Ok(key_ids) = serde_json::from_str::<Vec<String>>(&ref_list_data)
                && !key_ids.is_empty()
            {
                let unique_count = key_ids.iter().collect::<HashSet<_>>().len();
                if unique_count == key_ids.len() {
                    let (api_keys, missing) = fetch_keys_by_ids_checked(key_ids, storage).await?;
                    if missing == 0 {
                        let total = api_keys.len();
                        let sorted = apply_sorting_and_pagination(
                            api_keys,
                            pagination.sort_by.as_deref(),
                            pagination.sort_direction,
                            pagination.limit,
                            pagination.offset,
                        );
                        return Ok(ListApiKeysResult {
                            api_keys: sorted,
                            total,
                        });
                    }
                }
            }

            // Cache miss, stale/corrupted ref list, or partial key eviction:
            // reload the authoritative full collection from DB and repair secondary storage.
            let full_db_res = find_many_from_db(
                &ctx.context.adapter,
                reference_id,
                &ListApiKeysOptions::default(),
            )
            .await?;

            if let Some(ref storage) = storage {
                if full_db_res.api_keys.is_empty() {
                    storage.delete(&ref_key).await?;
                } else {
                    let now = opts.now();
                    let key_ids: Vec<String> =
                        full_db_res.api_keys.iter().map(|k| k.id.clone()).collect();
                    let write_results: Vec<Result<()>> = stream::iter(full_db_res.api_keys.clone())
                        .map(|key| {
                            let storage = storage.clone();
                            let ttl = calculate_ttl(&key, now);
                            async move { set_api_key_in_storage(&key, &storage, ttl, opts).await }
                        })
                        .buffered(STORAGE_CONCURRENCY)
                        .collect()
                        .await;
                    for res in write_results {
                        res?;
                    }
                    let serialized_ids = serde_json::to_string(&key_ids)?;
                    storage.set(&ref_key, &serialized_ids, None).await?;
                }
            }

            let total = full_db_res.api_keys.len();
            let sorted = apply_sorting_and_pagination(
                full_db_res.api_keys,
                pagination.sort_by.as_deref(),
                pagination.sort_direction,
                pagination.limit,
                pagination.offset,
            );
            Ok(ListApiKeysResult {
                api_keys: sorted,
                total,
            })
        }
        ApiKeyStorageMode::SecondaryStorage => {
            let Some(ref storage) = storage else {
                return Ok(ListApiKeysResult {
                    api_keys: Vec::new(),
                    total: 0,
                });
            };
            let ref_key = storage_key_by_reference_id(reference_id);
            let Some(ref_list_data) = storage.get(&ref_key).await? else {
                return Ok(ListApiKeysResult {
                    api_keys: Vec::new(),
                    total: 0,
                });
            };
            let key_ids: Vec<String> = match serde_json::from_str(&ref_list_data) {
                Ok(ids) => ids,
                Err(_) => {
                    return Ok(ListApiKeysResult {
                        api_keys: Vec::new(),
                        total: 0,
                    });
                }
            };
            let api_keys = fetch_keys_by_ids(key_ids, storage).await?;
            let total = api_keys.len();
            let sorted = apply_sorting_and_pagination(
                api_keys,
                pagination.sort_by.as_deref(),
                pagination.sort_direction,
                pagination.limit,
                pagination.offset,
            );
            Ok(ListApiKeysResult {
                api_keys: sorted,
                total,
            })
        }
    }
}
