use super::*;
pub use better_auth_core::db::{
    SecondaryStorage, redact_secondary_storage_errors as wrap_secondary_storage,
};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::Instant;

struct Entry {
    value: String,
    expires: Option<Instant>,
}
impl Entry {
    fn new(value: String, ttl: Option<u64>) -> Result<Self> {
        let expires = ttl
            .filter(|n| *n > 0)
            .map(|n| {
                Instant::now()
                    .checked_add(Duration::from_secs(n))
                    .ok_or_else(|| Error::msg("TTL overflow"))
            })
            .transpose()?;
        Ok(Self { value, expires })
    }
    fn live(&self) -> bool {
        self.expires.is_none_or(|at| Instant::now() < at)
    }
}
#[derive(Default)]
pub struct MemorySecondaryStorage(Mutex<HashMap<String, Entry>>);
impl MemorySecondaryStorage {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn list_keys(&self) -> Vec<String> {
        let mut db = self.0.lock().unwrap();
        db.retain(|_, v| v.live());
        db.keys().cloned().collect()
    }
    pub fn clear(&self) {
        self.0.lock().unwrap().clear()
    }
}
fn valid(ttl: u64) -> Result<()> {
    if ttl == 0 {
        return Err(Error::msg(
            "Redis storage increment ttl must be a positive integer",
        ));
    }
    Ok(())
}
#[async_trait]
impl SecondaryStorage for MemorySecondaryStorage {
    async fn get(&self, k: &str) -> Result<Option<String>> {
        let mut db = self.0.lock().unwrap();
        if db.get(k).is_some_and(|e| !e.live()) {
            db.remove(k);
        }
        Ok(db.get(k).map(|e| e.value.clone()))
    }
    async fn get_and_delete(&self, k: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(k)
            .filter(Entry::live)
            .map(|e| e.value))
    }
    async fn increment(&self, k: &str, ttl: u64) -> Result<u64> {
        valid(ttl)?;
        let mut db = self.0.lock().unwrap();
        if let Some(e) = db.get_mut(k).filter(|e| e.live()) {
            let next = e
                .value
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| Error::msg("Invalid counter"))?;
            e.value = next.to_string();
            return Ok(next);
        }
        db.insert(k.into(), Entry::new("1".into(), Some(ttl))?);
        Ok(1)
    }
    async fn set(&self, k: &str, v: &str, ttl: Option<u64>) -> Result<()> {
        let e = Entry::new(v.into(), ttl)?;
        self.0.lock().unwrap().insert(k.into(), e);
        Ok(())
    }
    async fn delete(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
}

/// Driver interface. SET with a TTL must use EX (or SETEX). EVAL is called
/// with a single key and zero or one argument.
#[async_trait]
pub trait RedisClient: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>>;
    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()>;
    async fn del(&self, keys: &[String]) -> Result<()>;
    async fn getdel(&self, key: &str) -> Result<Option<String>>;
    async fn eval(&self, script: &str, key: &str, arg: Option<u64>) -> Result<Option<String>>;
    async fn scan(&self, cursor: u64, pattern: &str, count: u64) -> Result<(u64, Vec<String>)>;
}
pub struct RedisStorageConfig {
    pub client: Arc<dyn RedisClient>,
    pub key_prefix: Option<String>,
}
pub struct RedisSecondaryStorage {
    client: Arc<dyn RedisClient>,
    prefix: String,
    getdel: AtomicBool,
}
const TAKE: &str =
    "local v=redis.call('GET',KEYS[1]); if v~=false then redis.call('DEL',KEYS[1]) end; return v";
const INCREMENT: &str = "local v=redis.call('INCR',KEYS[1]); if v==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return v";
impl RedisSecondaryStorage {
    pub fn new(config: RedisStorageConfig) -> Self {
        Self {
            client: config.client,
            prefix: config.key_prefix.unwrap_or_else(|| "better-auth:".into()),
            getdel: AtomicBool::new(true),
        }
    }
    fn key(&self, k: &str) -> String {
        format!("{}{k}", self.prefix)
    }
    async fn walk(&self, clear: bool) -> Result<Vec<String>> {
        let mut pattern = String::new();
        for c in self.prefix.chars() {
            if "\\*?[]".contains(c) {
                pattern.push('\\')
            }
            pattern.push(c)
        }
        pattern.push('*');
        let mut cursor = 0;
        let mut names = indexmap::IndexSet::new();
        loop {
            let (next, mut keys) = self.client.scan(cursor, &pattern, 100).await?;
            keys.retain(|k| k.starts_with(&self.prefix));
            if clear {
                if !keys.is_empty() {
                    self.client.del(&keys).await?
                }
            } else {
                names.extend(keys.into_iter().map(|k| k[self.prefix.len()..].to_owned()))
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
        Ok(names.into_iter().collect())
    }
    pub async fn list_keys(&self) -> Result<Vec<String>> {
        self.walk(false).await
    }
    pub async fn clear(&self) -> Result<()> {
        self.walk(true).await.map(drop)
    }
}
#[async_trait]
impl SecondaryStorage for RedisSecondaryStorage {
    async fn get(&self, k: &str) -> Result<Option<String>> {
        self.client.get(&self.key(k)).await
    }
    async fn get_and_delete(&self, k: &str) -> Result<Option<String>> {
        let key = self.key(k);
        if self.getdel.load(Ordering::Relaxed) {
            match self.client.getdel(&key).await {
                Err(e) if e.to_string().to_lowercase().contains("unknown command") => {
                    self.getdel.store(false, Ordering::Relaxed)
                }
                other => return other,
            }
        }
        self.client.eval(TAKE, &key, None).await
    }
    async fn increment(&self, k: &str, ttl: u64) -> Result<u64> {
        valid(ttl)?;
        self.client
            .eval(INCREMENT, &self.key(k), Some(ttl))
            .await?
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::msg("Invalid Redis increment response"))
    }
    async fn set(&self, k: &str, v: &str, ttl: Option<u64>) -> Result<()> {
        self.client
            .set(&self.key(k), v, ttl.filter(|n| *n > 0))
            .await
    }
    async fn delete(&self, k: &str) -> Result<()> {
        self.client.del(&[self.key(k)]).await
    }
}
