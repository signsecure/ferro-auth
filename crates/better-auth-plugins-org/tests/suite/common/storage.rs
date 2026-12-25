use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_core::db::SecondaryStorage;
use better_auth_core::error::Result;

/// Keeps values in memory without letting them expire, and records how it is
/// used.
#[derive(Clone, Default)]
pub struct TestStorage {
    pub values: Arc<Mutex<BTreeMap<String, String>>>,
    /// The seconds each key was last to be kept for.
    pub ttls: Arc<Mutex<BTreeMap<String, Option<u64>>>>,
    /// The keys that were read.
    pub reads: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl SecondaryStorage for TestStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        self.reads.lock().unwrap().push(key.into());
        Ok(self.values.lock().unwrap().get(key).cloned())
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        Ok(self.values.lock().unwrap().remove(key))
    }

    async fn increment(&self, key: &str, _ttl: u64) -> Result<u64> {
        let mut values = self.values.lock().unwrap();
        let count = values.get(key).map_or(0, |value| value.parse().unwrap()) + 1;
        values.insert(key.into(), count.to_string());
        Ok(count)
    }

    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()> {
        self.ttls.lock().unwrap().insert(key.into(), ttl);
        self.values.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.values.lock().unwrap().remove(key);
        Ok(())
    }
}
