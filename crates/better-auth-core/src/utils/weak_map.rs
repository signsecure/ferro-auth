//! Data attached to shared objects without owning them.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

trait Liveness: Send + Sync {
    fn is_alive(&self) -> bool;
}

impl<T: ?Sized + Send + Sync> Liveness for Weak<T> {
    fn is_alive(&self) -> bool {
        self.strong_count() > 0
    }
}

type Entries<V> = HashMap<usize, (Box<dyn Liveness>, V)>;

/// The counterpart of a JavaScript `WeakMap`, keyed by the identity of an
/// [`Arc`]. Entries of dropped keys are removed on the next insertion.
pub(crate) struct WeakMap<V> {
    /// The weak reference keeps the address from being reused.
    entries: LazyLock<Mutex<Entries<V>>>,
}

fn address<T: ?Sized>(key: &Arc<T>) -> usize {
    Arc::as_ptr(key).cast::<()>() as usize
}

impl<V: Clone> WeakMap<V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: LazyLock::new(Mutex::default),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Entries<V>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get<T: ?Sized>(&self, key: &Arc<T>) -> Option<V> {
        self.lock()
            .get(&address(key))
            .map(|(_, value)| value.clone())
    }

    pub(crate) fn insert<T: ?Sized + Send + Sync + 'static>(&self, key: &Arc<T>, value: V) {
        let mut entries = self.lock();
        entries.retain(|_, (key, _)| key.is_alive());
        entries.insert(address(key), (Box::new(Arc::downgrade(key)), value));
    }

    /// The value of a key. `create` runs when there is none, or when `reuse`
    /// rejects it.
    pub(crate) fn get_or_insert<T: ?Sized + Send + Sync + 'static, R>(
        &self,
        key: &Arc<T>,
        reuse: impl FnOnce(&V) -> Option<R>,
        create: impl FnOnce() -> (V, R),
    ) -> R {
        let mut entries = self.lock();
        if let Some(result) = entries
            .get(&address(key))
            .and_then(|(_, value)| reuse(value))
        {
            return result;
        }
        entries.retain(|_, (key, _)| key.is_alive());
        let (value, result) = create();
        entries.insert(address(key), (Box::new(Arc::downgrade(key)), value));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_equal_keys_and_forgets_dropped_ones() {
        let map = WeakMap::new();
        let (first, second) = (Arc::new("key"), Arc::new("key"));
        map.insert(&first, 1);
        assert_eq!(map.get(&first), Some(1));
        assert_eq!(map.get(&second), None);
        drop(first);
        map.insert(&second, 2);
        assert_eq!(map.lock().len(), 1);
    }
}
