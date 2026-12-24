use std::any::{Any, TypeId, type_name};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// Values plugins add to the [`AuthContext`](super::AuthContext), found by
/// their type.
///
/// They belong to the auth instance and are shared by all of its requests, so
/// they must not hold anything about a single one. Use
/// [`define_request_state`](crate::context::define_request_state) for that.
///
/// ```
/// use better_auth_core::types::Extensions;
///
/// struct Greeter(&'static str);
///
/// let mut extensions = Extensions::default();
/// extensions.insert(Greeter("hello"));
/// assert_eq!(extensions.get::<Greeter>().unwrap().0, "hello");
/// ```
#[derive(Clone, Default)]
pub struct Extensions {
    values: BTreeMap<TypeId, (&'static str, Arc<dyn Any + Send + Sync>)>,
}

impl Extensions {
    /// Adds a value and returns the one of the same type it replaces.
    pub fn insert<T: Any + Send + Sync>(&mut self, value: T) -> Option<Arc<T>> {
        let entry = (type_name::<T>(), Arc::new(value) as _);
        let (_, replaced) = self.values.insert(TypeId::of::<T>(), entry)?;
        replaced.downcast().ok()
    }

    /// The value of a type.
    pub fn get<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        let (_, value) = self.values.get(&TypeId::of::<T>())?;
        value.clone().downcast().ok()
    }

    /// Whether there is a value of a type.
    pub fn contains<T: Any + Send + Sync>(&self) -> bool {
        self.values.contains_key(&TypeId::of::<T>())
    }
}

/// Lists the types only, since the values may hold credentials.
impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(self.values.values().map(|(name, _)| name))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_one_value_per_type() {
        #[derive(Debug, PartialEq)]
        struct Limit(u32);

        let mut extensions = Extensions::default();
        assert!(!extensions.contains::<Limit>());
        assert_eq!(extensions.insert(Limit(1)), None);
        extensions.insert(String::from("SENTINEL"));
        assert_eq!(extensions.insert(Limit(2)).as_deref(), Some(&Limit(1)));
        assert_eq!(extensions.get::<Limit>().as_deref(), Some(&Limit(2)));
        assert!(extensions.get::<u32>().is_none());

        // Clones share the values, but not later additions.
        let clone = extensions.clone();
        assert!(Arc::ptr_eq(
            &clone.get::<String>().unwrap(),
            &extensions.get::<String>().unwrap()
        ));
        extensions.insert(1_u8);
        assert!(!clone.contains::<u8>());

        let debug = format!("{extensions:?}");
        assert!(debug.contains("Limit") && !debug.contains("SENTINEL"));
    }

    #[test]
    fn can_be_shared_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Extensions>();
    }
}
