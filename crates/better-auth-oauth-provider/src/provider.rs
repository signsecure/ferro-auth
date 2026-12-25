//! The options of a provider together with its caches.

use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};

use better_auth_core::db::DbAdapter;

use crate::types::{Client, OAuthOptions, OAuthProviderExtension, OAuthResource};
use crate::utils::client_assertion::ClientJwksCache;

/// A configured provider. It dereferences to its [`OAuthOptions`].
#[derive(Clone)]
pub struct Provider(Arc<Inner>);

struct Inner {
    options: OAuthOptions,
    extensions: RwLock<Vec<Arc<OAuthProviderExtension>>>,
    trusted_clients: Mutex<HashMap<String, Client>>,
    resources: Mutex<HashMap<String, OAuthResource>>,
    seeded: Mutex<Vec<Weak<dyn DbAdapter>>>,
    client_jwks: ClientJwksCache,
}

pub(crate) fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn is_same_adapter(weak: &Weak<dyn DbAdapter>, adapter: &Arc<dyn DbAdapter>) -> bool {
    std::ptr::addr_eq(weak.as_ptr(), Arc::as_ptr(adapter))
}

impl Provider {
    pub(crate) fn new(mut options: OAuthOptions) -> Self {
        let extensions = std::mem::take(&mut options.extensions);
        Self(Arc::new(Inner {
            options,
            extensions: RwLock::new(extensions),
            trusted_clients: Mutex::default(),
            resources: Mutex::default(),
            seeded: Mutex::default(),
            client_jwks: ClientJwksCache::default(),
        }))
    }

    /// The options.
    pub fn options(&self) -> &OAuthOptions {
        &self.0.options
    }

    /// The registered extensions.
    pub fn extensions(&self) -> Vec<Arc<OAuthProviderExtension>> {
        self.0
            .extensions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn update_extensions<T>(
        &self,
        update: impl FnOnce(&mut Vec<Arc<OAuthProviderExtension>>) -> T,
    ) -> T {
        let mut extensions = self
            .0
            .extensions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        update(&mut extensions)
    }

    /// The supported scopes.
    pub(crate) fn supported_scopes(&self) -> &[String] {
        self.scopes.as_deref().unwrap_or_default()
    }

    pub(crate) fn trusted_clients(&self) -> MutexGuard<'_, HashMap<String, Client>> {
        lock(&self.0.trusted_clients)
    }

    pub(crate) fn cached_resource_rows(&self) -> MutexGuard<'_, HashMap<String, OAuthResource>> {
        lock(&self.0.resources)
    }

    pub(crate) fn client_jwks(&self) -> &ClientJwksCache {
        &self.0.client_jwks
    }

    /// Whether the resources were written to this database.
    pub(crate) fn is_seeded(&self, adapter: &Arc<dyn DbAdapter>) -> bool {
        lock(&self.0.seeded)
            .iter()
            .any(|seeded| is_same_adapter(seeded, adapter))
    }

    pub(crate) fn set_seeded(&self, adapter: &Arc<dyn DbAdapter>) {
        let mut seeded = lock(&self.0.seeded);
        seeded.retain(|adapter| adapter.strong_count() > 0);
        seeded.push(Arc::downgrade(adapter));
    }
}

impl Deref for Provider {
    type Target = OAuthOptions;

    fn deref(&self) -> &OAuthOptions {
        &self.0.options
    }
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Provider").field(&self.0.options).finish()
    }
}
