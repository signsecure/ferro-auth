//! Reactive atom store primitives modeled after `nanostores` (`atom`, `computed`, `onMount`, `onSet`).
//!
//! Used by `equality`, `query`, `session-atom`, `session-refresh`, `proxy`, and `ssr`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::task::JoinHandle;

/// Default unmount delay matching `nanostores`'s `STORE_UNMOUNT_DELAY` (1000ms).
pub const STORE_UNMOUNT_DELAY: Duration = Duration::from_millis(1000);

type UnsubscribeFn = Box<dyn FnOnce() + Send + 'static>;

/// Handle returned by `listen`, `subscribe`, `on_set`, and `on_mount` to cancel a subscription.
#[derive(Clone)]
pub struct Unsubscribe {
    inner: Arc<Mutex<Option<UnsubscribeFn>>>,
}

impl std::fmt::Debug for Unsubscribe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unsubscribe").finish_non_exhaustive()
    }
}

impl Unsubscribe {
    /// Creates an unsubscribe handle from a closure.
    pub fn new<F: FnOnce() + Send + 'static>(f: F) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(Box::new(f)))),
        }
    }

    /// Creates a no-op unsubscribe handle.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    /// Invokes the underlying unsubscribe callback (idempotent; subsequent calls are no-ops).
    pub fn unsubscribe(&self) {
        let cb = self.inner.lock().ok().and_then(|mut g| g.take());
        if let Some(f) = cb {
            f();
        }
    }
}

pub(crate) type ListenerFn<T> = Arc<dyn Fn(&Arc<T>, Option<&Arc<T>>) + Send + Sync>;
pub(crate) type DeferredAtomNotify<T> = (Arc<T>, Arc<T>, Vec<ListenerFn<T>>);
type OnSetInterceptor<T> = Arc<dyn Fn(&Arc<T>, &Arc<T>) -> bool + Send + Sync>;
type OnMountFn = Arc<dyn Fn() -> Unsubscribe + Send + Sync>;

struct AtomState<T> {
    value: Arc<T>,
    next_id: u64,
    listeners: Vec<(u64, ListenerFn<T>)>,
    interceptors: Vec<(u64, OnSetInterceptor<T>)>,
    mount_hooks: Vec<(u64, OnMountFn)>,
    mounted: bool,
    mount_cleanups: Vec<Unsubscribe>,
    unmount_generation: u64,
    unmount_task: Option<JoinHandle<()>>,
}

struct AtomInner<T> {
    state: Mutex<AtomState<T>>,
    is_auth_query: AtomicBool,
    unmount_delay: Duration,
}

impl<T> Drop for AtomInner<T> {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            if let Some(task) = state.unmount_task.take() {
                task.abort();
            }
            state.mounted = false;
            let cleanups = std::mem::take(&mut state.mount_cleanups);
            for cleanup in cleanups {
                cleanup.unsubscribe();
            }
        }
    }
}

/// Non-owning weak reference to an [`Atom<T>`] used to prevent strong reference cycles.
pub struct WeakAtom<T> {
    inner: Weak<AtomInner<T>>,
}

impl<T> Clone for WeakAtom<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Weak::clone(&self.inner),
        }
    }
}

impl<T> std::fmt::Debug for WeakAtom<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeakAtom")
            .field("strong_count", &self.inner.strong_count())
            .finish()
    }
}

impl<T> WeakAtom<T> {
    /// Attempts to upgrade this weak handle back into a strong [`Atom<T>`].
    #[must_use]
    pub fn upgrade(&self) -> Option<Atom<T>> {
        self.inner.upgrade().map(|inner| Atom { inner })
    }

    /// Returns the number of live strong [`Atom<T>`] handles.
    #[must_use]
    pub fn strong_count(&self) -> usize {
        self.inner.strong_count()
    }
}

/// Thread-safe reactive writable atom matching `nanostores::WritableAtom<T>`.
pub struct Atom<T> {
    inner: Arc<AtomInner<T>>,
}

impl<T> Clone for Atom<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: std::fmt::Debug + Send + Sync + 'static> std::fmt::Debug for Atom<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.value_arc();
        f.debug_struct("Atom")
            .field("value", &val)
            .field("listener_count", &self.listener_count())
            .field("is_auth_query", &self.is_auth_query())
            .finish()
    }
}

impl<T: Send + Sync + 'static> Atom<T> {
    /// Creates a new atom with the given initial value.
    #[must_use]
    pub fn new(initial: T) -> Self {
        Self::with_unmount_delay(initial, STORE_UNMOUNT_DELAY)
    }

    /// Creates a new atom with a custom unmount delay.
    #[must_use]
    pub fn with_unmount_delay(initial: T, unmount_delay: Duration) -> Self {
        Self {
            inner: Arc::new(AtomInner {
                state: Mutex::new(AtomState {
                    value: Arc::new(initial),
                    next_id: 1,
                    listeners: Vec::new(),
                    interceptors: Vec::new(),
                    mount_hooks: Vec::new(),
                    mounted: false,
                    mount_cleanups: Vec::new(),
                    unmount_generation: 0,
                    unmount_task: None,
                }),
                is_auth_query: AtomicBool::new(false),
                unmount_delay,
            }),
        }
    }

    /// Creates a non-owning [`WeakAtom<T>`] referencing this atom.
    #[must_use]
    pub fn downgrade(&self) -> WeakAtom<T> {
        WeakAtom {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Marks this atom with the `better-auth:auth-query` brand (mirrors `createAuthQueryAtom`).
    #[must_use]
    pub fn mark_auth_query(self) -> Self {
        self.inner.is_auth_query.store(true, Ordering::SeqCst);
        self
    }

    /// Returns `true` if this atom was created by [`create_auth_query_atom`].
    #[must_use]
    pub fn is_auth_query(&self) -> bool {
        self.inner.is_auth_query.load(Ordering::SeqCst)
    }

    /// Returns the current value wrapped in an `Arc<T>` (allowing pointer-identity checks).
    #[must_use]
    pub fn value_arc(&self) -> Arc<T> {
        Arc::clone(&self.inner.state.lock().unwrap().value)
    }

    /// Returns the active listener count (mirrors nanostores `atom.lc`).
    #[must_use]
    pub fn listener_count(&self) -> usize {
        self.inner.state.lock().unwrap().listeners.len()
    }

    /// Returns `true` if the atom currently has mount hooks active.
    #[must_use]
    pub fn is_mounted(&self) -> bool {
        self.inner.state.lock().unwrap().mounted
    }

    /// Sets the atom value, running any `on_set` interceptors first.
    ///
    /// If any interceptor returns `false` (abort), the value is not updated and listeners
    /// are not notified.
    pub fn set(&self, new_value: T) {
        self.set_arc(Arc::new(new_value));
    }

    /// Replaces the stored value (running `on_set` interceptors) and returns `(old, new, listeners)`
    /// so callers holding an external synchronization mutex can drop that mutex before invoking
    /// listeners.
    pub(crate) fn replace_value_deferred_notify(
        &self,
        new_value: Arc<T>,
    ) -> Option<DeferredAtomNotify<T>> {
        let (interceptors, current) = {
            let guard = self.inner.state.lock().unwrap();
            let interceptors: Vec<OnSetInterceptor<T>> = guard
                .interceptors
                .iter()
                .map(|(_, f)| Arc::clone(f))
                .collect();
            (interceptors, Arc::clone(&guard.value))
        };

        for interceptor in interceptors {
            if !interceptor(&current, &new_value) {
                return None;
            }
        }

        let (old_value, listeners) = {
            let mut guard = self.inner.state.lock().unwrap();
            let old = std::mem::replace(&mut guard.value, Arc::clone(&new_value));
            let listeners: Vec<ListenerFn<T>> =
                guard.listeners.iter().map(|(_, f)| Arc::clone(f)).collect();
            (old, listeners)
        };

        Some((old_value, new_value, listeners))
    }

    /// Invokes a previously captured listener snapshot after locks have been released.
    pub(crate) fn notify_listeners(
        old_value: &Arc<T>,
        new_value: &Arc<T>,
        listeners: Vec<ListenerFn<T>>,
    ) {
        for listener in listeners {
            listener(new_value, Some(old_value));
        }
    }

    /// Sets the atom value from an existing `Arc<T>`, preserving pointer identity.
    pub fn set_arc(&self, new_value: Arc<T>) {
        if let Some((old_value, new_val, listeners)) = self.replace_value_deferred_notify(new_value)
        {
            Self::notify_listeners(&old_value, &new_val, listeners);
        }
    }

    /// Registers an `on_set` interceptor (mirrors `nanostores::onSet`).
    ///
    /// The callback receives `(current_value, new_value)` and returns `true` to allow the
    /// update or `false` to abort it.
    pub fn on_set<F>(&self, interceptor: F) -> Unsubscribe
    where
        F: Fn(&Arc<T>, &Arc<T>) -> bool + Send + Sync + 'static,
    {
        let id = {
            let mut guard = self.inner.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard.interceptors.push((id, Arc::new(interceptor)));
            id
        };

        let weak_inner = Arc::downgrade(&self.inner);
        Unsubscribe::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                let mut guard = inner.state.lock().unwrap();
                guard
                    .interceptors
                    .retain(|(existing_id, _)| *existing_id != id);
            }
        })
    }

    /// Registers a lifecycle mount hook (mirrors `nanostores::onMount`).
    ///
    /// The hook runs when the atom transitions from 0 listeners to >=1 listeners, and its
    /// returned [`Unsubscribe`] cleanup runs `STORE_UNMOUNT_DELAY` after the last listener
    /// unsubscribes (unless a new listener attaches first).
    pub fn on_mount<F>(&self, mount_fn: F) -> Unsubscribe
    where
        F: Fn() -> Unsubscribe + Send + Sync + 'static,
    {
        let hook: OnMountFn = Arc::new(mount_fn);
        let (id, run_now) = {
            let mut guard = self.inner.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard.mount_hooks.push((id, Arc::clone(&hook)));
            (id, guard.mounted)
        };

        if run_now {
            let cleanup = hook();
            let mut guard = self.inner.state.lock().unwrap();
            if guard.mounted {
                guard.mount_cleanups.push(cleanup);
            } else {
                drop(guard);
                cleanup.unsubscribe();
            }
        }

        let weak_inner = Arc::downgrade(&self.inner);
        Unsubscribe::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                let mut guard = inner.state.lock().unwrap();
                guard
                    .mount_hooks
                    .retain(|(existing_id, _)| *existing_id != id);
            }
        })
    }

    /// Subscribes to future changes only (mirrors `atom.listen(cb)`).
    pub fn listen<F>(&self, listener: F) -> Unsubscribe
    where
        F: Fn(&Arc<T>, Option<&Arc<T>>) + Send + Sync + 'static,
    {
        let (id, hooks_to_run) = {
            let mut guard = self.inner.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard.listeners.push((id, Arc::new(listener)));

            // Cancel any pending delayed unmount
            guard.unmount_generation += 1;
            if let Some(handle) = guard.unmount_task.take() {
                handle.abort();
            }

            let hooks = if !guard.mounted {
                guard.mounted = true;
                guard
                    .mount_hooks
                    .iter()
                    .map(|(_, h)| Arc::clone(h))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (id, hooks)
        };

        if !hooks_to_run.is_empty() {
            let mut cleanups = Vec::with_capacity(hooks_to_run.len());
            for hook in hooks_to_run {
                cleanups.push(hook());
            }
            let mut guard = self.inner.state.lock().unwrap();
            if guard.mounted {
                guard.mount_cleanups.extend(cleanups);
            } else {
                drop(guard);
                for cleanup in cleanups {
                    cleanup.unsubscribe();
                }
            }
        }

        let weak_inner = Arc::downgrade(&self.inner);
        Unsubscribe::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                Self::remove_listener(&inner, id);
            }
        })
    }

    /// Immediately invokes `listener` with the current value, then listens for future changes
    /// (mirrors `atom.subscribe(cb)`).
    pub fn subscribe<F>(&self, listener: F) -> Unsubscribe
    where
        F: Fn(&Arc<T>, Option<&Arc<T>>) + Send + Sync + 'static,
    {
        let listener = Arc::new(listener);
        let listener_for_store = Arc::clone(&listener);
        let unsub = self.listen(move |new_val, old_val| {
            listener_for_store(new_val, old_val);
        });
        let current = self.value_arc();
        listener(&current, None);
        unsub
    }

    fn remove_listener(inner: &Arc<AtomInner<T>>, id: u64) {
        let schedule = {
            let mut guard = inner.state.lock().unwrap();
            guard
                .listeners
                .retain(|(existing_id, _)| *existing_id != id);
            if guard.listeners.is_empty() && guard.mounted {
                guard.unmount_generation += 1;
                let gen_id = guard.unmount_generation;
                if let Some(prev) = guard.unmount_task.take() {
                    prev.abort();
                }
                Some(gen_id)
            } else {
                None
            }
        };

        if let Some(gen_id) = schedule {
            let delay = inner.unmount_delay;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let weak_inner = Arc::downgrade(inner);
                let sleep = tokio::time::sleep(delay);
                let task = handle.spawn(async move {
                    sleep.await;
                    if let Some(strong) = weak_inner.upgrade() {
                        Self::perform_unmount(&strong, gen_id);
                    }
                });
                let mut guard = inner.state.lock().unwrap();
                if guard.unmount_generation == gen_id {
                    guard.unmount_task = Some(task);
                } else {
                    task.abort();
                }
            } else {
                // Outside a Tokio runtime, unmount immediately so cleanups aren't leaked.
                Self::perform_unmount(inner, gen_id);
            }
        }
    }

    fn perform_unmount(inner: &Arc<AtomInner<T>>, expected_generation: u64) {
        let cleanups = {
            let mut guard = inner.state.lock().unwrap();
            if guard.unmount_generation != expected_generation || !guard.listeners.is_empty() {
                return;
            }
            guard.mounted = false;
            guard.unmount_task = None;
            std::mem::take(&mut guard.mount_cleanups)
        };
        for cleanup in cleanups {
            cleanup.unsubscribe();
        }
    }
}

impl<T: Clone + Send + Sync + 'static> Atom<T> {
    /// Returns a clone of the current value (mirrors `atom.get()`).
    #[must_use]
    pub fn get(&self) -> T {
        (*self.value_arc()).clone()
    }
}

/// Creates a branded auth query atom (mirrors `createAuthQueryAtom` in `query-atom.ts`).
#[must_use]
pub fn create_auth_query_atom<T: Send + Sync + 'static>(initial: T) -> Atom<T> {
    Atom::new(initial).mark_auth_query()
}

/// Returns `true` if `atom` was created as an auth query store (mirrors `isAuthQueryStore`).
#[must_use]
pub fn is_auth_query_store<T: Send + Sync + 'static>(atom: &Atom<T>) -> bool {
    atom.is_auth_query()
}

/// Creates a derived read-only atom computed from a source [`Atom<S>`], mirroring
/// `nanostores::computed($source, fn)`.
pub fn computed<S, T, F>(source: &Atom<S>, compute: F) -> Atom<T>
where
    S: Send + Sync + 'static,
    T: Send + Sync + 'static,
    F: Fn(&S) -> T + Send + Sync + 'static,
{
    let compute = Arc::new(compute);
    let initial = compute(source.value_arc().as_ref());
    let derived = Atom::new(initial);
    let derived_weak = derived.downgrade();
    let compute_clone = Arc::clone(&compute);
    let _ = source.listen(move |val, _| {
        if let Some(d) = derived_weak.upgrade() {
            d.set(compute_clone(val.as_ref()));
        }
    });
    derived
}

/// Generates a lightweight unique monotonic client identifier string.
pub(crate) fn next_client_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("ba-{id:x}")
}
