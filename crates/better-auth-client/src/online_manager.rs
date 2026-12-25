//! Network online/offline connectivity manager for session refresh.
//!
//! Ported from `packages/better-auth/src/client/online-manager.ts`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::atom::Unsubscribe;

/// Listener notified when online/offline connectivity changes.
pub type OnlineListener = Arc<dyn Fn(bool) + Send + Sync>;

/// Abstract online manager matching upstream `OnlineManager`.
pub trait OnlineManager: Send + Sync {
    /// Sets the current online status and notifies all listeners.
    fn set_online(&self, online: bool);
    /// Returns the current online status.
    fn is_online(&self) -> bool;
    /// Subscribes to online status changes.
    fn subscribe(&self, listener: OnlineListener) -> Unsubscribe;
    /// Attaches platform online/offline listeners and returns an idempotent cleanup handle.
    fn setup(&self) -> Unsubscribe;
}

type ConnectivityHandlerFn = Arc<dyn Fn(bool) + Send + Sync>;

struct OnlineState {
    next_id: u64,
    is_online: bool,
    /// Mirrors `globalThis.navigator?.onLine` (`None` on runtimes like React Native).
    navigator_online: Option<bool>,
    active_setups: usize,
    listeners: Vec<(u64, OnlineListener)>,
    window_handlers: Vec<(u64, ConnectivityHandlerFn)>,
    removed_setup_count: usize,
    is_server: bool,
}

/// Default online manager matching `WindowOnlineManager` in `online-manager.ts`.
pub struct DefaultOnlineManager {
    state: Arc<Mutex<OnlineState>>,
}

impl std::fmt::Debug for DefaultOnlineManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultOnlineManager")
            .field("is_online", &self.is_online())
            .finish_non_exhaustive()
    }
}

impl Default for DefaultOnlineManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultOnlineManager {
    /// Creates a new online manager with `navigator.onLine = Some(true)`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_navigator_online(Some(true))
    }

    /// Creates a new online manager with a specific initial `navigator.onLine` value.
    /// Passing `None` models runtimes (e.g. React Native) that define `navigator` without `onLine`
    /// (defaulting `is_online` to `true`).
    #[must_use]
    pub fn with_navigator_online(navigator_online: Option<bool>) -> Self {
        Self {
            state: Arc::new(Mutex::new(OnlineState {
                next_id: 1,
                is_online: navigator_online.unwrap_or(true),
                navigator_online,
                active_setups: 0,
                listeners: Vec::new(),
                window_handlers: Vec::new(),
                removed_setup_count: 0,
                is_server: false,
            })),
        }
    }

    /// Creates a server-mode online manager.
    #[must_use]
    pub fn server() -> Self {
        let mgr = Self::new();
        mgr.state.lock().unwrap().is_server = true;
        mgr
    }

    /// Updates the simulated `navigator.onLine` property without immediately firing listeners.
    pub fn set_navigator_online(&self, navigator_online: Option<bool>) {
        self.state.lock().unwrap().navigator_online = navigator_online;
    }

    /// Toggles server mode (useful to simulate DOM teardown).
    pub fn set_server(&self, is_server: bool) {
        self.state.lock().unwrap().is_server = is_server;
    }

    /// Returns the count of currently mounted setups.
    #[must_use]
    pub fn active_setup_count(&self) -> usize {
        self.state.lock().unwrap().active_setups
    }

    /// Returns how many `setup()` cleanups have removed window listeners.
    #[must_use]
    pub fn removed_setup_count(&self) -> usize {
        self.state.lock().unwrap().removed_setup_count
    }

    /// Dispatches a simulated browser `online` (`true`) or `offline` (`false`) event.
    pub fn dispatch_window_connectivity_event(&self, online: bool) {
        let handlers: Vec<ConnectivityHandlerFn> = {
            let guard = self.state.lock().unwrap();
            guard
                .window_handlers
                .iter()
                .map(|(_, h)| Arc::clone(h))
                .collect()
        };
        for handler in handlers {
            handler(online);
        }
    }
}

impl OnlineManager for DefaultOnlineManager {
    fn set_online(&self, online: bool) {
        let listeners: Vec<OnlineListener> = {
            let mut guard = self.state.lock().unwrap();
            guard.is_online = online;
            guard.listeners.iter().map(|(_, l)| Arc::clone(l)).collect()
        };
        for listener in listeners {
            listener(online);
        }
    }

    fn is_online(&self) -> bool {
        self.state.lock().unwrap().is_online
    }

    fn subscribe(&self, listener: OnlineListener) -> Unsubscribe {
        let id = {
            let mut guard = self.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard.listeners.push((id, listener));
            id
        };

        let state = Arc::clone(&self.state);
        Unsubscribe::new(move || {
            let mut guard = state.lock().unwrap();
            guard
                .listeners
                .retain(|(existing_id, _)| *existing_id != id);
        })
    }

    fn setup(&self) -> Unsubscribe {
        let id = {
            let mut guard = self.state.lock().unwrap();
            if guard.is_server {
                return Unsubscribe::noop();
            }

            // Events are missed while no client is mounted, so resample without
            // notifying listeners. Mounted clients' listeners keep the state current.
            if guard.active_setups == 0
                && let Some(online) = guard.navigator_online
            {
                guard.is_online = online;
            }
            guard.active_setups += 1;

            let id = guard.next_id;
            guard.next_id += 1;

            let state_for_handler = Arc::clone(&self.state);
            let handler: ConnectivityHandlerFn = Arc::new(move |online| {
                let listeners: Vec<OnlineListener> = {
                    let mut g = state_for_handler.lock().unwrap();
                    g.is_online = online;
                    g.listeners.iter().map(|(_, l)| Arc::clone(l)).collect()
                };
                for listener in listeners {
                    listener(online);
                }
            });
            guard.window_handlers.push((id, handler));
            id
        };

        let active = Arc::new(AtomicBool::new(true));
        let state = Arc::clone(&self.state);
        Unsubscribe::new(move || {
            if !active.swap(false, Ordering::SeqCst) {
                return;
            }
            let mut guard = state.lock().unwrap();
            guard.active_setups = guard.active_setups.saturating_sub(1);
            let before = guard.window_handlers.len();
            guard
                .window_handlers
                .retain(|(existing_id, _)| *existing_id != id);
            if guard.window_handlers.len() < before {
                guard.removed_setup_count += 1;
            }
        })
    }
}

static GLOBAL_ONLINE_MANAGER: LazyLock<Arc<DefaultOnlineManager>> =
    LazyLock::new(|| Arc::new(DefaultOnlineManager::new()));

/// Returns the process-wide default [`DefaultOnlineManager`], mirroring `getGlobalOnlineManager`.
#[must_use]
pub fn get_global_online_manager() -> Arc<DefaultOnlineManager> {
    Arc::clone(&GLOBAL_ONLINE_MANAGER)
}
