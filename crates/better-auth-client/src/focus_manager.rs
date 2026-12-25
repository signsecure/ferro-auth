//! Window focus & visibility manager for session refresh triggers.
//!
//! Ported from `packages/better-auth/src/client/focus-manager.ts`.

use std::sync::{Arc, LazyLock, Mutex};

use crate::atom::Unsubscribe;

/// Listener notified when focus/visibility changes.
pub type FocusListener = Arc<dyn Fn(bool) + Send + Sync>;

/// Abstract focus manager matching upstream `FocusManager`.
pub trait FocusManager: Send + Sync {
    /// Explicitly notifies subscribers of a focus change.
    fn set_focused(&self, focused: bool);
    /// Subscribes to focus changes.
    fn subscribe(&self, listener: FocusListener) -> Unsubscribe;
    /// Attaches platform visibility listeners and returns a cleanup handle.
    fn setup(&self) -> Unsubscribe;
}

type VisibilityHandlerFn = Arc<dyn Fn(bool) + Send + Sync>;

struct FocusState {
    next_id: u64,
    listeners: Vec<(u64, FocusListener)>,
    visibility_handlers: Vec<(u64, VisibilityHandlerFn)>,
    removed_setup_count: usize,
    is_server: bool,
}

/// Default in-memory focus manager matching `WindowFocusManager`.
pub struct DefaultFocusManager {
    state: Arc<Mutex<FocusState>>,
}

impl std::fmt::Debug for DefaultFocusManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultFocusManager")
            .finish_non_exhaustive()
    }
}

impl Default for DefaultFocusManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultFocusManager {
    /// Creates a new browser-like focus manager.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FocusState {
                next_id: 1,
                listeners: Vec::new(),
                visibility_handlers: Vec::new(),
                removed_setup_count: 0,
                is_server: false,
            })),
        }
    }

    /// Creates a server-mode focus manager.
    #[must_use]
    pub fn server() -> Self {
        let mgr = Self::new();
        mgr.state.lock().unwrap().is_server = true;
        mgr
    }

    /// Toggles server mode (useful to simulate DOM teardown in tests).
    pub fn set_server(&self, is_server: bool) {
        self.state.lock().unwrap().is_server = is_server;
    }

    /// Returns how many `setup()` visibility handlers have been cleanly removed.
    #[must_use]
    pub fn removed_setup_count(&self) -> usize {
        self.state.lock().unwrap().removed_setup_count
    }

    /// Returns the number of active `setup()` visibility handlers.
    #[must_use]
    pub fn active_setup_count(&self) -> usize {
        self.state.lock().unwrap().visibility_handlers.len()
    }

    /// Dispatches a simulated `document.visibilitychange` event (`visible == true` triggers `set_focused(true)`).
    pub fn dispatch_visibility_change(&self, visible: bool) {
        let handlers: Vec<VisibilityHandlerFn> = {
            let guard = self.state.lock().unwrap();
            guard
                .visibility_handlers
                .iter()
                .map(|(_, h)| Arc::clone(h))
                .collect()
        };
        for handler in handlers {
            handler(visible);
        }
    }
}

impl FocusManager for DefaultFocusManager {
    fn set_focused(&self, focused: bool) {
        let listeners: Vec<FocusListener> = {
            let guard = self.state.lock().unwrap();
            guard.listeners.iter().map(|(_, l)| Arc::clone(l)).collect()
        };
        for listener in listeners {
            listener(focused);
        }
    }

    fn subscribe(&self, listener: FocusListener) -> Unsubscribe {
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
        {
            let guard = self.state.lock().unwrap();
            if guard.is_server {
                return Unsubscribe::noop();
            }
        }

        let state_for_handler = Arc::clone(&self.state);
        let handler: VisibilityHandlerFn = Arc::new(move |visible| {
            if visible {
                let listeners: Vec<FocusListener> = {
                    let guard = state_for_handler.lock().unwrap();
                    guard.listeners.iter().map(|(_, l)| Arc::clone(l)).collect()
                };
                for listener in listeners {
                    listener(true);
                }
            }
        });

        let id = {
            let mut guard = self.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard.visibility_handlers.push((id, handler));
            id
        };

        let state = Arc::clone(&self.state);
        Unsubscribe::new(move || {
            let mut guard = state.lock().unwrap();
            let before = guard.visibility_handlers.len();
            guard
                .visibility_handlers
                .retain(|(existing_id, _)| *existing_id != id);
            if guard.visibility_handlers.len() < before {
                guard.removed_setup_count += 1;
            }
        })
    }
}

static GLOBAL_FOCUS_MANAGER: LazyLock<Arc<DefaultFocusManager>> =
    LazyLock::new(|| Arc::new(DefaultFocusManager::new()));

/// Returns the process-wide default [`DefaultFocusManager`], mirroring `getGlobalFocusManager`.
#[must_use]
pub fn get_global_focus_manager() -> Arc<DefaultFocusManager> {
    Arc::clone(&GLOBAL_FOCUS_MANAGER)
}
