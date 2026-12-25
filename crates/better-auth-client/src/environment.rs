//! Runtime environment abstraction (browser vs SSR, isolated managers, redirect sink).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::broadcast_channel::{BroadcastChannel, DefaultBroadcastChannel};
use crate::focus_manager::{DefaultFocusManager, FocusManager};
use crate::online_manager::{DefaultOnlineManager, OnlineManager};

/// Captures platform runtime state for a client instance so browser-like and SSR-like
/// environments can be cleanly configured and tested in isolation without global contention.
#[derive(Clone)]
pub struct ClientEnvironment {
    is_server: Arc<AtomicBool>,
    pub broadcast_channel: Arc<dyn BroadcastChannel>,
    pub focus_manager: Arc<dyn FocusManager>,
    pub online_manager: Arc<dyn OnlineManager>,
    last_redirect: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for ClientEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEnvironment")
            .field("is_server", &self.is_server())
            .finish_non_exhaustive()
    }
}

impl Default for ClientEnvironment {
    fn default() -> Self {
        Self::browser()
    }
}

impl ClientEnvironment {
    /// Creates a fresh isolated browser-like environment (`is_server = false`).
    #[must_use]
    pub fn browser() -> Self {
        Self {
            is_server: Arc::new(AtomicBool::new(false)),
            broadcast_channel: Arc::new(DefaultBroadcastChannel::default()),
            focus_manager: Arc::new(DefaultFocusManager::new()),
            online_manager: Arc::new(DefaultOnlineManager::new()),
            last_redirect: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates a fresh isolated SSR / server-like environment (`is_server = true`).
    #[must_use]
    pub fn server() -> Self {
        Self {
            is_server: Arc::new(AtomicBool::new(true)),
            broadcast_channel: Arc::new(DefaultBroadcastChannel::server("better-auth.message")),
            focus_manager: Arc::new(DefaultFocusManager::server()),
            online_manager: Arc::new(DefaultOnlineManager::server()),
            last_redirect: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates an environment with explicit custom manager implementations.
    #[must_use]
    pub fn with_managers(
        is_server: bool,
        broadcast_channel: Arc<dyn BroadcastChannel>,
        focus_manager: Arc<dyn FocusManager>,
        online_manager: Arc<dyn OnlineManager>,
    ) -> Self {
        Self {
            is_server: Arc::new(AtomicBool::new(is_server)),
            broadcast_channel,
            focus_manager,
            online_manager,
            last_redirect: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns `true` if running in server/SSR mode (`typeof window === "undefined"`).
    #[must_use]
    pub fn is_server(&self) -> bool {
        self.is_server.load(Ordering::SeqCst)
    }

    /// Dynamically switches server/browser mode (e.g. to simulate `vi.stubGlobal("window", undefined)`).
    pub fn set_server(&self, is_server: bool) {
        self.is_server.store(is_server, Ordering::SeqCst);
    }

    /// Records a client-side redirect target (used by [`RedirectPlugin`](crate::fetch::RedirectPlugin)).
    pub fn navigate(&self, url: &str) {
        if !self.is_server()
            && let Ok(mut guard) = self.last_redirect.lock()
        {
            *guard = Some(url.to_string());
        }
    }

    /// Returns the last recorded redirect URL, if any.
    #[must_use]
    pub fn last_redirect(&self) -> Option<String> {
        self.last_redirect.lock().ok().and_then(|g| g.clone())
    }
}
