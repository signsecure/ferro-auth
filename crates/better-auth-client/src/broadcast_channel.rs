//! Cross-tab broadcast channel for session synchronization.
//!
//! Ported from `packages/better-auth/src/client/broadcast-channel.ts`.

use std::sync::{Arc, LazyLock, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::atom::{Unsubscribe, next_client_id};

/// Trigger kind carried in a session [`BroadcastMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BroadcastTrigger {
    #[serde(rename = "signout")]
    SignOut,
    #[serde(rename = "getSession")]
    GetSession,
    #[serde(rename = "updateUser")]
    UpdateUser,
}

/// Payload data inside a [`BroadcastMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<BroadcastTrigger>,
}

/// Cross-tab session broadcast message, matching upstream `BroadcastMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<BroadcastData>,
    pub client_id: String,
    pub timestamp: i64,
}

impl BroadcastMessage {
    /// Creates a new `"session"` broadcast message with the current Unix timestamp in seconds.
    #[must_use]
    pub fn session(trigger: BroadcastTrigger) -> Self {
        Self {
            event: Some("session".to_string()),
            data: Some(BroadcastData {
                trigger: Some(trigger),
            }),
            client_id: next_client_id(),
            timestamp: Utc::now().timestamp(),
        }
    }
}

/// Callback invoked when a broadcast message arrives.
pub type BroadcastListener = Arc<dyn Fn(&BroadcastMessage) + Send + Sync>;

/// Abstract broadcast channel matching upstream `BroadcastChannel`.
pub trait BroadcastChannel: Send + Sync {
    /// Publishes a message to other tabs/subscribers.
    fn post(&self, message: BroadcastMessage);
    /// Subscribes to incoming broadcast messages.
    fn subscribe(&self, listener: BroadcastListener) -> Unsubscribe;
    /// Installs underlying event listeners and returns a cleanup handle.
    fn setup(&self) -> Unsubscribe;
}

/// Simulated storage event mirroring browser `StorageEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageEvent {
    pub key: String,
    pub new_value: Option<String>,
}

type StorageHandlerFn = Arc<dyn Fn(&StorageEvent) + Send + Sync>;

struct StorageHandlerEntry {
    id: u64,
    handler: StorageHandlerFn,
}

struct InMemoryBroadcastState {
    next_id: u64,
    listeners: Vec<(u64, BroadcastListener)>,
    posted: Vec<BroadcastMessage>,
    storage_handlers: Vec<StorageHandlerEntry>,
    teardown_removed_count: usize,
    is_server: bool,
}

/// In-memory broadcast channel supporting both direct `post()` inspection and browser-like
/// `storage` event dispatch & cleanup (matching `WindowBroadcastChannel` in upstream).
pub struct DefaultBroadcastChannel {
    name: String,
    state: Arc<Mutex<InMemoryBroadcastState>>,
}

impl std::fmt::Debug for DefaultBroadcastChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultBroadcastChannel")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Default for DefaultBroadcastChannel {
    fn default() -> Self {
        Self::new("better-auth.message")
    }
}

impl DefaultBroadcastChannel {
    /// Creates a new broadcast channel with the given storage key name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            state: Arc::new(Mutex::new(InMemoryBroadcastState {
                next_id: 1,
                listeners: Vec::new(),
                posted: Vec::new(),
                storage_handlers: Vec::new(),
                teardown_removed_count: 0,
                is_server: false,
            })),
        }
    }

    /// Creates a broadcast channel configured for SSR (`is_server = true`).
    #[must_use]
    pub fn server(name: impl Into<String>) -> Self {
        let ch = Self::new(name);
        ch.state.lock().unwrap().is_server = true;
        ch
    }

    /// Returns the storage key name (default `"better-auth.message"`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets whether this channel behaves as an SSR/server environment (where `window` is undefined).
    pub fn set_server(&self, is_server: bool) {
        self.state.lock().unwrap().is_server = is_server;
    }

    /// Returns all messages sent via [`BroadcastChannel::post`].
    #[must_use]
    pub fn posted_messages(&self) -> Vec<BroadcastMessage> {
        self.state.lock().unwrap().posted.clone()
    }

    /// Returns the number of active subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.state.lock().unwrap().listeners.len()
    }

    /// Returns the number of active `setup()` storage handlers.
    #[must_use]
    pub fn active_setup_count(&self) -> usize {
        self.state.lock().unwrap().storage_handlers.len()
    }

    /// Returns how many storage handlers have been cleanly removed via setup cleanup.
    #[must_use]
    pub fn removed_setup_count(&self) -> usize {
        self.state.lock().unwrap().teardown_removed_count
    }

    /// Dispatches a simulated browser `storage` event to all active `setup()` handlers.
    pub fn dispatch_storage_event(&self, event: &StorageEvent) {
        let handlers: Vec<StorageHandlerFn> = {
            let guard = self.state.lock().unwrap();
            guard
                .storage_handlers
                .iter()
                .map(|entry| Arc::clone(&entry.handler))
                .collect()
        };
        for handler in handlers {
            handler(event);
        }
    }
}

impl BroadcastChannel for DefaultBroadcastChannel {
    fn post(&self, mut message: BroadcastMessage) {
        let mut guard = self.state.lock().unwrap();
        if guard.is_server {
            return;
        }
        if message.timestamp == 0 {
            message.timestamp = Utc::now().timestamp();
        }
        guard.posted.push(message);
    }

    fn subscribe(&self, listener: BroadcastListener) -> Unsubscribe {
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
        let state_check = self.state.lock().unwrap();
        if state_check.is_server {
            return Unsubscribe::noop();
        }
        drop(state_check);

        let channel_name = self.name.clone();
        let state_for_handler = Arc::clone(&self.state);
        let handler: StorageHandlerFn = Arc::new(move |event| {
            if event.key != channel_name {
                return;
            }
            let raw = event.new_value.as_deref().unwrap_or("{}");
            let Ok(message) = serde_json::from_str::<BroadcastMessage>(raw) else {
                return;
            };
            if message.event.as_deref() != Some("session") || message.data.is_none() {
                return;
            }
            let listeners: Vec<BroadcastListener> = {
                let guard = state_for_handler.lock().unwrap();
                guard.listeners.iter().map(|(_, l)| Arc::clone(l)).collect()
            };
            for listener in listeners {
                listener(&message);
            }
        });

        let id = {
            let mut guard = self.state.lock().unwrap();
            let id = guard.next_id;
            guard.next_id += 1;
            guard
                .storage_handlers
                .push(StorageHandlerEntry { id, handler });
            id
        };

        // Cleanup works even if `is_server` was toggled to true after setup (simulating DOM teardown).
        let state = Arc::clone(&self.state);
        Unsubscribe::new(move || {
            let mut guard = state.lock().unwrap();
            let before = guard.storage_handlers.len();
            guard.storage_handlers.retain(|entry| entry.id != id);
            if guard.storage_handlers.len() < before {
                guard.teardown_removed_count += 1;
            }
        })
    }
}

static GLOBAL_BROADCAST_CHANNEL: LazyLock<Arc<DefaultBroadcastChannel>> =
    LazyLock::new(|| Arc::new(DefaultBroadcastChannel::default()));

/// Returns the process-wide default [`DefaultBroadcastChannel`], mirroring `getGlobalBroadcastChannel`.
#[must_use]
pub fn get_global_broadcast_channel() -> Arc<DefaultBroadcastChannel> {
    Arc::clone(&GLOBAL_BROADCAST_CHANNEL)
}
