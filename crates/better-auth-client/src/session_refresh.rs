//! Automatic session polling, window-focus/visibility refetch, online reconnect refetch,
//! and cross-tab broadcast synchronization.
//!
//! Ported from `packages/better-auth/src/client/session-refresh.ts`.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::atom::{Atom, Unsubscribe};
use crate::broadcast_channel::{BroadcastMessage, BroadcastTrigger};
use crate::environment::ClientEnvironment;

/// Rate limit: don't refetch on focus if a session request was made within this many seconds.
pub const FOCUS_REFETCH_RATE_LIMIT_SECONDS: u64 = 5;

/// Session refresh configuration mirroring `BetterAuthClientOptions["sessionOptions"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOptions {
    /// Polling interval in seconds (`0` disables polling).
    pub refetch_interval: u64,
    /// Whether to refetch when the window regains focus/visibility (default `true`).
    pub refetch_on_window_focus: bool,
    /// Whether to allow refetching while offline (default `false`).
    pub refetch_when_offline: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            refetch_interval: 0,
            refetch_on_window_focus: true,
            refetch_when_offline: false,
        }
    }
}

/// Trigger source for [`SessionRefreshManager::trigger_refetch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRefreshEvent {
    Poll,
    VisibilityChange,
    Storage,
    Direct,
}

pub type FetchSessionFn = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
pub type ShouldPollFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Construction inputs for [`create_session_refresh_manager`].
pub struct SessionRefreshOptions {
    pub fetch_session: FetchSessionFn,
    pub should_poll_session: Option<ShouldPollFn>,
    pub session_signal: Atom<bool>,
    pub session_options: SessionOptions,
    pub environment: ClientEnvironment,
}

struct SessionRefreshState {
    is_initialized: bool,
    /// Monotonically incremented on every `init()` and `cleanup()` transition so a concurrent
    /// `init()` racing `cleanup()` never leaves behind orphaned listeners or polling tasks.
    lifecycle_generation: u64,
    last_session_request: Option<Instant>,
    poll_task: Option<JoinHandle<()>>,
    unsubscribe_broadcast: Option<Unsubscribe>,
    unsubscribe_focus: Option<Unsubscribe>,
    unsubscribe_online: Option<Unsubscribe>,
    unsubscribe_signal: Option<Unsubscribe>,
    cleanup_broadcast_setup: Option<Unsubscribe>,
    cleanup_focus_setup: Option<Unsubscribe>,
    cleanup_online_setup: Option<Unsubscribe>,
}

pub(crate) struct SessionRefreshInner {
    fetch_session: FetchSessionFn,
    should_poll_session: ShouldPollFn,
    session_signal: Atom<bool>,
    options: SessionOptions,
    env: ClientEnvironment,
    state: Mutex<SessionRefreshState>,
}

impl Drop for SessionRefreshInner {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            state.is_initialized = false;
            state.lifecycle_generation = state.lifecycle_generation.wrapping_add(1);
            if let Some(task) = state.poll_task.take() {
                task.abort();
            }
            for unsub in [
                state.unsubscribe_broadcast.take(),
                state.unsubscribe_focus.take(),
                state.unsubscribe_online.take(),
                state.unsubscribe_signal.take(),
                state.cleanup_broadcast_setup.take(),
                state.cleanup_focus_setup.take(),
                state.cleanup_online_setup.take(),
            ]
            .into_iter()
            .flatten()
            {
                unsub.unsubscribe();
            }
        }
    }
}

/// Manages session polling, focus/online listeners, cross-tab broadcasts, and signal refetches.
#[derive(Clone)]
pub struct SessionRefreshManager {
    inner: Arc<SessionRefreshInner>,
}

impl std::fmt::Debug for SessionRefreshManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRefreshManager")
            .field("options", &self.inner.options)
            .finish_non_exhaustive()
    }
}

impl SessionRefreshManager {
    pub(crate) fn downgrade(&self) -> Weak<SessionRefreshInner> {
        Arc::downgrade(&self.inner)
    }

    pub(crate) fn from_weak(weak: &Weak<SessionRefreshInner>) -> Option<Self> {
        weak.upgrade().map(|inner| Self { inner })
    }

    fn should_refetch(&self) -> bool {
        self.inner.options.refetch_when_offline || self.inner.env.online_manager.is_online()
    }

    fn spawn_fetch(&self) {
        let fut = (self.inner.fetch_session)();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        } else if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(fut);
        }
    }

    /// Triggers a session refetch subject to online state and visibility rate limiting.
    pub fn trigger_refetch(&self, event: SessionRefreshEvent) {
        if !self.should_refetch() {
            return;
        }

        match event {
            SessionRefreshEvent::Storage | SessionRefreshEvent::Direct => {
                self.spawn_fetch();
            }
            SessionRefreshEvent::Poll => {
                {
                    let mut guard = self.inner.state.lock().unwrap();
                    guard.last_session_request = Some(Instant::now());
                }
                self.spawn_fetch();
            }
            SessionRefreshEvent::VisibilityChange => {
                let now = Instant::now();
                {
                    let mut guard = self.inner.state.lock().unwrap();
                    if let Some(last) = guard.last_session_request
                        && now.saturating_duration_since(last)
                            < Duration::from_secs(FOCUS_REFETCH_RATE_LIMIT_SECONDS)
                    {
                        return;
                    }
                    guard.last_session_request = Some(now);
                }
                self.spawn_fetch();
            }
        }
    }

    /// Broadcasts a cross-tab session update message (`signout`, `getSession`, or `updateUser`).
    pub fn broadcast_session_update(&self, trigger: BroadcastTrigger) {
        self.inner
            .env
            .broadcast_channel
            .post(BroadcastMessage::session(trigger));
    }

    /// Initializes all signal, polling, broadcast, focus, and online subscriptions.
    ///
    /// In SSR (`is_server == true`), only subscribes to `$sessionSignal` and skips timers and
    /// process-wide DOM listeners (matching upstream `session-refresh.ts`).
    pub fn init(&self) {
        let generation = {
            let mut guard = self.inner.state.lock().unwrap();
            if guard.is_initialized {
                return;
            }
            guard.is_initialized = true;
            guard.lifecycle_generation = guard.lifecycle_generation.wrapping_add(1);
            guard.lifecycle_generation
        };

        // Always subscribe to $sessionSignal using a Weak handle to prevent reference cycles
        let weak_for_signal = self.downgrade();
        let unsub_signal = self.inner.session_signal.listen(move |_, _| {
            if let Some(mgr) = Self::from_weak(&weak_for_signal) {
                mgr.spawn_fetch();
            }
        });
        {
            let mut guard = self.inner.state.lock().unwrap();
            if !guard.is_initialized || guard.lifecycle_generation != generation {
                drop(guard);
                unsub_signal.unsubscribe();
                return;
            }
            guard.unsubscribe_signal = Some(unsub_signal);
        }

        if self.inner.env.is_server() {
            return;
        }

        // Polling
        let poll_task = if self.inner.options.refetch_interval > 0
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let interval_secs = self.inner.options.refetch_interval;
            let weak_for_poll = self.downgrade();
            let period = Duration::from_secs(interval_secs);
            let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
            Some(handle.spawn(async move {
                loop {
                    ticker.tick().await;
                    let Some(mgr) = Self::from_weak(&weak_for_poll) else {
                        break;
                    };
                    let still_active = {
                        let guard = mgr.inner.state.lock().unwrap();
                        guard.is_initialized && guard.lifecycle_generation == generation
                    };
                    if !still_active {
                        break;
                    }
                    if (mgr.inner.should_poll_session)() {
                        mgr.trigger_refetch(SessionRefreshEvent::Poll);
                    }
                }
            }))
        } else {
            None
        };

        // Broadcast subscription (Weak reference)
        let weak_for_broadcast = self.downgrade();
        let unsub_broadcast = self
            .inner
            .env
            .broadcast_channel
            .subscribe(Arc::new(move |_| {
                if let Some(mgr) = Self::from_weak(&weak_for_broadcast) {
                    mgr.trigger_refetch(SessionRefreshEvent::Storage);
                }
            }));

        // Focus subscription (Weak reference)
        let unsub_focus = if self.inner.options.refetch_on_window_focus {
            let weak_for_focus = self.downgrade();
            Some(self.inner.env.focus_manager.subscribe(Arc::new(move |_| {
                if let Some(mgr) = Self::from_weak(&weak_for_focus) {
                    mgr.trigger_refetch(SessionRefreshEvent::VisibilityChange);
                }
            })))
        } else {
            None
        };

        // Online subscription (Weak reference)
        let weak_for_online = self.downgrade();
        let unsub_online = self
            .inner
            .env
            .online_manager
            .subscribe(Arc::new(move |online| {
                if online && let Some(mgr) = Self::from_weak(&weak_for_online) {
                    mgr.trigger_refetch(SessionRefreshEvent::VisibilityChange);
                }
            }));

        // Setup platform listeners
        let cleanup_broadcast_setup = self.inner.env.broadcast_channel.setup();
        let cleanup_focus_setup = self.inner.env.focus_manager.setup();
        let cleanup_online_setup = self.inner.env.online_manager.setup();

        let mut guard = self.inner.state.lock().unwrap();
        if !guard.is_initialized || guard.lifecycle_generation != generation {
            // `cleanup()` raced with `init()`; immediately dispose of all newly created
            // registrations and polling tasks so nothing is orphaned.
            drop(guard);
            if let Some(task) = poll_task {
                task.abort();
            }
            unsub_broadcast.unsubscribe();
            if let Some(u) = unsub_focus {
                u.unsubscribe();
            }
            unsub_online.unsubscribe();
            cleanup_broadcast_setup.unsubscribe();
            cleanup_focus_setup.unsubscribe();
            cleanup_online_setup.unsubscribe();
            return;
        }

        guard.poll_task = poll_task;
        guard.unsubscribe_broadcast = Some(unsub_broadcast);
        guard.unsubscribe_focus = unsub_focus;
        guard.unsubscribe_online = Some(unsub_online);
        guard.cleanup_broadcast_setup = Some(cleanup_broadcast_setup);
        guard.cleanup_focus_setup = Some(cleanup_focus_setup);
        guard.cleanup_online_setup = Some(cleanup_online_setup);
    }

    /// Tears down all polling tasks, subscriptions, and platform listeners.
    pub fn cleanup(&self) {
        let (
            poll_task,
            unsub_broadcast,
            unsub_focus,
            unsub_online,
            unsub_signal,
            cleanup_broadcast,
            cleanup_focus,
            cleanup_online,
        ) = {
            let mut guard = self.inner.state.lock().unwrap();
            if !guard.is_initialized {
                return;
            }
            guard.is_initialized = false;
            guard.lifecycle_generation = guard.lifecycle_generation.wrapping_add(1);
            guard.last_session_request = None;
            (
                guard.poll_task.take(),
                guard.unsubscribe_broadcast.take(),
                guard.unsubscribe_focus.take(),
                guard.unsubscribe_online.take(),
                guard.unsubscribe_signal.take(),
                guard.cleanup_broadcast_setup.take(),
                guard.cleanup_focus_setup.take(),
                guard.cleanup_online_setup.take(),
            )
        };

        if let Some(task) = poll_task {
            task.abort();
        }
        if let Some(u) = unsub_broadcast {
            u.unsubscribe();
        }
        if let Some(u) = unsub_focus {
            u.unsubscribe();
        }
        if let Some(u) = unsub_online {
            u.unsubscribe();
        }
        if let Some(u) = unsub_signal {
            u.unsubscribe();
        }
        if let Some(u) = cleanup_broadcast {
            u.unsubscribe();
        }
        if let Some(u) = cleanup_focus {
            u.unsubscribe();
        }
        if let Some(u) = cleanup_online {
            u.unsubscribe();
        }
    }
}

/// Creates a [`SessionRefreshManager`], mirroring `createSessionRefreshManager` in upstream.
#[must_use]
pub fn create_session_refresh_manager(opts: SessionRefreshOptions) -> SessionRefreshManager {
    SessionRefreshManager {
        inner: Arc::new(SessionRefreshInner {
            fetch_session: opts.fetch_session,
            should_poll_session: opts
                .should_poll_session
                .unwrap_or_else(|| Arc::new(|| true)),
            session_signal: opts.session_signal,
            options: opts.session_options,
            env: opts.environment,
            state: Mutex::new(SessionRefreshState {
                is_initialized: false,
                lifecycle_generation: 0,
                last_session_request: None,
                poll_task: None,
                unsubscribe_broadcast: None,
                unsubscribe_focus: None,
                unsubscribe_online: None,
                unsubscribe_signal: None,
                cleanup_broadcast_setup: None,
                cleanup_focus_setup: None,
                cleanup_online_setup: None,
            }),
        }),
    }
}
