//! Reactive auth query cache store and session atom.
//!
//! Ported from:
//! - `packages/better-auth/src/client/query.ts`
//! - `packages/better-auth/src/client/query-atom.ts`
//! - `packages/better-auth/src/client/session-atom.ts`

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use better_auth_core::types::{Session, User};
use chrono::{DateTime, Utc};
use http::Method;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::atom::{Atom, STORE_UNMOUNT_DELAY, Unsubscribe, WeakAtom, create_auth_query_atom};
use crate::broadcast_channel::BroadcastTrigger;
use crate::environment::ClientEnvironment;
use crate::equality::{is_json_equal, with_equality};
use crate::error::{ClientError, FetchError};
use crate::fetch::{CancelController, CancelToken, FetchClient, FetchOptions};
use crate::parser::parse_iso_date;
use crate::session_refresh::{
    SessionOptions, SessionRefreshManager, SessionRefreshOptions, create_session_refresh_manager,
};

/// Mount deduplication interval aligned with `STORE_UNMOUNT_DELAY` (1000ms).
pub const SESSION_MOUNT_DEDUPE_INTERVAL: Duration = STORE_UNMOUNT_DELAY;

/// Optional query parameters for `getSession` / `refetch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionQueryParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_cookie_cache: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_refresh: Option<bool>,
}

impl SessionQueryParams {
    /// Converts query params into string key-value pairs for URL encoding.
    #[must_use]
    pub fn to_query_map(&self) -> IndexMap<String, String> {
        let mut map = IndexMap::new();
        if let Some(v) = self.disable_cookie_cache {
            map.insert("disableCookieCache".to_string(), v.to_string());
        }
        if let Some(v) = self.disable_refresh {
            map.insert("disableRefresh".to_string(), v.to_string());
        }
        map
    }
}

/// Refetch callback stored inside [`AuthQueryState`].
pub type RefetchFn = Arc<
    dyn Fn(Option<SessionQueryParams>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync,
>;

type WeakRefetchFn = Weak<
    dyn Fn(Option<SessionQueryParams>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync,
>;

/// Reactive query state held inside an [`AuthQueryAtom<T>`].
///
/// Mirrors `AuthQueryState<T>` in `packages/better-auth/src/client/query.ts`.
pub struct AuthQueryState<T> {
    /// Cached response data wrapped in `Arc<T>` so pointer identity is preserved when a
    /// refetch returns structurally identical JSON.
    pub data: Option<Arc<T>>,
    pub error: Option<FetchError>,
    pub is_pending: bool,
    pub is_refetching: bool,
    refetch_fn: RefetchFn,
}

impl<T> Clone for AuthQueryState<T> {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            error: self.error.clone(),
            is_pending: self.is_pending,
            is_refetching: self.is_refetching,
            refetch_fn: Arc::clone(&self.refetch_fn),
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for AuthQueryState<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthQueryState")
            .field("data", &self.data)
            .field("error", &self.error)
            .field("is_pending", &self.is_pending)
            .field("is_refetching", &self.is_refetching)
            .finish_non_exhaustive()
    }
}

impl<T> AuthQueryState<T> {
    /// Triggers a refetch with optional [`SessionQueryParams`].
    pub fn refetch(
        &self,
        query_params: Option<SessionQueryParams>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        (self.refetch_fn)(query_params)
    }

    /// Returns `true` if `self` and `other` share the same underlying `refetch` callback.
    #[must_use]
    pub fn same_refetch(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.refetch_fn, &other.refetch_fn)
    }
}

/// Branded reactive atom holding [`AuthQueryState<T>`].
pub type AuthQueryAtom<T> = Atom<AuthQueryState<T>>;

/// Dynamic fetch options callback for [`QueryFetchOptions::Dynamic`].
pub type DynamicFetchOptionsFn<T> = Arc<dyn Fn(&AuthQueryState<T>) -> FetchOptions + Send + Sync>;

/// Dynamic or static fetch options provider for [`use_auth_query`].
pub enum QueryFetchOptions<T> {
    Static(Box<FetchOptions>),
    Dynamic(DynamicFetchOptionsFn<T>),
}

impl<T> From<FetchOptions> for QueryFetchOptions<T> {
    fn from(opts: FetchOptions) -> Self {
        Self::Static(Box::new(opts))
    }
}

fn is_auth_query_state_equal<T: Serialize>(a: &AuthQueryState<T>, b: &AuthQueryState<T>) -> bool {
    let data_eq = match (&a.data, &b.data) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            if Arc::ptr_eq(x, y) {
                true
            } else {
                match (
                    serde_json::to_value(x.as_ref()),
                    serde_json::to_value(y.as_ref()),
                ) {
                    (Ok(vx), Ok(vy)) => is_json_equal(&vx, &vy),
                    _ => false,
                }
            }
        }
        _ => false,
    };

    data_eq
        && a.error == b.error
        && a.is_pending == b.is_pending
        && a.is_refetching == b.is_refetching
        && a.same_refetch(b)
}

/// Atomically verifies `request_id == *latest` and commits the next [`AuthQueryState<T>`] under
/// a single critical section, releasing all locks BEFORE invoking atom listeners.
fn commit_query_if_latest<T: Send + Sync + 'static>(
    latest: &Arc<Mutex<u64>>,
    request_id: u64,
    atom: &AuthQueryAtom<T>,
    build_next: impl FnOnce(&Arc<AuthQueryState<T>>) -> AuthQueryState<T>,
) {
    let notify = {
        let guard = latest.lock().unwrap();
        if *guard != request_id {
            None
        } else {
            let current = atom.value_arc();
            let next = Arc::new(build_next(&current));
            atom.replace_value_deferred_notify(next)
        }
    };
    if let Some((old, new_val, listeners)) = notify {
        Atom::notify_listeners(&old, &new_val, listeners);
    }
}

/// Creates a reactive query atom that fetches `path` on mount and whenever any signal in
/// `signals` changes.
///
/// Mirrors `useAuthQuery` in `packages/better-auth/src/client/query.ts`.
pub fn use_auth_query<T>(
    signals: Vec<Atom<bool>>,
    path: impl Into<String>,
    fetcher: FetchClient,
    options: Option<QueryFetchOptions<T>>,
    environment: ClientEnvironment,
) -> AuthQueryAtom<T>
where
    T: Serialize + serde::de::DeserializeOwned + Send + Sync + 'static,
{
    let path = Arc::new(path.into());
    let options = options.map(Arc::new);
    let latest_request_id = Arc::new(Mutex::new(0_u64));

    // Weak late-bound holders so `refetch` closure and atom NEVER form a strong Arc cycle.
    let atom_holder: Arc<Mutex<Option<WeakAtom<AuthQueryState<T>>>>> = Arc::new(Mutex::new(None));
    let refetch_holder: Arc<Mutex<Option<WeakRefetchFn>>> = Arc::new(Mutex::new(None));

    let atom_for_fn = Arc::clone(&atom_holder);
    let refetch_for_fn = Arc::clone(&refetch_holder);
    let latest_for_fn = Arc::clone(&latest_request_id);
    let path_for_fn = Arc::clone(&path);
    let fetcher_for_fn = fetcher;
    let options_for_fn = options;

    let run_fetch: RefetchFn = Arc::new(move |query_params: Option<SessionQueryParams>| {
        let atom_opt = atom_for_fn
            .lock()
            .unwrap()
            .as_ref()
            .and_then(WeakAtom::upgrade);
        let refetch_opt = refetch_for_fn
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade);
        let latest = Arc::clone(&latest_for_fn);
        let path = Arc::clone(&path_for_fn);
        let fetcher = fetcher_for_fn.clone();
        let options = options_for_fn.clone();

        Box::pin(async move {
            let (Some(atom), Some(refetch_fn)) = (atom_opt, refetch_opt) else {
                return;
            };

            let request_id = {
                let mut guard = latest.lock().unwrap();
                *guard += 1;
                *guard
            };

            let user_opts = match options.as_deref() {
                Some(QueryFetchOptions::Static(o)) => (**o).clone(),
                Some(QueryFetchOptions::Dynamic(f)) => {
                    let current = atom.value_arc();
                    f(current.as_ref())
                }
                None => FetchOptions::default(),
            };

            let user_on_request = user_opts.on_request.clone();
            let user_on_success = user_opts.on_success.clone();
            let user_on_error = user_opts.on_error.clone();

            let mut call_opts = user_opts;
            if let Some(qp) = query_params {
                for (k, v) in qp.to_query_map() {
                    call_opts.query.insert(k, v);
                }
            }

            // Wrap on_request
            let atom_req = atom.clone();
            let latest_req = Arc::clone(&latest);
            let refetch_req = Arc::clone(&refetch_fn);
            call_opts.on_request = Some(Arc::new(move |ctx| {
                let atom = atom_req.clone();
                let latest = Arc::clone(&latest_req);
                let refetch_fn = Arc::clone(&refetch_req);
                let user_cb = user_on_request.clone();
                Box::pin(async move {
                    commit_query_if_latest(&latest, request_id, &atom, |current| AuthQueryState {
                        is_pending: current.data.is_none(),
                        data: current.data.clone(),
                        error: None,
                        is_refetching: true,
                        refetch_fn,
                    });
                    if let Some(cb) = user_cb {
                        cb(ctx).await;
                    }
                })
            }));

            // Wrap on_success
            let atom_ok = atom.clone();
            let latest_ok = Arc::clone(&latest);
            let refetch_ok = Arc::clone(&refetch_fn);
            call_opts.on_success = Some(Arc::new(move |ctx| {
                let atom = atom_ok.clone();
                let latest = Arc::clone(&latest_ok);
                let refetch_fn = Arc::clone(&refetch_ok);
                let user_cb = user_on_success.clone();
                Box::pin(async move {
                    let parsed_result: Result<Option<T>, FetchError> = if ctx.data.is_null() {
                        Ok(None)
                    } else {
                        serde_json::from_value::<T>(ctx.data.clone())
                            .map(Some)
                            .map_err(|e| {
                                FetchError::from_client_error(&ClientError::Parse(e.to_string()))
                            })
                    };

                    commit_query_if_latest(
                        &latest,
                        request_id,
                        &atom,
                        |current| match parsed_result {
                            Ok(new_data) => {
                                let stable_data = match (&current.data, new_data) {
                                    (Some(existing), Some(parsed)) => {
                                        let same = match (
                                            serde_json::to_value(existing.as_ref()),
                                            serde_json::to_value(&parsed),
                                        ) {
                                            (Ok(a), Ok(b)) => is_json_equal(&a, &b),
                                            _ => false,
                                        };
                                        if same {
                                            Some(Arc::clone(existing))
                                        } else {
                                            Some(Arc::new(parsed))
                                        }
                                    }
                                    (_, Some(parsed)) => Some(Arc::new(parsed)),
                                    (_, None) => None,
                                };
                                AuthQueryState {
                                    data: stable_data,
                                    error: None,
                                    is_pending: false,
                                    is_refetching: false,
                                    refetch_fn,
                                }
                            }
                            Err(parse_err) => AuthQueryState {
                                data: current.data.clone(),
                                error: Some(parse_err),
                                is_pending: false,
                                is_refetching: false,
                                refetch_fn,
                            },
                        },
                    );

                    if let Some(cb) = user_cb {
                        cb(ctx).await;
                    }
                })
            }));

            // Wrap on_error
            let atom_err = atom.clone();
            let latest_err = Arc::clone(&latest);
            let refetch_err = Arc::clone(&refetch_fn);
            call_opts.on_error = Some(Arc::new(move |ctx| {
                let atom = atom_err.clone();
                let latest = Arc::clone(&latest_err);
                let refetch_fn = Arc::clone(&refetch_err);
                let user_cb = user_on_error.clone();
                Box::pin(async move {
                    if ctx.retry_attempts > 0 && ctx.retry_attempt < ctx.retry_attempts {
                        return;
                    }
                    commit_query_if_latest(&latest, request_id, &atom, |current| {
                        let is_unauthorized = ctx.error.status == Some(401);
                        AuthQueryState {
                            error: Some(ctx.error.clone()),
                            data: if is_unauthorized {
                                None
                            } else {
                                current.data.clone()
                            },
                            is_pending: false,
                            is_refetching: false,
                            refetch_fn,
                        }
                    });
                    if let Some(cb) = user_cb {
                        cb(ctx).await;
                    }
                })
            }));

            if let Err(err) = fetcher.fetch_value(&path, Some(call_opts)).await {
                commit_query_if_latest(&latest, request_id, &atom, |current| AuthQueryState {
                    error: Some(FetchError::from_client_error(&err)),
                    data: current.data.clone(),
                    is_pending: false,
                    is_refetching: false,
                    refetch_fn,
                });
            }
        })
    });

    *refetch_holder.lock().unwrap() = Some(Arc::downgrade(&run_fetch));

    let value: AuthQueryAtom<T> = create_auth_query_atom(AuthQueryState {
        data: None,
        error: None,
        is_pending: true,
        is_refetching: false,
        refetch_fn: Arc::clone(&run_fetch),
    });

    *atom_holder.lock().unwrap() = Some(value.downgrade());

    // Mount hook 1: attach equality gate on mount and clean it up on unmount (uses WeakAtom)
    let value_weak_for_eq = value.downgrade();
    let _ = value.on_mount(move || match value_weak_for_eq.upgrade() {
        Some(atom) => with_equality(&atom, is_auth_query_state_equal),
        None => Unsubscribe::noop(),
    });

    // Mount hook 2: mount fetch + signal subscriptions (uses WeakRefetchFn)
    struct MountFlags {
        is_mount_fetch_pending: bool,
        is_mounted: bool,
        should_refetch_after_pending: bool,
    }
    let mount_flags = Arc::new(Mutex::new(MountFlags {
        is_mount_fetch_pending: false,
        is_mounted: false,
        should_refetch_after_pending: false,
    }));

    fn trigger_fetch_on_mount(flags: Arc<Mutex<MountFlags>>, weak_fetch: WeakRefetchFn) {
        let Some(run_fetch) = weak_fetch.upgrade() else {
            return;
        };
        {
            let mut guard = flags.lock().unwrap();
            if guard.is_mount_fetch_pending {
                guard.should_refetch_after_pending = true;
                return;
            }
            guard.is_mount_fetch_pending = true;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                (run_fetch)(None).await;
                drop(run_fetch);
                let should_refetch = {
                    let mut guard = flags.lock().unwrap();
                    guard.is_mount_fetch_pending = false;
                    let r = guard.should_refetch_after_pending && guard.is_mounted;
                    guard.should_refetch_after_pending = false;
                    r
                };
                if should_refetch {
                    trigger_fetch_on_mount(flags, weak_fetch);
                }
            });
        }
    }

    let flags_for_mount = Arc::clone(&mount_flags);
    let weak_run_for_mount = Arc::downgrade(&run_fetch);
    let _ = value.on_mount(move || {
        if environment.is_server() {
            return Unsubscribe::noop();
        }

        {
            let mut guard = flags_for_mount.lock().unwrap();
            guard.is_mounted = true;
        }

        let is_initialized = Arc::new(AtomicBool::new(false));
        let timer_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(None));

        let mut cleanups = Vec::with_capacity(signals.len());
        for sig in &signals {
            let is_init = Arc::clone(&is_initialized);
            let timer = Arc::clone(&timer_handle);
            let flags = Arc::clone(&flags_for_mount);
            let weak_run = Weak::clone(&weak_run_for_mount);
            cleanups.push(sig.listen(move |_, _| {
                if is_init.load(Ordering::SeqCst) {
                    if let Some(run_fn) = weak_run.upgrade()
                        && let Ok(handle) = tokio::runtime::Handle::try_current()
                    {
                        let fut = (run_fn)(None);
                        handle.spawn(fut);
                    }
                } else {
                    is_init.store(true, Ordering::SeqCst);
                    if let Some(t) = timer.lock().unwrap().take() {
                        t.abort();
                    }
                    trigger_fetch_on_mount(Arc::clone(&flags), Weak::clone(&weak_run));
                }
            }));
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let is_init = Arc::clone(&is_initialized);
            let flags = Arc::clone(&flags_for_mount);
            let weak_run = Weak::clone(&weak_run_for_mount);
            let sleep = tokio::time::sleep(Duration::ZERO);
            let task = handle.spawn(async move {
                sleep.await;
                if !is_init.swap(true, Ordering::SeqCst) {
                    trigger_fetch_on_mount(flags, weak_run);
                }
            });
            *timer_handle.lock().unwrap() = Some(task);
        }

        let flags_cleanup = Arc::clone(&flags_for_mount);
        let timer_cleanup = Arc::clone(&timer_handle);
        Unsubscribe::new(move || {
            flags_cleanup.lock().unwrap().is_mounted = false;
            for c in cleanups {
                c.unsubscribe();
            }
            if let Some(t) = timer_cleanup.lock().unwrap().take() {
                t.abort();
            }
        })
    });

    value
}

/// Session payload held by [`SessionAtom`].
///
/// Supports both full Better Auth `{ user: User, session: Session }` payloads and partial/custom
/// session objects (matching `SessionData = { user: User; session: Session } & Record<string, any>`).
///
/// `Debug` output is intentionally redacted so session tokens and user secrets are never leaked to logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionData {
    pub raw: Value,
}

impl std::fmt::Debug for SessionData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionData")
            .field("has_user", &self.user_value().is_some())
            .field("has_session", &self.session_value().is_some())
            .finish_non_exhaustive()
    }
}

impl SessionData {
    /// Creates [`SessionData`] from a raw JSON [`Value`].
    #[must_use]
    pub fn new(raw: Value) -> Self {
        Self { raw }
    }

    /// Creates [`SessionData`] from typed [`User`] and [`Session`] records.
    #[must_use]
    pub fn from_user_and_session(user: &User, session: &Session) -> Self {
        let mut map = Map::new();
        map.insert(
            "user".to_string(),
            serde_json::to_value(user).unwrap_or(Value::Null),
        );
        map.insert(
            "session".to_string(),
            serde_json::to_value(session).unwrap_or(Value::Null),
        );
        Self {
            raw: Value::Object(map),
        }
    }

    /// Returns the raw `user` JSON value if present.
    #[must_use]
    pub fn user_value(&self) -> Option<&Value> {
        self.raw.get("user").filter(|v| !v.is_null())
    }

    /// Returns the raw `session` JSON value if present.
    #[must_use]
    pub fn session_value(&self) -> Option<&Value> {
        self.raw.get("session").filter(|v| !v.is_null())
    }

    /// Attempts to deserialize the `user` field into [`User`].
    #[must_use]
    pub fn user(&self) -> Option<User> {
        self.user_value()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Attempts to deserialize the `session` field into [`Session`].
    #[must_use]
    pub fn session(&self) -> Option<Session> {
        self.session_value()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Extracts `session.expiresAt` if present as an ISO-8601 string or epoch milliseconds.
    #[must_use]
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        let exp = self.session_value()?.get("expiresAt")?;
        if let Some(s) = exp.as_str() {
            parse_iso_date(s).or_else(|| {
                DateTime::parse_from_rfc3339(s)
                    .ok()
                    .map(|d| d.with_timezone(&Utc))
            })
        } else if let Some(ms) = exp.as_i64() {
            DateTime::from_timestamp_millis(ms)
        } else {
            None
        }
    }
}

impl From<Value> for SessionData {
    fn from(raw: Value) -> Self {
        Self { raw }
    }
}

/// Reactive session atom mirroring `SessionAtom` in `session-atom.ts`.
pub type SessionAtom = AuthQueryAtom<SessionData>;

/// Hydrates a [`SessionAtom`] on the client without leaking across SSR requests.
///
/// Mirrors `hydrateSessionAtom(sessionAtom, session)` in `session-atom.ts`.
pub fn hydrate_session_atom(
    session_atom: &SessionAtom,
    session: Option<SessionData>,
    is_server: bool,
) {
    if is_server {
        return;
    }
    let Some(session_data) = session else {
        return;
    };
    let current = session_atom.value_arc();
    if current.data.is_some() {
        return;
    }
    session_atom.set(AuthQueryState {
        data: Some(Arc::new(session_data)),
        error: None,
        is_pending: false,
        is_refetching: current.is_refetching,
        refetch_fn: Arc::clone(&current.refetch_fn),
    });
}

fn normalize_session_data(data: Option<Value>) -> Option<SessionData> {
    let val = data?;
    if val.is_null() {
        return None;
    }
    if let Some(obj) = val.as_object() {
        let session_is_null = matches!(obj.get("session"), Some(Value::Null));
        let user_is_null = matches!(obj.get("user"), Some(Value::Null));
        if session_is_null && user_is_null {
            return None;
        }
    }
    Some(SessionData::new(val))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionFetchOutcome {
    Aborted,
    Failed,
    Stale,
    Fresh,
}

struct SessionFlight {
    id: u64,
    cancel: CancelController,
    revision: u64,
    done_rx: watch::Receiver<bool>,
}

impl SessionFlight {
    fn cancel(&self) {
        self.cancel.cancel("superseded");
    }

    async fn wait(&self) {
        let mut rx = self.done_rx.clone();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

struct FlightState {
    next_flight_id: u64,
    flight: Option<Arc<SessionFlight>>,
    fresh_until: Option<Instant>,
    session_revision: u64,
}

/// Drop guard guaranteeing that waiters on [`SessionFlight::wait`] ALWAYS wake up and active
/// flight pointers are cleared even on panic or task cancellation.
struct FlightGuard {
    flight_id: u64,
    flight_state: Arc<Mutex<FlightState>>,
    done_tx: Option<watch::Sender<bool>>,
}

impl FlightGuard {
    fn settle(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        if let Ok(mut guard) = self.flight_state.lock()
            && guard
                .flight
                .as_ref()
                .is_some_and(|f| f.id == self.flight_id)
        {
            guard.flight = None;
        }
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) type BroadcastTriggerFn = Arc<dyn Fn(BroadcastTrigger) + Send + Sync>;

/// Bundle returned by [`get_session_atom`].
#[derive(Clone)]
pub struct SessionAtomBundle {
    pub session: SessionAtom,
    pub session_signal: Atom<bool>,
    pub(crate) broadcast_fn: Arc<Mutex<BroadcastTriggerFn>>,
}

impl SessionAtomBundle {
    /// Broadcasts a session update event (`signout`, `getSession`, `updateUser`).
    pub fn broadcast_session_update(&self, trigger: BroadcastTrigger) {
        let cb = Arc::clone(&self.broadcast_fn.lock().unwrap());
        cb(trigger);
    }
}

fn compute_fresh_until(session: &SessionAtom) -> Instant {
    let dedupe_deadline = Instant::now() + SESSION_MOUNT_DEDUPE_INTERVAL;
    if let Some(exp) = session
        .value_arc()
        .data
        .as_ref()
        .and_then(|d| d.expires_at())
    {
        let now_utc = Utc::now();
        if exp <= now_utc {
            return Instant::now();
        }
        if let Ok(remaining) = (exp - now_utc).to_std() {
            let exp_deadline = Instant::now() + remaining;
            return dedupe_deadline.min(exp_deadline);
        }
    }
    dedupe_deadline
}

/// Atomically verifies that `flight_id` is still the active, uncancelled flight and commits the
/// next session state under `flight_state`'s mutex, releasing ALL locks BEFORE invoking listeners.
fn commit_session_if_active(
    flight_state: &Arc<Mutex<FlightState>>,
    flight_id: u64,
    cancel_token: &CancelToken,
    session: &SessionAtom,
    mark_fresh_revision: Option<u64>,
    build_next: impl FnOnce(&Arc<AuthQueryState<SessionData>>) -> AuthQueryState<SessionData>,
) -> bool {
    let notify = {
        let mut guard = flight_state.lock().unwrap();
        let is_active = guard.flight.as_ref().is_some_and(|f| f.id == flight_id)
            && !cancel_token.is_cancelled();
        if !is_active {
            return false;
        }
        let current = session.value_arc();
        let next = Arc::new(build_next(&current));
        let deferred = session.replace_value_deferred_notify(next);
        if let Some(flight_revision) = mark_fresh_revision {
            guard.flight = None;
            if flight_revision == guard.session_revision {
                guard.fresh_until = Some(compute_fresh_until(session));
            }
        }
        deferred
    };
    if let Some((old, new_val, listeners)) = notify {
        Atom::notify_listeners(&old, &new_val, listeners);
    }
    true
}

/// Creates the reactive session store, `$sessionSignal`, mount deduplication, and refresh
/// lifecycle manager.
///
/// Mirrors `getSessionAtom($fetch, options)` in `packages/better-auth/src/client/session-atom.ts`.
#[must_use]
pub fn get_session_atom(
    fetcher: FetchClient,
    session_options: SessionOptions,
    environment: ClientEnvironment,
) -> SessionAtomBundle {
    let signal = Atom::new(false);

    let flight_state = Arc::new(Mutex::new(FlightState {
        next_flight_id: 1,
        flight: None,
        fresh_until: None,
        session_revision: 0,
    }));

    let fs_for_signal = Arc::clone(&flight_state);
    let _ = signal.listen(move |_, _| {
        let mut guard = fs_for_signal.lock().unwrap();
        guard.session_revision += 1;
        guard.fresh_until = None;
    });

    // Weak late-bound holders so `fetch_session` and `session` NEVER form a strong Arc cycle.
    let session_holder: Arc<Mutex<Option<WeakAtom<AuthQueryState<SessionData>>>>> =
        Arc::new(Mutex::new(None));
    let refetch_holder: Arc<Mutex<Option<WeakRefetchFn>>> = Arc::new(Mutex::new(None));

    #[derive(Clone, Copy)]
    struct FlightMeta {
        id: u64,
        revision: u64,
    }

    async fn execute_session_fetch(
        flight_state: &Arc<Mutex<FlightState>>,
        flight_meta: FlightMeta,
        session: &SessionAtom,
        fetcher: &FetchClient,
        refetch_fn: &RefetchFn,
        cancel_token: CancelToken,
        query_params: Option<SessionQueryParams>,
    ) -> SessionFetchOutcome {
        let flight_id = flight_meta.id;
        let flight_revision = flight_meta.revision;
        let started = commit_session_if_active(
            flight_state,
            flight_id,
            &cancel_token,
            session,
            None,
            |current| AuthQueryState {
                data: current.data.clone(),
                is_pending: current.data.is_none(),
                is_refetching: true,
                error: None,
                refetch_fn: Arc::clone(refetch_fn),
            },
        );
        if !started || cancel_token.is_cancelled() {
            return SessionFetchOutcome::Aborted;
        }

        let mut opts = FetchOptions::new()
            .method(Method::GET)
            .cancel_token(cancel_token.clone());
        if let Some(qp) = query_params {
            opts.query = qp.to_query_map();
        }

        let res = fetcher.fetch_value("/get-session", Some(opts)).await;
        if cancel_token.is_cancelled() {
            return SessionFetchOutcome::Aborted;
        }

        match res {
            Ok(mut response) => {
                let mut outcome = SessionFetchOutcome::Fresh;

                let needs_refresh = response
                    .data
                    .as_ref()
                    .and_then(|v| v.get("needsRefresh"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                if needs_refresh {
                    let post_opts = FetchOptions::new()
                        .method(Method::POST)
                        .body(Value::Object(Map::new()))
                        .cancel_token(cancel_token.clone());
                    match fetcher.fetch_value("/get-session", Some(post_opts)).await {
                        Ok(refresh_res) => {
                            if cancel_token.is_cancelled() {
                                return SessionFetchOutcome::Aborted;
                            }
                            response = refresh_res;
                        }
                        Err(_) => {
                            if cancel_token.is_cancelled() {
                                return SessionFetchOutcome::Aborted;
                            }
                            outcome = SessionFetchOutcome::Stale;
                        }
                    }
                }

                if let Some(error) = response.error {
                    let committed = commit_session_if_active(
                        flight_state,
                        flight_id,
                        &cancel_token,
                        session,
                        None,
                        |latest| {
                            let is_unauthorized = error.status == Some(401);
                            AuthQueryState {
                                data: if is_unauthorized {
                                    None
                                } else {
                                    latest.data.clone()
                                },
                                error: Some(error),
                                is_pending: false,
                                is_refetching: false,
                                refetch_fn: Arc::clone(refetch_fn),
                            }
                        },
                    );
                    return if committed {
                        SessionFetchOutcome::Failed
                    } else {
                        SessionFetchOutcome::Aborted
                    };
                }

                let session_data = normalize_session_data(response.data);
                let mark_fresh = (outcome == SessionFetchOutcome::Fresh).then_some(flight_revision);
                let committed = commit_session_if_active(
                    flight_state,
                    flight_id,
                    &cancel_token,
                    session,
                    mark_fresh,
                    |current| {
                        let stable_data = match (&current.data, session_data) {
                            (Some(existing), Some(incoming)) => {
                                if is_json_equal(&existing.raw, &incoming.raw) {
                                    Some(Arc::clone(existing))
                                } else {
                                    Some(Arc::new(incoming))
                                }
                            }
                            (_, Some(incoming)) => Some(Arc::new(incoming)),
                            (_, None) => None,
                        };
                        AuthQueryState {
                            data: stable_data,
                            error: None,
                            is_pending: false,
                            is_refetching: false,
                            refetch_fn: Arc::clone(refetch_fn),
                        }
                    },
                );
                if committed {
                    outcome
                } else {
                    SessionFetchOutcome::Aborted
                }
            }
            Err(fetch_err) => {
                if cancel_token.is_cancelled() || matches!(fetch_err, ClientError::Aborted) {
                    return SessionFetchOutcome::Aborted;
                }
                let committed = commit_session_if_active(
                    flight_state,
                    flight_id,
                    &cancel_token,
                    session,
                    None,
                    |latest| AuthQueryState {
                        data: latest.data.clone(),
                        error: Some(FetchError::from_client_error(&fetch_err)),
                        is_pending: false,
                        is_refetching: false,
                        refetch_fn: Arc::clone(refetch_fn),
                    },
                );
                if committed {
                    SessionFetchOutcome::Failed
                } else {
                    SessionFetchOutcome::Aborted
                }
            }
        }
    }

    let fs_for_fetch = Arc::clone(&flight_state);
    let session_for_fetch = Arc::clone(&session_holder);
    let refetch_for_fetch = Arc::clone(&refetch_holder);
    let fetcher_for_fetch = fetcher;

    let fetch_session: RefetchFn = Arc::new(move |query_params: Option<SessionQueryParams>| {
        let fs = Arc::clone(&fs_for_fetch);
        let session_opt = session_for_fetch
            .lock()
            .unwrap()
            .as_ref()
            .and_then(WeakAtom::upgrade);
        let refetch_opt = refetch_for_fetch
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade);
        let fetcher = fetcher_for_fetch.clone();

        let (flight, cancel_token, done_tx) = {
            let mut guard = fs.lock().unwrap();
            guard.fresh_until = None;
            if let Some(prev) = guard.flight.as_ref() {
                prev.cancel();
            }
            let cancel = CancelController::new();
            let token = cancel.token();
            let (done_tx, done_rx) = watch::channel(false);
            let id = guard.next_flight_id;
            guard.next_flight_id += 1;
            let flight = Arc::new(SessionFlight {
                id,
                cancel,
                revision: guard.session_revision,
                done_rx,
            });
            guard.flight = Some(Arc::clone(&flight));
            (flight, token, done_tx)
        };

        let flight_id = flight.id;
        let flight_revision = flight.revision;
        let guard = FlightGuard {
            flight_id,
            flight_state: Arc::clone(&fs),
            done_tx: Some(done_tx),
        };

        let task_future = async move {
            let _guard = guard;
            // Defer by one yield matching `Promise.resolve().then(...)` in upstream session-atom.ts
            tokio::task::yield_now().await;
            if !cancel_token.is_cancelled()
                && let (Some(session), Some(refetch_fn)) = (session_opt, refetch_opt)
            {
                let _ = execute_session_fetch(
                    &fs,
                    FlightMeta {
                        id: flight_id,
                        revision: flight_revision,
                    },
                    &session,
                    &fetcher,
                    &refetch_fn,
                    cancel_token,
                    query_params,
                )
                .await;
            }
            _guard.settle();
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(task_future);
            let flight_wait = Arc::clone(&flight);
            Box::pin(async move {
                flight_wait.wait().await;
            })
        } else {
            Box::pin(task_future)
        }
    });

    *refetch_holder.lock().unwrap() = Some(Arc::downgrade(&fetch_session));

    let session: SessionAtom = create_auth_query_atom(AuthQueryState {
        data: None,
        error: None,
        is_pending: true,
        is_refetching: false,
        refetch_fn: Arc::clone(&fetch_session),
    });
    let _ = with_equality(&session, is_auth_query_state_equal);

    *session_holder.lock().unwrap() = Some(session.downgrade());

    let broadcast_fn: Arc<Mutex<BroadcastTriggerFn>> = Arc::new(Mutex::new(Arc::new(|_| {})));

    let fs_for_mount = Arc::clone(&flight_state);
    let weak_fetch_for_mount = Arc::downgrade(&fetch_session);
    let weak_session_for_mount = session.downgrade();
    let signal_for_mount = signal.clone();
    let env_for_mount = environment;
    let opts_for_mount = session_options;
    let broadcast_for_mount = Arc::clone(&broadcast_fn);

    let _ = session.on_mount(move || {
        let timer_task = if !env_for_mount.is_server()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let fs = Arc::clone(&fs_for_mount);
            let weak_fetch = Weak::clone(&weak_fetch_for_mount);
            let sleep = tokio::time::sleep(Duration::ZERO);
            Some(handle.spawn(async move {
                sleep.await;
                let existing_flight = {
                    let guard = fs.lock().unwrap();
                    if let Some(ref f) = guard.flight
                        && f.revision == guard.session_revision
                    {
                        Some(Arc::clone(f))
                    } else if let Some(deadline) = guard.fresh_until
                        && Instant::now() < deadline
                    {
                        return;
                    } else {
                        None
                    }
                };
                if let Some(f) = existing_flight {
                    f.wait().await;
                } else if let Some(fetch_fn) = weak_fetch.upgrade() {
                    (fetch_fn)(None).await;
                }
            }))
        } else {
            None
        };

        let weak_fetch_for_refresh = Weak::clone(&weak_fetch_for_mount);
        let weak_session_for_poll = weak_session_for_mount.clone();
        let refresh_manager = create_session_refresh_manager(SessionRefreshOptions {
            fetch_session: Arc::new(move || match weak_fetch_for_refresh.upgrade() {
                Some(fetch_fn) => (fetch_fn)(None),
                None => Box::pin(async {}),
            }),
            should_poll_session: Some(Arc::new(move || {
                weak_session_for_poll
                    .upgrade()
                    .is_some_and(|s| s.value_arc().data.is_some())
            })),
            session_signal: signal_for_mount.clone(),
            session_options: opts_for_mount.clone(),
            environment: env_for_mount.clone(),
        });
        refresh_manager.init();

        let weak_mgr_for_broadcast = refresh_manager.downgrade();
        *broadcast_for_mount.lock().unwrap() = Arc::new(move |trigger| {
            if let Some(mgr) = SessionRefreshManager::from_weak(&weak_mgr_for_broadcast) {
                mgr.broadcast_session_update(trigger);
            }
        });

        let timer_arc = Arc::new(Mutex::new(timer_task));
        let broadcast_for_cleanup = Arc::clone(&broadcast_for_mount);
        Unsubscribe::new(move || {
            if let Some(t) = timer_arc.lock().unwrap().take() {
                t.abort();
            }
            *broadcast_for_cleanup.lock().unwrap() = Arc::new(|_| {});
            refresh_manager.cleanup();
        })
    });

    SessionAtomBundle {
        session,
        session_signal: signal,
        broadcast_fn,
    }
}
