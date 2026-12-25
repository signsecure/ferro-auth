//! Plugin client framework (`BetterAuthClientPlugin`, `ClientStore`, deep-merged plugin actions,
//! atom listeners, and error code registry).
//!
//! Ported from `packages/better-auth/src/client/types.ts` and `packages/better-auth/src/client/config.ts`.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use http::Method;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::atom::{Atom, Unsubscribe};
use crate::error::ClientError;
use crate::fetch::{FetchClient, FetchPlugin};
use crate::query::SessionAtom;

/// Metadata entry for a client error code (mirrors `$ERROR_CODES` entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientErrorCode {
    pub code: String,
    pub message: String,
}

impl ClientErrorCode {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Type-erased reactive atom stored inside [`ClientStore`].
#[derive(Clone)]
pub enum ClientAtom {
    /// Boolean signal atom (e.g. `$sessionSignal`, `$test`, `$activeOrgSignal`).
    Signal(Atom<bool>),
    /// Core session query atom.
    Session(SessionAtom),
    /// Dynamic JSON atom or computed atom.
    Json(Atom<Value>),
    /// Arbitrary typed atom accessible via downcasting.
    Custom(Arc<dyn Any + Send + Sync>),
}

impl std::fmt::Debug for ClientAtom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signal(a) => f.debug_tuple("Signal").field(a).finish(),
            Self::Session(a) => f.debug_tuple("Session").field(a).finish(),
            Self::Json(a) => f.debug_tuple("Json").field(a).finish(),
            Self::Custom(_) => f.debug_tuple("Custom").finish(),
        }
    }
}

impl ClientAtom {
    /// Returns the underlying boolean signal atom if this is [`ClientAtom::Signal`].
    #[must_use]
    pub fn as_signal(&self) -> Option<&Atom<bool>> {
        match self {
            Self::Signal(a) => Some(a),
            _ => None,
        }
    }

    /// Returns the underlying [`SessionAtom`] if this is [`ClientAtom::Session`].
    #[must_use]
    pub fn as_session(&self) -> Option<&SessionAtom> {
        match self {
            Self::Session(a) => Some(a),
            _ => None,
        }
    }

    /// Returns the underlying JSON [`Atom<Value>`] if this is [`ClientAtom::Json`].
    #[must_use]
    pub fn as_json(&self) -> Option<&Atom<Value>> {
        match self {
            Self::Json(a) => Some(a),
            _ => None,
        }
    }

    /// Downcasts a [`ClientAtom::Custom`] back into `&Atom<T>`.
    #[must_use]
    pub fn downcast_atom<T: Send + Sync + 'static>(&self) -> Option<&Atom<T>> {
        match self {
            Self::Custom(any) => any.downcast_ref::<Atom<T>>(),
            _ => None,
        }
    }
}

/// Matcher function determining whether a route path should trigger an atom listener.
pub type AtomMatcherFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Optional callback invoked when an atom listener matches a route path.
pub type AtomCallbackFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Listener binding a route-path matcher to a reactive signal atom.
///
/// Mirrors `ClientAtomListener` in `@better-auth/core`.
#[derive(Clone)]
pub struct ClientAtomListener {
    pub signal: String,
    pub matcher: AtomMatcherFn,
    pub callback: Option<AtomCallbackFn>,
}

impl std::fmt::Debug for ClientAtomListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAtomListener")
            .field("signal", &self.signal)
            .field("has_callback", &self.callback.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientAtomListener {
    /// Creates a listener without a side-effect callback.
    pub fn new<F>(signal: impl Into<String>, matcher: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Self {
            signal: signal.into(),
            matcher: Arc::new(matcher),
            callback: None,
        }
    }

    /// Attaches an optional callback invoked with the matched route path.
    #[must_use]
    pub fn with_callback<C>(mut self, callback: C) -> Self
    where
        C: Fn(&str) + Send + Sync + 'static,
    {
        self.callback = Some(Arc::new(callback));
        self
    }
}

/// Shared reactive atom store exposed on [`AuthClient`](crate::client::AuthClient) as `store()` (`$store`).
#[derive(Clone, Default)]
pub struct ClientStore {
    atoms: Arc<Mutex<IndexMap<String, ClientAtom>>>,
}

impl std::fmt::Debug for ClientStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<String> = self.atoms.lock().unwrap().keys().cloned().collect();
        f.debug_struct("ClientStore").field("atoms", &keys).finish()
    }
}

impl ClientStore {
    /// Creates a new [`ClientStore`] from an initial atom map.
    #[must_use]
    pub fn new(atoms: IndexMap<String, ClientAtom>) -> Self {
        Self {
            atoms: Arc::new(Mutex::new(atoms)),
        }
    }

    /// Inserts or replaces a named atom.
    pub fn insert(&self, name: impl Into<String>, atom: ClientAtom) {
        self.atoms.lock().unwrap().insert(name.into(), atom);
    }

    /// Looks up a named atom.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<ClientAtom> {
        self.atoms.lock().unwrap().get(name).cloned()
    }

    /// Returns a snapshot of all registered atoms.
    #[must_use]
    pub fn atoms(&self) -> IndexMap<String, ClientAtom> {
        self.atoms.lock().unwrap().clone()
    }

    /// Flips a boolean signal atom (e.g. `"$sessionSignal"`), triggering all listeners.
    ///
    /// Mirrors `$store.notify(signal)` in `packages/better-auth/src/client/config.ts`.
    pub fn notify(&self, signal: &str) -> bool {
        let atom = self.get(signal);
        if let Some(ClientAtom::Signal(sig)) = atom {
            sig.set(!sig.get());
            true
        } else {
            false
        }
    }

    /// Subscribes to a boolean signal atom (invoking `listener` immediately with current value,
    /// mirroring `$store.listen` which delegates to `subscribe`).
    pub fn listen<F>(&self, signal: &str, listener: F) -> Option<Unsubscribe>
    where
        F: Fn(bool, Option<bool>) + Send + Sync + 'static,
    {
        let atom = self.get(signal)?;
        let ClientAtom::Signal(sig) = atom else {
            return None;
        };
        Some(sig.subscribe(move |new_val, old_val| {
            listener(**new_val, old_val.map(|v| **v));
        }))
    }
}

/// Async action function registered by a [`BetterAuthClientPlugin`].
pub type ActionFuture = Pin<Box<dyn Future<Output = Result<Value, ClientError>> + Send>>;
pub type ActionFn = Arc<dyn Fn(Value) -> ActionFuture + Send + Sync>;

/// Tree node representing either a leaf plugin action or a nested namespace of actions.
///
/// Mirrors how `defu` deep-merges nested plugin action objects (e.g. two plugins both
/// contributing methods under `signIn`).
#[derive(Clone)]
pub enum ActionNode {
    Action(ActionFn),
    Namespace(IndexMap<String, ActionNode>),
}

impl std::fmt::Debug for ActionNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Action(_) => f.write_str("Action(<fn>)"),
            Self::Namespace(map) => f.debug_map().entries(map.iter()).finish(),
        }
    }
}

impl ActionNode {
    /// Creates a leaf async action node.
    pub fn action<F, Fut>(f: F) -> Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, ClientError>> + Send + 'static,
    {
        Self::Action(Arc::new(move |arg| Box::pin(f(arg))))
    }

    /// Creates a synchronous leaf action node.
    pub fn sync_action<F>(f: F) -> Self
    where
        F: Fn(Value) -> Result<Value, ClientError> + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        Self::Action(Arc::new(move |arg| {
            let f = Arc::clone(&f);
            Box::pin(async move { f(arg) })
        }))
    }

    /// Creates a namespace node containing nested actions.
    #[must_use]
    pub fn namespace(entries: IndexMap<String, ActionNode>) -> Self {
        Self::Namespace(entries)
    }
}

/// Top-level map of plugin action nodes.
pub type ActionMap = IndexMap<String, ActionNode>;

/// Deep-merges `incoming` into `target` without clobbering sibling keys in shared namespaces,
/// matching `defu(incoming, existing)` in `packages/better-auth/src/client/config.ts`.
pub fn deep_merge_actions(target: &mut ActionMap, incoming: ActionMap) {
    for (key, value) in incoming {
        match (target.get_mut(&key), value) {
            (Some(ActionNode::Namespace(existing_ns)), ActionNode::Namespace(incoming_ns)) => {
                deep_merge_actions(existing_ns, incoming_ns);
            }
            (_, other) => {
                target.insert(key, other);
            }
        }
    }
}

/// Looks up an action function at a path of segments (e.g. `&["signIn", "methodA"]`).
#[must_use]
pub fn resolve_action<'a>(actions: &'a ActionMap, path: &[&str]) -> Option<&'a ActionFn> {
    let mut current_map = actions;
    for (idx, segment) in path.iter().enumerate() {
        let node = current_map.get(*segment)?;
        if idx + 1 == path.len() {
            return match node {
                ActionNode::Action(f) => Some(f),
                ActionNode::Namespace(_) => None,
            };
        }
        match node {
            ActionNode::Namespace(ns) => current_map = ns,
            ActionNode::Action(_) => return None,
        }
    }
    None
}

/// Extension trait for client plugins, matching `BetterAuthClientPlugin` in `@better-auth/core`.
pub trait BetterAuthClientPlugin: Send + Sync {
    /// Unique identifier of the plugin.
    fn id(&self) -> &str;

    /// Optional plugin version string.
    fn version(&self) -> Option<&str> {
        None
    }

    /// Known HTTP method overrides by kebab-case route path (e.g. `"/sign-out" => Method::POST`).
    fn path_methods(&self) -> IndexMap<String, Method> {
        IndexMap::new()
    }

    /// Optional fetch plugins added to `$fetch`.
    fn fetch_plugins(&self) -> Vec<Arc<dyn FetchPlugin>> {
        Vec::new()
    }

    /// Reactive atoms exposed by this plugin.
    fn get_atoms(&self, _fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        IndexMap::new()
    }

    /// Atom listeners triggered after successful dynamic proxy calls.
    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        Vec::new()
    }

    /// Custom actions exposed on the client (deep-merged across plugins).
    fn get_actions(&self, _fetch: &FetchClient, _store: &ClientStore) -> ActionMap {
        ActionMap::new()
    }

    /// Error codes exposed on `client.error_codes()` (`$ERROR_CODES`).
    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        IndexMap::new()
    }
}
