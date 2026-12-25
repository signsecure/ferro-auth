//! Shared test plugins ported from `packages/better-auth/src/client/test-plugin.ts`.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth_client::{
    ActionMap, ActionNode, Atom, BetterAuthClientPlugin, ClientAtom, ClientAtomListener,
    ClientEnvironment, ClientErrorCode, ClientStore, FetchClient, FetchOptions, computed,
    use_auth_query,
};
use http::Method;
use indexmap::IndexMap;
use serde_json::{Value, json};

/// Faithful port of `testClientPlugin()` from `packages/better-auth/src/client/test-plugin.ts`.
pub struct TestClientPlugin {
    pub test_signal: Atom<bool>,
    pub computed_atom: Atom<usize>,
    pub env: ClientEnvironment,
}

impl TestClientPlugin {
    pub fn new(env: ClientEnvironment) -> Self {
        let test_signal = Atom::new(false);
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        let computed_atom = computed(&test_signal, move |_| {
            counter_clone.fetch_add(1, Ordering::SeqCst)
        });
        Self {
            test_signal,
            computed_atom,
            env,
        }
    }
}

impl BetterAuthClientPlugin for TestClientPlugin {
    fn id(&self) -> &str {
        "test"
    }

    fn get_actions(&self, _fetch: &FetchClient, _store: &ClientStore) -> ActionMap {
        let sig = self.test_signal.clone();
        let mut actions = ActionMap::new();
        actions.insert(
            "setTestAtom".to_string(),
            ActionNode::sync_action(move |val| {
                if let Some(b) = val.as_bool() {
                    sig.set(b);
                }
                Ok(Value::Null)
            }),
        );
        let mut test_ns = IndexMap::new();
        test_ns.insert(
            "signOut".to_string(),
            ActionNode::action(|_| async { Ok(Value::Null) }),
        );
        actions.insert("test".to_string(), ActionNode::namespace(test_ns));
        actions
    }

    fn get_atoms(&self, fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        let signal = Atom::new(false);
        let query_atom = use_auth_query::<Value>(
            vec![signal.clone()],
            "/test",
            fetch.clone(),
            Some(FetchOptions::new().method(Method::GET).into()),
            self.env.clone(),
        );
        let mut map = IndexMap::new();
        map.insert(
            "$test".to_string(),
            ClientAtom::Signal(self.test_signal.clone()),
        );
        map.insert("$signal".to_string(), ClientAtom::Signal(signal));
        map.insert(
            "computedAtom".to_string(),
            ClientAtom::Custom(Arc::new(self.computed_atom.clone())),
        );
        map.insert(
            "queryAtom".to_string(),
            ClientAtom::Custom(Arc::new(query_atom)),
        );
        map
    }

    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        vec![
            ClientAtomListener::new("$test", |path| path == "/test"),
            ClientAtomListener::new("$sessionSignal", |path| path == "/test2/sign-out"),
        ]
    }
}

/// Faithful port of `testClientPlugin2()` from `packages/better-auth/src/client/test-plugin.ts`.
pub struct TestClientPlugin2 {
    pub test2_signal: Atom<bool>,
    pub another_atom: Atom<usize>,
}

impl Default for TestClientPlugin2 {
    fn default() -> Self {
        Self::new()
    }
}

impl TestClientPlugin2 {
    pub fn new() -> Self {
        let test2_signal = Atom::new(false);
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        let another_atom = computed(&test2_signal, move |_| {
            counter_clone.fetch_add(1, Ordering::SeqCst)
        });
        Self {
            test2_signal,
            another_atom,
        }
    }
}

impl BetterAuthClientPlugin for TestClientPlugin2 {
    fn id(&self) -> &str {
        "test"
    }

    fn get_atoms(&self, _fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        let mut map = IndexMap::new();
        map.insert(
            "$test2".to_string(),
            ClientAtom::Signal(self.test2_signal.clone()),
        );
        map.insert(
            "anotherAtom".to_string(),
            ClientAtom::Custom(Arc::new(self.another_atom.clone())),
        );
        map
    }

    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        vec![
            ClientAtomListener::new("$test", |path| path == "/test"),
            ClientAtomListener::new("$sessionSignal", |path| path == "/test2/sign-out"),
        ]
    }
}

/// Port of `testDeepMergePluginA()`.
pub struct TestDeepMergePluginA;

impl BetterAuthClientPlugin for TestDeepMergePluginA {
    fn id(&self) -> &str {
        "test-deep-merge-a"
    }

    fn get_actions(&self, _fetch: &FetchClient, _store: &ClientStore) -> ActionMap {
        let mut sign_in = IndexMap::new();
        sign_in.insert(
            "methodA".to_string(),
            ActionNode::action(|_| async { Ok(json!({ "success": true, "method": "A" })) }),
        );
        let mut map = ActionMap::new();
        map.insert("signIn".to_string(), ActionNode::namespace(sign_in));
        map
    }
}

/// Port of `testDeepMergePluginB()`.
pub struct TestDeepMergePluginB;

impl BetterAuthClientPlugin for TestDeepMergePluginB {
    fn id(&self) -> &str {
        "test-deep-merge-b"
    }

    fn get_actions(&self, _fetch: &FetchClient, _store: &ClientStore) -> ActionMap {
        let mut sign_in = IndexMap::new();
        sign_in.insert(
            "methodB".to_string(),
            ActionNode::action(|_| async { Ok(json!({ "success": true, "method": "B" })) }),
        );
        let mut map = ActionMap::new();
        map.insert("signIn".to_string(), ActionNode::namespace(sign_in));
        map
    }
}

/// Minimal `organizationClient()` fixture matching `proxy.test.ts` (#9710) and `client.test.ts` error codes.
pub struct OrganizationTestPlugin {
    pub active_org_signal: Atom<bool>,
}

impl Default for OrganizationTestPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl OrganizationTestPlugin {
    pub fn new() -> Self {
        Self {
            active_org_signal: Atom::new(false),
        }
    }
}

impl BetterAuthClientPlugin for OrganizationTestPlugin {
    fn id(&self) -> &str {
        "organization"
    }

    fn get_atoms(&self, _fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        let mut map = IndexMap::new();
        map.insert(
            "$activeOrgSignal".to_string(),
            ClientAtom::Signal(self.active_org_signal.clone()),
        );
        map
    }

    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        vec![ClientAtomListener::new("$activeOrgSignal", |path| {
            path == "/organization/set-active"
                || path == "/sign-in/email"
                || path == "/sign-up/email"
                || path == "/sign-out"
        })]
    }

    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        let mut map = IndexMap::new();
        map.insert(
            "ORGANIZATION_NOT_FOUND".to_string(),
            ClientErrorCode::new("ORGANIZATION_NOT_FOUND", "Organization not found"),
        );
        map
    }
}

/// Helper plugin exposing arbitrary error codes for `$ERROR_CODES` merge tests.
pub struct ErrorCodePlugin {
    pub plugin_id: &'static str,
    pub codes: Vec<(&'static str, &'static str)>,
}

impl BetterAuthClientPlugin for ErrorCodePlugin {
    fn id(&self) -> &str {
        self.plugin_id
    }

    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        self.codes
            .iter()
            .map(|(code, msg)| ((*code).to_string(), ClientErrorCode::new(*code, *msg)))
            .collect()
    }
}
