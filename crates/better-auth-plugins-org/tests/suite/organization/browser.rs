//! A client in a browser, with the organization plugin.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_client::fetch::FetchClient;
use better_auth_client::{
    Atom, AuthClient, AuthQueryAtom, AuthQueryState, BetterAuthClientPlugin, ClientAtom,
    ClientAtomListener, ClientEnvironment, ClientError, ClientOptions, FnTransport,
    matches_session_signal, use_auth_query,
};
use http::{HeaderMap, Method};
use indexmap::IndexMap;
use serde_json::Value;

use super::Kit;
use crate::common::Person;

/// `organizationClient`, as far as it can be observed.
struct OrganizationClient {
    environment: ClientEnvironment,
}

const LIST: &str = "$listOrg";
const ORGANIZATION: &str = "$activeOrgSignal";
const MEMBER: &str = "$activeMemberSignal";
const ROLE: &str = "$activeMemberRoleSignal";

impl BetterAuthClientPlugin for OrganizationClient {
    fn id(&self) -> &str {
        "organization"
    }

    fn path_methods(&self) -> IndexMap<String, Method> {
        IndexMap::from([
            ("/organization/get-full-organization".into(), Method::GET),
            ("/organization/list-user-teams".into(), Method::GET),
        ])
    }

    fn get_atoms(&self, fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        let signals = [LIST, ORGANIZATION, MEMBER, ROLE].map(|name| (name, Atom::new(false)));
        let signals = IndexMap::from(signals);
        let queries = [
            ("listOrganizations", vec![LIST], "list"),
            (
                "activeOrganization",
                vec![ORGANIZATION],
                "get-full-organization",
            ),
            (
                "activeMember",
                vec![ORGANIZATION, MEMBER],
                "get-active-member",
            ),
            (
                "activeMemberRole",
                vec![ORGANIZATION, ROLE],
                "get-active-member-role",
            ),
        ];
        let queries = queries.map(|(name, triggers, path)| {
            let triggers = triggers.into_iter().map(|name| signals[name].clone());
            let query: AuthQueryAtom<Value> = use_auth_query(
                triggers.collect(),
                format!("/organization/{path}"),
                fetch.clone(),
                None,
                self.environment.clone(),
            );
            (name.to_owned(), ClientAtom::Custom(Arc::new(query)))
        });
        let signals = signals.iter();
        let signals =
            signals.map(|(name, atom)| ((*name).into(), ClientAtom::Signal(atom.clone())));
        signals.chain(queries).collect()
    }

    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        let changes_member = |path: &str| {
            path.contains("/organization/update-member-role")
                || path.starts_with("/organization/set-active")
        };
        vec![
            ClientAtomListener::new(LIST, |path| {
                let changes = ["create", "delete", "update"];
                changes
                    .iter()
                    .any(|it| path == format!("/organization/{it}"))
            }),
            ClientAtomListener::new(ORGANIZATION, |path| {
                matches_session_signal(path) || path.starts_with("/organization")
            }),
            ClientAtomListener::new("$sessionSignal", |path| {
                let changes = [
                    "create",
                    "delete",
                    "remove-member",
                    "leave",
                    "accept-invitation",
                ];
                path.starts_with("/organization/set-active")
                    || changes
                        .iter()
                        .any(|it| path == format!("/organization/{it}"))
            }),
            ClientAtomListener::new(MEMBER, changes_member),
            ClientAtomListener::new(ROLE, changes_member),
        ]
    }
}

/// A browser that keeps its cookies.
pub struct Browser {
    pub client: AuthClient,
    cookies: Arc<Mutex<HeaderMap>>,
}

impl Browser {
    /// Opens a browser with the cookies of someone.
    pub fn new(kit: &Kit, headers: HeaderMap) -> Self {
        let cookies = Arc::new(Mutex::new(headers));
        let (auth, jar) = (kit.auth.clone(), cookies.clone());
        let transport = FnTransport::new(move |mut request| {
            let (auth, jar) = (auth.clone(), jar.clone());
            async move {
                request.headers_mut().extend(jar.lock().unwrap().clone());
                let response = TestResponse(auth.handler(request).await);
                cookie_setter(&mut jar.lock().unwrap(), &response);
                Ok::<_, ClientError>(response.0)
            }
        });
        let environment = ClientEnvironment::browser();
        let plugin = OrganizationClient {
            environment: environment.clone(),
        };
        let options = ClientOptions::new()
            .base_url("http://localhost:3000")
            .transport(transport)
            .environment(environment)
            .plugin(plugin);
        Self {
            client: AuthClient::new(options).unwrap(),
            cookies,
        }
    }

    /// Someone with the cookies the browser has now.
    pub fn user(&self, person: &Person) -> Person {
        Person {
            headers: self.cookies.lock().unwrap().clone(),
            ..person.clone()
        }
    }

    /// The state behind a hook such as `useActiveOrganization`.
    pub fn atom(&self, name: &str) -> AuthQueryAtom<Value> {
        let atom = self.client.store().get(name).expect("the atom exists");
        atom.downcast_atom().expect("it is a query").clone()
    }

    pub async fn post(&self, path: &str, body: Value) -> Value {
        let response = self.client.proxy().call_route(path, Some(body), None).await;
        response.unwrap().data.expect("the request succeeds")
    }
}

/// Starts to wait for a settled state with these properties. The hook stays in
/// use until then.
pub fn wait_for<T: Send + Sync + 'static, F>(
    atom: &AuthQueryAtom<T>,
    is_expected: F,
) -> impl Future<Output = AuthQueryState<T>> + use<T, F>
where
    F: Fn(&AuthQueryState<T>) -> bool + Send + Sync + 'static,
{
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let subscription = atom.subscribe(move |state: &Arc<AuthQueryState<T>>, _| {
        if !state.is_pending && !state.is_refetching && is_expected(state) {
            let _ = send.send(AuthQueryState::clone(state));
        }
    });
    async move {
        let found = tokio::time::timeout(Duration::from_secs(10), receive.recv()).await;
        subscription.unsubscribe();
        found.expect("the state is reached in time").unwrap()
    }
}
