//! The endpoint context of the current task.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use indexmap::IndexMap;
use serde_json::Value;

use crate::async_hooks::AsyncLocalStorage;
use crate::error::{Error, Result};
use crate::types::{AuthContext, AuthRequest, SessionWithUser};
use crate::utils::redact::{RequestSummary, header_names, names, redacted, redacted_debug};

/// Everything an endpoint handler knows about the call it serves.
///
/// Create one per call, since it holds the session of the client. The
/// [`context`](Self::context) inside is shared by all calls.
pub struct AuthEndpointContext {
    /// The auth instance.
    pub context: Arc<AuthContext>,
    /// The route template, empty for an endpoint without a URL.
    pub path: String,
    /// The HTTP method, if the call came over HTTP.
    pub method: Option<Method>,
    /// The request headers.
    pub headers: HeaderMap,
    /// The query parameters.
    pub query: IndexMap<String, Value>,
    /// The path parameters.
    pub params: IndexMap<String, String>,
    /// The parsed body, or null.
    pub body: Value,
    /// The original request, absent when server code calls the endpoint.
    pub request: Option<Arc<AuthRequest>>,
    session: Mutex<Option<SessionWithUser>>,
    new_session: Mutex<Option<SessionWithUser>>,
    response: Mutex<ResponseParts>,
}

redacted_debug!(AuthEndpointContext {
    context,
    path,
    method,
    headers => header_names(headers),
    query => names(query),
    params => names(params),
    body => body.as_object().map(names),
    request => request.as_deref().map(RequestSummary),
    session => redacted(&*lock(session)),
    new_session => redacted(&*lock(new_session)),
    response => lock(response),
});

#[derive(Default)]
struct ResponseParts {
    headers: HeaderMap,
    status: Option<StatusCode>,
}

redacted_debug!(ResponseParts {
    headers => header_names(headers),
    status,
});

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Short name for [`AuthEndpointContext`].
pub type EndpointContext = AuthEndpointContext;

impl AuthEndpointContext {
    /// Creates a context for a call without a request.
    pub fn new(context: Arc<AuthContext>) -> Self {
        Self {
            context,
            path: String::new(),
            method: None,
            headers: HeaderMap::new(),
            query: IndexMap::new(),
            params: IndexMap::new(),
            body: Value::Null,
            request: None,
            session: Mutex::default(),
            new_session: Mutex::default(),
            response: Mutex::default(),
        }
    }

    /// The session of the client, once it was looked up.
    pub fn session(&self) -> Option<SessionWithUser> {
        lock(&self.session).clone()
    }

    /// Sets the session of the client.
    pub fn set_session(&self, session: Option<SessionWithUser>) {
        *lock(&self.session) = session;
    }

    /// The session the response will sign the client in to.
    pub fn new_session(&self) -> Option<SessionWithUser> {
        lock(&self.new_session).clone()
    }

    /// Sets the session the response will sign the client in to.
    pub fn set_new_session(&self, session: Option<SessionWithUser>) {
        *lock(&self.new_session) = session;
    }

    fn response(&self) -> MutexGuard<'_, ResponseParts> {
        lock(&self.response)
    }

    /// Sets a response header, replacing earlier values.
    pub fn set_header(&self, name: HeaderName, value: HeaderValue) {
        self.response().headers.insert(name, value);
    }

    /// Adds a response header next to earlier values, as `Set-Cookie` needs.
    pub fn append_header(&self, name: HeaderName, value: HeaderValue) {
        self.response().headers.append(name, value);
    }

    /// Sets the response status.
    pub fn set_status(&self, status: StatusCode) {
        self.response().status = Some(status);
    }

    /// The response headers set so far.
    pub fn response_headers(&self) -> HeaderMap {
        self.response().headers.clone()
    }

    /// The response status, if one was set.
    pub fn response_status(&self) -> Option<StatusCode> {
        self.response().status
    }
}

static ENDPOINT_CONTEXT: AsyncLocalStorage<AuthEndpointContext> = AsyncLocalStorage::new();

/// The storage behind the functions of this module.
///
/// Prefer [`current_endpoint_context`], [`try_current_endpoint_context`], or
/// [`run_with_endpoint_context`].
pub fn endpoint_context_storage() -> &'static AsyncLocalStorage<AuthEndpointContext> {
    &ENDPOINT_CONTEXT
}

/// The current endpoint context, or `None` outside of
/// [`run_with_endpoint_context`].
pub fn try_current_endpoint_context() -> Option<Arc<AuthEndpointContext>> {
    ENDPOINT_CONTEXT.get_store()
}

/// The current endpoint context.
///
/// # Errors
///
/// Fails outside of [`run_with_endpoint_context`].
pub fn current_endpoint_context() -> Result<Arc<AuthEndpointContext>> {
    try_current_endpoint_context().ok_or_else(|| {
        Error::msg(
            "No auth context found. Please make sure you are calling this function within a `run_with_endpoint_context` callback.",
        )
    })
}

/// Awaits a future with `endpoint` as the current endpoint context.
pub async fn run_with_endpoint_context<F: Future>(
    endpoint: Arc<AuthEndpointContext>,
    future: F,
) -> F::Output {
    ENDPOINT_CONTEXT.run(endpoint, future).await
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/context/endpoint-context.test.ts`.

    use futures::future::join_all;

    use super::*;
    use crate::test_utils::{endpoint_context, session_of};
    use crate::utils::redact::testing::{SENTINEL, assert_redacted};

    /// Two calls to the same auth instance.
    fn two_calls() -> [Arc<AuthEndpointContext>; 2] {
        let shared = endpoint_context().context.clone();
        [(); 2].map(|()| Arc::new(AuthEndpointContext::new(shared.clone())))
    }

    fn user_id(session: Option<SessionWithUser>) -> Option<String> {
        session.map(|session| session.user.id)
    }

    #[test]
    fn does_not_keep_a_session_for_the_next_call() {
        let [first, second] = two_calls();
        first.set_session(Some(session_of("alice")));
        first.set_new_session(Some(session_of("alice")));
        assert!(second.session().is_none());
        assert!(second.new_session().is_none());

        second.set_session(Some(session_of("bob")));
        assert_eq!(user_id(first.session()).as_deref(), Some("alice"));
        assert_eq!(user_id(second.session()).as_deref(), Some("bob"));
        assert!(second.new_session().is_none());

        second.set_session(None);
        assert_eq!(user_id(first.session()).as_deref(), Some("alice"));

        let later = AuthEndpointContext::new(first.context.clone());
        assert!(later.session().is_none() && later.new_session().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn does_not_mix_up_the_sessions_of_concurrent_calls() {
        let shared = endpoint_context().context.clone();
        let barrier = Arc::new(tokio::sync::Barrier::new(32));
        let calls = (0..32).map(|index| {
            let endpoint = Arc::new(AuthEndpointContext::new(shared.clone()));
            let barrier = barrier.clone();
            tokio::spawn(run_with_endpoint_context(endpoint, async move {
                let endpoint = current_endpoint_context().unwrap();
                assert!(endpoint.session().is_none());
                let user = format!("user-{index}");
                // Every call writes before any of them reads.
                barrier.wait().await;
                endpoint.set_session(Some(session_of(&user)));
                endpoint.set_new_session(Some(session_of(&user)));
                barrier.wait().await;
                assert_eq!(user_id(endpoint.session()), Some(user.clone()));
                assert_eq!(user_id(endpoint.new_session()), Some(user));
            }))
        });
        for call in join_all(calls).await {
            call.unwrap();
        }
    }

    #[test]
    fn hides_credentials_in_debug_output() {
        let mut endpoint = AuthEndpointContext::new(endpoint_context().context.clone());
        let mut headers = HeaderMap::new();
        headers.insert("cookie", SENTINEL.parse().unwrap());
        let mut request = AuthRequest::new(SENTINEL.into());
        *request.headers_mut() = headers.clone();
        *request.uri_mut() = format!("/reset/{SENTINEL}").parse().unwrap();
        endpoint.headers = headers;
        endpoint.query = IndexMap::from([("token".into(), SENTINEL.into())]);
        endpoint.params = IndexMap::from([("code".into(), SENTINEL.into())]);
        endpoint.body = serde_json::json!({ "password": SENTINEL });
        endpoint.request = Some(Arc::new(request));
        let mut session = session_of("alice");
        session.session.token = SENTINEL.into();
        endpoint.set_session(Some(session.clone()));
        endpoint.set_new_session(Some(session));
        endpoint.set_header(http::header::SET_COOKIE, SENTINEL.parse().unwrap());

        let debug = assert_redacted(&endpoint);
        for name in ["cookie", "token", "code", "password", "set-cookie"] {
            assert!(debug.contains(name), "{debug}");
        }
    }

    #[tokio::test]
    async fn preserves_each_endpoint_context_across_concurrent_first_calls() {
        let contexts: Vec<_> = (0..32).map(|_| endpoint_context()).collect();
        let current = join_all(contexts.iter().map(|context| {
            run_with_endpoint_context(context.clone(), async {
                tokio::task::yield_now().await;
                current_endpoint_context().unwrap()
            })
        }))
        .await;
        for (current, context) in current.iter().zip(&contexts) {
            assert!(Arc::ptr_eq(current, context));
        }
    }

    #[test]
    fn fails_when_no_context_exists() {
        assert!(try_current_endpoint_context().is_none());
        let error = current_endpoint_context().unwrap_err();
        assert!(error.to_string().contains("No auth context found"));
    }

    #[tokio::test]
    async fn exposes_the_same_context_through_the_storage() {
        let storage = endpoint_context_storage();
        let context = endpoint_context();
        run_with_endpoint_context(context.clone(), async {
            assert!(Arc::ptr_eq(&storage.get_store().unwrap(), &context));
        })
        .await;
    }
}
