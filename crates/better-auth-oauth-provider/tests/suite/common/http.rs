//! Servers other than the authorization server.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::routing::any;
use better_auth_oauth_provider::types::{
    ClientMetadataResourceFetch, FetchFailure, FetchedResource, ResourceFetchRequest,
};
use futures::future::BoxFuture;
use http::HeaderMap;
use serde_json::Value;

type Respond = Arc<
    dyn Fn(ResourceFetchRequest) -> BoxFuture<'static, Result<FetchedResource, FetchFailure>>
        + Send
        + Sync,
>;

/// Answers the requests of the provider without a network.
#[derive(Clone)]
pub struct MockFetch {
    respond: Arc<Mutex<Respond>>,
    requests: Arc<Mutex<Vec<ResourceFetchRequest>>>,
}

impl MockFetch {
    pub fn new(
        respond: impl Fn(&ResourceFetchRequest) -> Result<FetchedResource, FetchFailure>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let mock = Self {
            respond: Arc::new(Mutex::new(Arc::new(|_| {
                Box::pin(async { Ok(status(404)) })
            }))),
            requests: Arc::default(),
        };
        mock.set(respond);
        mock
    }

    /// Always answers with this JSON.
    pub fn json(body: Value) -> Self {
        Self::new(move |_| Ok(json(&body)))
    }

    /// Replaces the answer.
    pub fn set(
        &self,
        respond: impl Fn(&ResourceFetchRequest) -> Result<FetchedResource, FetchFailure>
        + Send
        + Sync
        + 'static,
    ) {
        self.set_async(move |request| {
            let response = respond(&request);
            Box::pin(async move { response })
        });
    }

    pub fn set_async(
        &self,
        respond: impl Fn(
            ResourceFetchRequest,
        ) -> BoxFuture<'static, Result<FetchedResource, FetchFailure>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.respond.lock().unwrap() = Arc::new(respond);
    }

    pub fn requests(&self) -> Vec<ResourceFetchRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn urls(&self) -> Vec<String> {
        let requests = self.requests();
        requests.iter().map(|it| it.url.to_string()).collect()
    }

    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn clear(&self) {
        self.requests.lock().unwrap().clear();
    }

    pub fn shared(&self) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
        Some(Arc::new(self.clone()))
    }
}

#[async_trait]
impl ClientMetadataResourceFetch for MockFetch {
    async fn fetch(&self, request: ResourceFetchRequest) -> Result<FetchedResource, FetchFailure> {
        self.requests.lock().unwrap().push(request.clone());
        let respond = self.respond.lock().unwrap().clone();
        respond(request).await
    }
}

/// A JSON response.
pub fn json(body: &Value) -> FetchedResource {
    FetchedResource {
        status: 200,
        headers: [(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        )]
        .into_iter()
        .collect(),
        body: body.to_string().into_bytes(),
    }
}

/// An empty response.
pub fn status(status: u16) -> FetchedResource {
    FetchedResource {
        status,
        headers: HeaderMap::new(),
        body: Vec::new(),
    }
}

/// Serves a router on a free port and returns its origin.
pub async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    origin
}

/// Serves JSON at every path and returns the origin.
pub async fn serve_json(body: Value) -> String {
    let body = body.to_string();
    let handler = any(move || {
        let body = body.clone();
        async move { ([("content-type", "application/json")], body) }
    });
    serve(Router::new().fallback(handler)).await
}

/// An origin nothing listens at.
pub async fn closed_origin() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}
