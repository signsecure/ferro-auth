use axum::{
    Router,
    http::{HeaderMap, Response, Uri},
    routing::get,
};
use better_auth_cimd::*;
use better_auth_core::types::Plugin;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

fn options() -> CimdOptions {
    CimdOptions {
        allow_http_loopback: true,
        allowed_hosts: vec!["127.0.0.1".into()],
        ..Default::default()
    }
}
struct Mock {
    id: String,
    requests: Arc<Mutex<Vec<HeaderMap>>>,
}
impl Mock {
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    fn header(&self, n: usize, key: &str) -> String {
        self.requests.lock().unwrap()[n][key]
            .to_str()
            .unwrap()
            .to_owned()
    }
}
type Reply = Response<String>;
fn reply(id: &str, control: &str) -> Reply {
    Response::builder().status(200).header("content-type","application/json; charset=utf-8").header("cache-control",control).body(json!({"client_id":id,"client_name":"Example","redirect_uris":["https://example.org/cb"]}).to_string()).unwrap()
}
fn status(code: u16) -> Reply {
    Response::builder()
        .status(code)
        .body(String::new())
        .unwrap()
}
async fn mock(f: impl Fn(usize, &str) -> Reply + Send + Sync + 'static) -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let id = format!("{base}/client.json");
    let requests = Arc::new(Mutex::new(vec![]));
    let copy = requests.clone();
    let f = Arc::new(f);
    let app = Router::new().fallback(get(move |uri: Uri, headers: HeaderMap| {
        let n = {
            let mut q = copy.lock().unwrap();
            q.push(headers);
            q.len()
        };
        let response = f(n, &format!("{base}{uri}"));
        async move { response }
    }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Mock { id, requests }
}
fn service() -> CimdService {
    CimdService::new(options()).unwrap()
}
#[path = "cases/cache.rs"]
mod cache;
#[path = "cases/cimd.rs"]
mod cimd;
#[path = "cases/client_store.rs"]
mod client_store;
#[path = "cases/coalescing.rs"]
mod coalescing;
#[path = "cases/cross_origin_jwks_uri.rs"]
mod cross_origin_jwks_uri;
#[path = "cases/fetch_governor.rs"]
mod fetch_governor;
#[path = "cases/flows.rs"]
mod flows;
#[path = "cases/mcp_e2e.rs"]
mod mcp_e2e;
#[path = "cases/metadata_refresh.rs"]
mod metadata_refresh;
#[path = "cases/node.rs"]
mod node;
#[path = "cases/node_tls.rs"]
mod node_tls;
#[path = "cases/public_types.rs"]
mod public_types;
#[path = "cases/stale_if_error.rs"]
mod stale_if_error;
#[path = "cases/stale_if_error_node.rs"]
mod stale_if_error_node;
#[path = "cases/validate_metadata_document.rs"]
mod validate_metadata_document;
