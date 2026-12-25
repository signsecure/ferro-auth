//! Ported from `api/server-only-endpoints.test.ts`.
//!
//! Of the endpoints that only the server may call, `setPassword` belongs to
//! this crate. The others come from plugins that are not part of it, so a
//! stand-in with endpoints of the same kinds covers them.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth::api::{EndpointOptions, create_auth_endpoint, create_server_only_endpoint};
use better_auth::test_utils::TestInstance;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod, Plugin};
use serde_json::{Value, json};

use crate::common::{TestPlugin, endpoint, endpoint_with, instance};

const SERVER_ONLY_ENDPOINTS: [&str; 8] = [
    "setPassword",
    "addMember",
    "viewBackupCodes",
    "generateTOTP",
    "createVerificationOTP",
    "getVerificationOTP",
    "signJWT",
    "verifyJWT",
];

async fn reached(_: Arc<AuthEndpointContext>) -> Result<Value> {
    Ok(json!({ "reached": true }))
}

fn server_only() -> EndpointDef {
    create_server_only_endpoint(EndpointOptions::new(HttpMethod::Post), reached)
}

fn plugins() -> Arc<dyn Plugin> {
    let mut plugin = TestPlugin::new("stand-in").endpoint(
        "removeMember",
        endpoint_with(
            "/organization/remove-member",
            HttpMethod::Post,
            vec![session_middleware()],
            reached,
        ),
    );
    for name in &SERVER_ONLY_ENDPOINTS[1..] {
        plugin = plugin.endpoint(name, server_only());
    }
    plugin.build()
}

async fn with_plugins() -> TestInstance {
    instance(|options| options.plugins = vec![plugins()]).await
}

#[tokio::test]
async fn registers_server_only_endpoints_on_the_api_with_no_http_route() {
    let test = with_plugins().await;
    for name in SERVER_ONLY_ENDPOINTS {
        let endpoint = test.auth.api().endpoint(name);
        let endpoint = endpoint.unwrap_or_else(|| panic!("{name} is not registered"));
        assert_eq!(endpoint.path, None, "{name} must not carry a routable path");
    }
}

#[tokio::test]
async fn keeps_an_endpoint_off_the_router_when_it_is_marked_server_only_despite_a_path() {
    let options = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        server_only: true,
        ..Default::default()
    });
    let probe = TestPlugin::new("server-only-probe")
        .endpoint(
            "marked",
            create_auth_endpoint("/server-only-probe/marked", options, reached),
        )
        .endpoint(
            "routable",
            endpoint("/server-only-probe/routable", HttpMethod::Post, reached),
        );
    let test = instance(|options| options.plugins = vec![probe.build()]).await;

    let marked = test.post("/server-only-probe/marked", json!({})).await;
    assert_eq!(marked.status(), 404);
    let routable = test.post("/server-only-probe/routable", json!({})).await;
    assert_eq!(routable.json(), json!({ "reached": true }));

    let direct = test.call("marked", Default::default()).await.unwrap();
    assert_eq!(direct.json(), &json!({ "reached": true }));
}

#[tokio::test]
async fn does_not_route_post_organization_add_member() {
    let test = with_plugins().await;
    let body = json!({
        "userId": "attacker-user-id",
        "role": "owner",
        "organizationId": "victim-org-id",
    });
    assert_eq!(
        test.post("/organization/add-member", body).await.status(),
        404
    );
    let body = json!({ "memberIdOrEmail": "victim-member-id" });
    assert_eq!(
        test.post("/organization/remove-member", body)
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn does_not_route_post_two_factor_view_backup_codes() {
    let test = with_plugins().await;
    let body = json!({ "userId": "victim-user-id" });
    let response = test.post("/two-factor/view-backup-codes", body).await;
    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn does_not_route_set_password() {
    let test = with_plugins().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let body = json!({ "newPassword": "password123456" });
    let response = test.post("/set-password", body).headers(&headers).await;
    assert_eq!(response.status(), 404);
}
