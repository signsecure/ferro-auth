//! `claim-authority.integration.test.ts`

use std::sync::{Arc, Mutex};

use better_auth_core::db::adapter::WhereArgs;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{
    Claims, OAuthClaimExtensionInput, OAuthClaimExtensions, OAuthOptions, OAuthProviderExtension,
    OAuthResourceInput,
};
use serde_json::{Value, json};

use super::common::*;

const SCOPE: &str = "openid profile email offline_access";

fn object(value: Value) -> Claims {
    value.as_object().unwrap().clone()
}

async fn server(options: OAuthOptions) -> Server {
    let options = OAuthOptions {
        enforce_per_client_resources: Some(false),
        ..options
    };
    if options.disable_jwt_plugin {
        Server::with_plugins(vec![provider(options)]).await
    } else {
        Server::with_plugins(plugins_for(options, ORIGIN)).await
    }
}

async fn client_with(server: &Server, extra: Value) -> Value {
    let mut body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
        "scope": SCOPE,
        "skip_consent": true,
    });
    body.as_object_mut().unwrap().extend(object(extra));
    server.admin_client(body).await
}

async fn client(server: &Server) -> Value {
    client_with(server, json!({})).await
}

async fn mint(server: &Server, client: &Value, resource: Option<&str>) -> String {
    let extra: Vec<_> = resource.map(|it| ("resource", it)).into_iter().collect();
    let tokens = server.tokens(client, SCOPE, &extra).await;
    text(&tokens, "access_token").to_owned()
}

async fn introspect(server: &Server, client: &Value, token: &str) -> Value {
    server.introspect(client, token).await.json()
}

fn resource_with_claims(identifier: &str, claims: Value) -> OAuthResourceInput {
    OAuthResourceInput {
        custom_claims: Some(object(claims)),
        ..identifier.into()
    }
}

#[tokio::test]
async fn keeps_enriched_claims_and_strips_reserved_names() {
    let server = server(OAuthOptions {
        disable_jwt_plugin: true,
        custom_access_token_claims: Some(AsyncCallback::from_async(|_| async {
            Ok(object(json!({
                "role": "admin",
                "iss": "https://evil.example",
                "scope": "evil",
                "auth_time": 999,
                "amr": ["evil"],
            })))
        })),
        ..options()
    })
    .await;
    let client = client(&server).await;
    let token = mint(&server, &client, None).await;
    let data = introspect(&server, &client, &token).await;
    assert_eq!(data["active"], true);
    assert_eq!(data["role"], "admin");
    assert_eq!(data["iss"], ISSUER);
    assert_eq!(data["scope"], SCOPE);
    assert!(data.get("auth_time").is_none());
    assert!(data.get("amr").is_none());
}

#[tokio::test]
async fn includes_the_custom_claims_of_a_resource() {
    let resource = "https://api.example.com/claims-parity";
    let server = server(OAuthOptions {
        disable_jwt_plugin: true,
        resources: vec![resource_with_claims(resource, json!({ "dept": "ops" }))],
        ..options()
    })
    .await;
    let client = client(&server).await;
    let token = mint(&server, &client, Some(resource)).await;
    let data = introspect(&server, &client, &token).await;
    assert_eq!(data["active"], true);
    assert_eq!(data["dept"], "ops");
}

/// A server with an issuing client, a linked resource server, and another one.
async fn linked_clients(resource: &str, opaque: bool) -> (Server, Value, Value, Value) {
    let server = server(OAuthOptions {
        disable_jwt_plugin: opaque,
        resources: vec![resource.into()],
        ..options()
    })
    .await;
    let issuing = client(&server).await;
    let linked = client(&server).await;
    let unrelated = client(&server).await;
    server.link(&linked, resource).await;
    (server, issuing, linked, unrelated)
}

const RS: &str = "https://api.example.com/rs-8267";

#[tokio::test]
async fn the_issuing_client_may_introspect_its_token() {
    let (server, issuing, ..) = linked_clients(RS, false).await;
    let token = mint(&server, &issuing, Some(RS)).await;
    assert_eq!(introspect(&server, &issuing, &token).await["active"], true);
}

#[tokio::test]
async fn a_linked_resource_server_may_introspect_the_token() {
    let (server, issuing, linked, _) = linked_clients(RS, false).await;
    let token = mint(&server, &issuing, Some(RS)).await;
    assert_eq!(introspect(&server, &linked, &token).await["active"], true);
}

#[tokio::test]
async fn an_unlinked_client_sees_an_inactive_token() {
    let (server, issuing, _, unrelated) = linked_clients(RS, false).await;
    let token = mint(&server, &issuing, Some(RS)).await;
    assert_eq!(
        introspect(&server, &unrelated, &token).await["active"],
        false
    );
}

#[tokio::test]
async fn a_token_without_a_resource_is_only_for_its_client() {
    let (server, issuing, linked, _) = linked_clients(RS, false).await;
    let token = mint(&server, &issuing, None).await;
    assert_eq!(introspect(&server, &issuing, &token).await["active"], true);
    assert_eq!(introspect(&server, &linked, &token).await["active"], false);
}

async fn lifecycle_server(resource: &str, dept: &str) -> (Server, Value, String) {
    let server = server(OAuthOptions {
        disable_jwt_plugin: true,
        resources: vec![resource_with_claims(resource, json!({ "dept": dept }))],
        ..options()
    })
    .await;
    let client = client(&server).await;
    let token = mint(&server, &client, Some(resource)).await;
    (server, client, token)
}

#[tokio::test]
async fn a_token_is_inactive_once_its_resource_is_deleted() {
    let resource = "https://api.example.com/lifecycle-deleted";
    let (server, client, token) = lifecycle_server(resource, "ops").await;
    let before = introspect(&server, &client, &token).await;
    assert_eq!(before["active"], true);
    assert_eq!(before["dept"], "ops");
    let deleted = WhereArgs::new("oauthResource", conditions(&[("identifier", resource)]));
    server.db().await.delete(deleted).await.unwrap();
    assert_eq!(introspect(&server, &client, &token).await["active"], false);
}

#[tokio::test]
async fn a_token_stays_active_once_its_resource_is_disabled() {
    let resource = "https://api.example.com/lifecycle-disabled";
    let (server, client, token) = lifecycle_server(resource, "sec").await;
    let matching = [("identifier", resource)];
    server
        .update("oauthResource", &matching, json!({ "disabled": true }))
        .await;
    let after = introspect(&server, &client, &token).await;
    assert_eq!(after["active"], true);
    assert_eq!(after["dept"], "sec");
}

#[tokio::test]
async fn a_linked_resource_server_may_introspect_an_opaque_token() {
    let (server, issuing, linked, _) = linked_clients(RS, true).await;
    let token = mint(&server, &issuing, Some(RS)).await;
    assert_eq!(introspect(&server, &linked, &token).await["active"], true);
}

#[tokio::test]
async fn an_unlinked_client_sees_an_inactive_opaque_token() {
    let (server, issuing, _, unrelated) = linked_clients(RS, true).await;
    let token = mint(&server, &issuing, Some(RS)).await;
    assert_eq!(
        introspect(&server, &unrelated, &token).await["active"],
        false
    );
}

#[tokio::test]
async fn a_resource_server_sees_the_pairwise_subject_of_the_issuing_client() {
    let resource = "https://api.example.com/rs-pairwise";
    let server = server(OAuthOptions {
        pairwise_secret: Some("pairwise-secret-at-least-32-chars-long".into()),
        resources: vec![resource.into()],
        ..options()
    })
    .await;
    let issuing = client_with(&server, json!({ "subject_type": "pairwise" })).await;
    let linked = client(&server).await;
    server.link(&linked, resource).await;
    let token = mint(&server, &issuing, Some(resource)).await;
    let issuer_view = introspect(&server, &issuing, &token).await;
    let resource_view = introspect(&server, &linked, &token).await;
    assert_eq!(issuer_view["active"], true);
    assert_eq!(resource_view["active"], true);
    assert_ne!(issuer_view["sub"], server.user_id());
    assert_eq!(resource_view["sub"], issuer_view["sub"]);
}

#[tokio::test]
async fn an_id_token_contributor_receives_the_session() {
    let captured: Arc<Mutex<Option<OAuthClaimExtensionInput>>> = Arc::default();
    let sink = captured.clone();
    let id_token = AsyncCallback::from_async(move |input| {
        *sink.lock().unwrap() = Some(input);
        async { Ok(object(json!({ "session_probe": "captured" }))) }
    });
    let server = server(OAuthOptions {
        extensions: vec![Arc::new(OAuthProviderExtension {
            claims: OAuthClaimExtensions {
                id_token: Some(id_token),
                ..Default::default()
            },
            ..Default::default()
        })],
        ..options()
    })
    .await;
    let client = client(&server).await;
    mint(&server, &client, None).await;
    let input = captured.lock().unwrap().take().unwrap();
    assert_eq!(input.grant_type.as_deref(), Some("authorization_code"));
    assert!(input.session_id.is_some_and(|id| !id.is_empty()));
}
