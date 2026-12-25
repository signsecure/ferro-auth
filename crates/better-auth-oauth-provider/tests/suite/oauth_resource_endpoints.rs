//! `oauthResource/endpoints.test.ts`

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth_core::db::DriverError;
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::error::Error;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{OAuthOptions, ResourceAction, ResourcePrivilegesInput};
use better_auth_plugins_web::TableSchemaOverride;
use chrono::Utc;
use futures::future::join_all;
use serde_json::{Value, json};

use crate::common::*;

const API: &str = "https://api.example.com";

type Outcome = Result<Value, Failure>;

async fn create(server: &Server, body: Value) -> Outcome {
    server.as_user("adminCreateOAuthResource", body).await
}

async fn add(server: &Server, identifier: &str) {
    create(server, json!({ "identifier": identifier }))
        .await
        .unwrap();
}

async fn read(server: &Server, identifier: &str) -> Outcome {
    let input = ApiInput::new()
        .headers(server.headers())
        .param("identifier", identifier);
    server.api("adminGetOAuthResource", input).await
}

async fn update(server: &Server, identifier: &str, body: Value) -> Outcome {
    let input = ApiInput::new()
        .headers(server.headers())
        .param("identifier", identifier);
    server
        .api("adminUpdateOAuthResource", input.body(body))
        .await
}

async fn delete(server: &Server, identifier: &str) -> Outcome {
    let input = ApiInput::new()
        .headers(server.headers())
        .param("identifier", identifier);
    server.api("adminDeleteOAuthResource", input).await
}

async fn change_link(server: &Server, name: &str, identifier: &str, client: &str) -> Outcome {
    let input = ApiInput::new().headers(server.headers());
    let input = input
        .param("identifier", identifier)
        .param("client_id", client);
    server.api(name, input).await
}

async fn link(server: &Server, identifier: &str, client: &str) -> Outcome {
    change_link(server, "adminLinkClientResource", identifier, client).await
}

async fn unlink(server: &Server, identifier: &str, client: &str) -> Outcome {
    change_link(server, "adminUnlinkClientResource", identifier, client).await
}

/// Stores a client under this id.
async fn seed(server: &Server, client: &str) {
    let now = Utc::now();
    let client = json!({
        "clientId": client,
        "redirectUris": ["https://example.com/callback"],
        "createdAt": now,
        "updatedAt": now,
    });
    server.insert("oauthClient", client).await;
}

/// The linked pairs of clients and resources.
async fn links(server: &Server) -> Vec<(String, String)> {
    let links = server.records("oauthClientResource").await;
    let links = links.iter();
    links
        .map(|link| {
            (
                text(link, "clientId").into(),
                text(link, "resourceId").into(),
            )
        })
        .collect()
}

#[track_caller]
fn assert_fails(outcome: Outcome, error: &str) {
    assert_eq!(outcome.unwrap_err().error(), error);
}

#[tokio::test]
async fn manages_resources() {
    let server = Server::new(options()).await;
    let id = &format!("{API}/created");
    let body = json!({
        "identifier": id,
        "name": "Created",
        "accessTokenTtl": 300,
        "allowedScopes": ["read"],
    });
    assert_eq!(
        create(&server, body.clone()).await.unwrap()["identifier"],
        *id
    );
    assert_fails(create(&server, body).await, "invalid_request");
    let found = read(&server, id).await.unwrap();
    assert_eq!(
        (&found["name"], &found["accessTokenTtl"]),
        (&json!("Created"), &json!(300))
    );

    let updated = update(&server, id, json!({ "accessTokenTtl": 60 }))
        .await
        .unwrap();
    assert_eq!(updated["accessTokenTtl"], 60);
    let found = read(&server, id).await.unwrap();
    assert_eq!(found["accessTokenTtl"], 60);
    assert_eq!(found["name"], "Created");
    assert_eq!(found["allowedScopes"], json!(["read"]));
    let missing = update(
        &server,
        &format!("{API}/missing"),
        json!({ "accessTokenTtl": 120 }),
    )
    .await;
    assert_fails(missing, "not_found");

    let other = &format!("{API}/other");
    add(&server, other).await;
    let input = ApiInput::new().headers(server.headers());
    let list = server.api("adminListOAuthResources", input).await.unwrap();
    let list: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|it| text(it, "identifier"))
        .collect();
    assert!(list.contains(&id.as_str()) && list.contains(&other.as_str()));

    delete(&server, id).await.unwrap();
    assert_fails(read(&server, id).await, "not_found");
}

#[tokio::test]
async fn rejects_unusable_identifiers() {
    let server = Server::new(options()).await;
    for identifier in [
        "not-a-uri",
        "https://api.example.com/x#fragment",
        "https://api.example.com/x#",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "vbscript:msgbox(1)",
    ] {
        let outcome = create(&server, json!({ "identifier": identifier })).await;
        assert_fails(outcome, "invalid_target");
    }
}

#[tokio::test]
async fn asks_who_may_manage_resources() {
    let allowing = |allows: fn(ResourceAction) -> bool| async move {
        let decide =
            move |input: ResourcePrivilegesInput| async move { Ok(Some(allows(input.action))) };
        Server::new(OAuthOptions {
            resource_privileges: Some(AsyncCallback::from_async(decide)),
            ..options()
        })
        .await
    };
    let server = allowing(|action| action != ResourceAction::Create).await;
    let refused = create(&server, json!({ "identifier": format!("{API}/gated") })).await;
    assert_eq!(refused.unwrap_err().status, 401);

    let some = |action| matches!(action, ResourceAction::Create | ResourceAction::Read);
    let server = allowing(some).await;
    let id = format!("{API}/approved");
    add(&server, &id).await;
    read(&server, &id).await.unwrap();

    let server = allowing(|action| action != ResourceAction::List).await;
    let input = ApiInput::new().headers(server.headers());
    let refused = server.api("adminListOAuthResources", input).await;
    assert_eq!(refused.unwrap_err().status, 401);
}

#[tokio::test]
async fn links_clients_to_resources() {
    let server = Server::new(options()).await;
    let id = &format!("{API}/linked");
    seed(&server, "test-client").await;
    add(&server, id).await;
    link(&server, id, "test-client").await.unwrap();
    let expected = [("test-client".to_owned(), id.clone())];
    assert_eq!(links(&server).await, expected);
    let again = link(&server, id, "test-client").await.unwrap();
    assert_eq!(again["alreadyLinked"], true);
    assert_eq!(links(&server).await, expected);
    unlink(&server, id, "test-client").await.unwrap();
    assert_eq!(links(&server).await, []);

    assert_fails(
        link(&server, &format!("{API}/nope"), "test-client").await,
        "not_found",
    );
    assert_fails(link(&server, id, "no-such-client").await, "not_found");
}

#[tokio::test]
async fn links_once_when_requests_race() {
    let server = Server::new(options()).await;
    let id = &format!("{API}/race");
    seed(&server, "race-client").await;
    add(&server, id).await;
    let results = join_all((0..5).map(|_| link(&server, id, "race-client"))).await;
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(
        links(&server).await,
        [("race-client".to_owned(), id.clone())]
    );
}

#[tokio::test]
async fn links_clients_of_a_renamed_table() {
    let renamed = TableSchemaOverride {
        model_name: Some("customOauthClient".into()),
        ..Default::default()
    };
    let server = Server::new(OAuthOptions {
        schema: Some([("oauthClient".to_owned(), renamed)].into()),
        ..options()
    })
    .await;
    let id = &format!("{API}/remapped");
    seed(&server, "remapped-client").await;
    add(&server, id).await;
    link(&server, id, "remapped-client").await.unwrap();
    assert_eq!(
        links(&server).await,
        [("remapped-client".to_owned(), id.clone())]
    );
}

/// The way an ORM reports the failure of a query.
fn wrapped(parameters: &str, cause: DriverError) -> Error {
    let query = "insert into \"oauth_resource\" (\"identifier\") values ($1)";
    Error::other(DriverError {
        cause: Some(Arc::new(cause)),
        ..DriverError::new(format!("Failed query: {query}\nparams: {parameters}"))
    })
}

fn violation() -> DriverError {
    DriverError {
        code: Some("23505".into()),
        ..DriverError::new("duplicate key value violates unique constraint \"pk\"")
    }
}

#[tokio::test]
async fn recognizes_wrapped_unique_violations() {
    let (server, watch) = Server::watched(options()).await;
    let id = &format!("{API}/duplicate-key");
    watch.fail_once(
        AdapterAction::Create,
        "oauthResource",
        wrapped(id, violation()),
    );
    let failure = create(&server, json!({ "identifier": id }))
        .await
        .unwrap_err();
    assert_eq!((failure.status, failure.error()), (400, "invalid_request"));
    assert_eq!(
        failure.description(),
        format!("resource {id} already exists")
    );

    // The words in the parameters do not count.
    let terminated = || DriverError::new("Connection terminated unexpectedly");
    let error = wrapped(id, terminated());
    let message = error.to_string();
    watch.fail_once(AdapterAction::Create, "oauthResource", error);
    let failure = create(&server, json!({ "identifier": id }))
        .await
        .unwrap_err();
    assert_eq!(failure.body["message"], message);

    add(&server, id).await;
    seed(&server, "duplicate-client").await;
    let parameters = format!("duplicate-client,{id}");
    let error = wrapped(&parameters, violation());
    watch.fail_once(AdapterAction::Create, "oauthClientResource", error);
    let linked = link(&server, id, "duplicate-client").await.unwrap();
    assert_eq!(linked, json!({ "linked": true, "alreadyLinked": true }));
    let error = wrapped(&parameters, terminated());
    let message = error.to_string();
    watch.fail_once(AdapterAction::Create, "oauthClientResource", error);
    let failure = link(&server, id, "duplicate-client").await.unwrap_err();
    assert_eq!(failure.body["message"], message);
}

#[tokio::test]
async fn checks_the_signing_algorithm_early() {
    let server = Server::new(options()).await;
    let body = |name: &str, algorithm: &str| json!({ "identifier": format!("{API}/{name}"), "signingAlgorithm": algorithm });
    for algorithm in ["HS256", "not-an-alg"] {
        assert!(create(&server, body("bad", algorithm)).await.is_err());
    }
    for algorithm in ["EdDSA", "ES256", "ES512", "PS256", "RS256"] {
        create(&server, body(algorithm, algorithm)).await.unwrap();
    }
    let change = json!({ "signingAlgorithm": "HS256" });
    assert!(
        update(&server, &format!("{API}/EdDSA"), change)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn keeps_a_parameter_with_a_malformed_escape() {
    let server = Server::new(options()).await;
    for id in [
        "https%3A%2F%2Fapi.example.com%2F%ZZ",
        "%ZZ%3A",
        "a%3Ab%",
        "a%3Ab%2",
        "a%3Ab%é",
        "a%3Ab%FF",
    ] {
        let failure = read(&server, id).await.unwrap_err();
        assert_eq!(failure.description(), format!("resource {id} not found"));
    }
    let failure = read(&server, "a%3Ab%C3%A9").await.unwrap_err();
    assert_eq!(failure.description(), "resource a:bé not found");
}

#[tokio::test]
async fn decodes_the_parameters_of_paths() {
    let server = Server::new(options()).await;
    let id = &format!("{API}/path-decode");
    let encoded = &encoded(id);
    let body = json!({ "identifier": id, "name": "Path Decode", "accessTokenTtl": 600 });
    create(&server, body).await.unwrap();
    let found = read(&server, encoded).await.unwrap();
    assert_eq!(
        (text(&found, "identifier"), text(&found, "name")),
        (id.as_str(), "Path Decode")
    );
    update(&server, encoded, json!({ "accessTokenTtl": 90 }))
        .await
        .unwrap();
    assert_eq!(read(&server, id).await.unwrap()["accessTokenTtl"], 90);

    let client = server
        .admin_client(json!({ "redirect_uris": ["https://app.example.com/cb"] }))
        .await;
    let client = text(&client, "client_id");
    link(&server, encoded, client).await.unwrap();
    assert_eq!(links(&server).await, [(client.to_owned(), id.clone())]);
    unlink(&server, encoded, client).await.unwrap();
    assert_eq!(links(&server).await, []);

    delete(&server, encoded).await.unwrap();
    assert_fails(read(&server, id).await, "not_found");
    assert_fails(read(&server, "%ZZ-not-valid").await, "not_found");
}
