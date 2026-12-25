//! `oauthClient/endpoints-privileges.test.ts`

use std::sync::{Arc, Mutex};

use ::http::HeaderMap;
use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{ClientAction, ClientPrivilegesInput, OAuthOptions};
use serde_json::{Value, json};

use crate::common::*;

const REDIRECT: &str = "https://rp.example.com/api/auth/oauth2/callback/test";
const ALLOWED: &str = "allowed@test.com";
const FORBIDDEN: &str = "forbidden@test.com";

/// An action with the client it concerns.
type Question = (ClientAction, Option<String>);

/// The questions a callback was asked.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<Question>>>);

impl Asked {
    /// What was asked since the last call.
    fn take(&self) -> Vec<Question> {
        std::mem::take(&mut self.0.lock().unwrap())
    }

    /// A callback that asks a function.
    fn callback(
        &self,
        decide: impl Fn(&ClientPrivilegesInput) -> bool + Send + Sync + 'static,
    ) -> Option<AsyncCallback<ClientPrivilegesInput, Option<bool>>> {
        let asked = self.0.clone();
        Some(AsyncCallback::from_async(
            move |input: ClientPrivilegesInput| {
                let question = (input.action, input.client_id.clone());
                asked.lock().unwrap().push(question);
                let decision = decide(&input);
                async move { Ok(Some(decision)) }
            },
        ))
    }
}

fn email(input: &ClientPrivilegesInput) -> Option<&str> {
    input.user.as_ref().map(|user| user.email.as_str())
}

struct Setup {
    server: Server,
    asked: Asked,
    allowed: HeaderMap,
    forbidden: HeaderMap,
}

async fn setup(options: OAuthOptions) -> Setup {
    let asked = Asked::default();
    let server = Server::new(OAuthOptions {
        client_privileges: asked.callback(|input| email(input) == Some(ALLOWED)),
        ..options
    })
    .await;
    Setup {
        allowed: server.sign_up(ALLOWED).await,
        forbidden: server.sign_up(FORBIDDEN).await,
        server,
        asked,
    }
}

async fn post(server: &Server, headers: &HeaderMap, path: &str, body: Value) -> TestResponse {
    let path = format!("/oauth2/{path}");
    server.post(&path, body).headers(headers).await
}

async fn get(server: &Server, headers: &HeaderMap, path: &str) -> TestResponse {
    server
        .get(&format!("/oauth2/{path}"))
        .headers(headers)
        .await
}

fn ui() -> Value {
    json!({
        "client_name": "accept name",
        "client_uri": "https://example.com/ok",
        "logo_uri": "https://example.com/logo.png",
        "contacts": ["test@example.com"],
        "tos_uri": "https://example.com/terms",
        "policy_uri": "https://example.com/policy",
        "redirect_uris": [REDIRECT],
    })
}

fn referencing() -> OAuthOptions {
    let scopes = ["openid", "profile", "email", "offline_access", "m2m:read"];
    OAuthOptions {
        scopes: Some(strings(&scopes)),
        client_reference: Some(AsyncCallback::from_async(|_| async {
            Ok(Some("oauth-client-test".into()))
        })),
        ..options()
    }
}

#[tokio::test]
async fn asks_before_creating_clients() {
    let Setup {
        server,
        asked,
        allowed,
        forbidden,
    } = setup(referencing()).await;
    let anonymous = post(&server, &HeaderMap::new(), "create-client", ui()).await;
    assert_eq!(anonymous.status(), 401);
    let input = ApiInput::new().body(ui());
    let refused = server.api("adminCreateOAuthClient", input).await;
    assert_eq!(refused.unwrap_err().status, 401);
    asked.take();

    let question = [(ClientAction::Create, None)];
    let refused = post(&server, &forbidden, "create-client", ui()).await;
    assert_eq!(refused.status(), 401);
    assert_eq!(asked.take(), question);
    let refused = server
        .call_as(&forbidden, "adminCreateOAuthClient", ui())
        .await;
    assert_eq!(refused.unwrap_err().status, 401);
    assert_eq!(asked.take(), question);

    let created = post(&server, &allowed, "create-client", ui()).await;
    let by_admin = server
        .call_as(&allowed, "adminCreateOAuthClient", ui())
        .await;
    for client in [assert_ok(&created), by_admin.unwrap()] {
        assert!(client["client_id"].is_string());
        // The reference owns the client, not the user.
        assert_eq!(client.get("user_id"), None);
        assert_eq!(client["reference_id"], "oauth-client-test");
        assert!(client["client_secret"].is_string());
        assert!(client["client_id_issued_at"].is_i64());
    }
    assert_eq!(asked.take(), [question.clone(), question].concat());
}

#[tokio::test]
async fn asks_separately_about_client_credentials_scopes() {
    use ClientAction::{ConfigureClientCredentialsScopes, Create, Update};

    let Setup {
        server,
        asked,
        allowed,
        ..
    } = setup(referencing()).await;
    let body = json!({
        "grant_types": ["authorization_code", "client_credentials"],
        "redirect_uris": [REDIRECT],
        "client_credentials_scopes": ["m2m:read", "m2m:read"],
    });
    let client = server
        .call_as(&allowed, "adminCreateOAuthClient", body)
        .await
        .unwrap();
    assert_eq!(client["client_credentials_scopes"], json!(["m2m:read"]));
    assert_eq!(
        asked.take(),
        [(Create, None), (ConfigureClientCredentialsScopes, None)]
    );

    let id = Some(text(&client, "client_id").to_owned());
    let (updates, configures) = (
        (Update, id.clone()),
        (ConfigureClientCredentialsScopes, id.clone()),
    );
    for (update, scopes, questions) in [
        (
            json!({ "client_credentials_scopes": ["m2m:read"] }),
            json!(["m2m:read"]),
            vec![updates.clone(), configures],
        ),
        // Without the grant the scopes are gone for good.
        (
            json!({ "grant_types": ["authorization_code"] }),
            json!([]),
            vec![updates.clone()],
        ),
        (
            json!({ "grant_types": ["authorization_code", "client_credentials"] }),
            json!([]),
            vec![updates.clone()],
        ),
        (
            json!({ "client_credentials_scopes": [] }),
            json!([]),
            vec![updates],
        ),
    ] {
        let body = json!({ "client_id": id, "update": update });
        let updated = server
            .call_as(&allowed, "adminUpdateOAuthClient", body)
            .await;
        assert_eq!(updated.unwrap()["client_credentials_scopes"], scopes);
        assert_eq!(asked.take(), questions);
    }
}

#[tokio::test]
async fn asks_before_every_other_action() {
    let Setup {
        server,
        asked,
        allowed,
        forbidden,
    } = setup(referencing()).await;
    let client = server
        .call_as(&allowed, "adminCreateOAuthClient", ui())
        .await
        .unwrap();
    let id = text(&client, "client_id");
    asked.take();

    for headers in [&allowed, &forbidden] {
        let public = get(&server, headers, &format!("public-client?client_id={id}")).await;
        let public = assert_ok(&public);
        assert_eq!(public["client_id"], id);
        for (name, value) in ui().as_object().unwrap() {
            if name != "redirect_uris" {
                assert_eq!(&public[name], value);
            }
        }
    }
    assert_eq!(asked.take(), []);

    let about = |action| [(action, Some(id.to_owned()))];
    let read = format!("get-client?client_id={id}");
    assert_eq!(get(&server, &forbidden, &read).await.status(), 401);
    assert_eq!(asked.take(), about(ClientAction::Read));
    let found = assert_ok(&get(&server, &allowed, &read).await);
    assert_eq!(asked.take(), about(ClientAction::Read));
    let mut expected = client.clone();
    for name in ["client_secret", "client_credentials_scopes"] {
        expected.as_object_mut().unwrap().remove(name);
    }
    assert_eq!(found, expected);

    assert_eq!(get(&server, &forbidden, "get-clients").await.status(), 401);
    assert_eq!(asked.take(), [(ClientAction::List, None)]);
    let clients = assert_ok(&get(&server, &allowed, "get-clients").await);
    assert_eq!(clients, json!([expected]));
    assert_eq!(asked.take(), [(ClientAction::List, None)]);

    let uris = json!([
        REDIRECT,
        "https://example.com/api/auth/oauth2/callback/test"
    ]);
    let body = json!({ "client_id": id, "update": { "redirect_uris": uris } });
    let only_id = json!({ "client_id": id });
    for (path, body, action) in [
        ("update-client", &body, ClientAction::Update),
        ("client/rotate-secret", &only_id, ClientAction::Rotate),
        ("delete-client", &only_id, ClientAction::Delete),
    ] {
        let refused = post(&server, &forbidden, path, body.clone()).await;
        assert_eq!(refused.status(), 401);
        assert_eq!(asked.take(), about(action));
        let done = assert_ok(&post(&server, &allowed, path, body.clone()).await);
        assert_eq!(asked.take(), about(action));
        if action == ClientAction::Delete {
            assert_eq!(done, Value::Null);
            continue;
        }
        assert_eq!(done["redirect_uris"], uris);
        assert_eq!(done["client_name"], client["client_name"]);
        let secret = done["client_secret"].as_str();
        assert_eq!(secret.is_some(), action == ClientAction::Rotate);
        assert_ne!(secret, client["client_secret"].as_str());
    }
}

#[tokio::test]
async fn asks_about_registrations_of_users_only() {
    let Setup {
        server,
        asked,
        allowed,
        forbidden,
    } = setup(OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        ..options()
    })
    .await;
    let body = json!({ "redirect_uris": [REDIRECT] });
    let refused = post(&server, &forbidden, "register", body.clone()).await;
    assert_eq!(refused.status(), 401);
    assert_eq!(asked.take(), [(ClientAction::Create, None)]);
    let registered = post(&server, &allowed, "register", body.clone()).await;
    assert!(
        registered.json()["client_secret"].is_string(),
        "{}",
        registered.text()
    );
    assert_eq!(asked.take(), [(ClientAction::Create, None)]);

    let anonymous = HeaderMap::new();
    let registered = post(&server, &anonymous, "register", body).await.json();
    assert!(registered["client_secret"].is_string());
    assert_eq!(
        registered["token_endpoint_auth_method"],
        "client_secret_basic"
    );
    assert_eq!(registered.get("public"), None);
    let body = json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" });
    let registered = post(&server, &anonymous, "register", body).await.json();
    assert!(registered["client_id"].is_string());
    assert_eq!(registered.get("client_secret"), None);
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    assert_eq!(registered.get("public"), None);
    assert_eq!(asked.take(), []);
}

#[tokio::test]
async fn can_decide_by_client() {
    let asked = Asked::default();
    let restricted: Arc<Mutex<String>> = Arc::default();
    let restricted_id = restricted.clone();
    let server = Server::new(OAuthOptions {
        client_reference: Some(AsyncCallback::from_async(|_| async {
            Ok(Some("shared-organization".into()))
        })),
        client_privileges: asked.callback(move |input| {
            email(input) != Some(FORBIDDEN)
                || input.action == ClientAction::Read
                || input.client_id.as_ref() != Some(&restricted_id.lock().unwrap())
        }),
        ..options()
    })
    .await;
    let (owner, collaborator) = (
        server.sign_up(ALLOWED).await,
        server.sign_up(FORBIDDEN).await,
    );
    let create = || async {
        let body = json!({ "redirect_uris": [REDIRECT] });
        let client = server
            .call_as(&owner, "adminCreateOAuthClient", body)
            .await
            .unwrap();
        text(&client, "client_id").to_owned()
    };
    let id = create().await;
    *restricted.lock().unwrap() = id.clone();
    asked.take();

    let read = |headers: &HeaderMap, id: &str| {
        let input = ApiInput::new()
            .query("client_id", id)
            .headers(headers.clone());
        server.api("getOAuthClient", input)
    };
    assert_eq!(read(&collaborator, &id).await.unwrap()["client_id"], id);
    let rename = |id: &str| json!({ "client_id": id, "update": { "client_name": "renamed" } });
    for (name, body) in [
        ("updateOAuthClient", rename(&id)),
        ("rotateClientSecret", json!({ "client_id": id })),
        ("deleteOAuthClient", json!({ "client_id": id })),
    ] {
        let refused = server.call_as(&collaborator, name, body).await;
        assert_eq!(refused.unwrap_err().status, 401);
    }
    let actions = [
        ClientAction::Read,
        ClientAction::Update,
        ClientAction::Rotate,
        ClientAction::Delete,
    ];
    assert_eq!(
        asked.take(),
        actions.map(|action| (action, Some(id.clone())))
    );
    assert_eq!(read(&owner, &id).await.unwrap().get("client_name"), None);

    let other = create().await;
    asked.take();
    let updated = server
        .call_as(&collaborator, "updateOAuthClient", rename(&other))
        .await;
    assert_eq!(updated.unwrap()["client_name"], "renamed");
    assert_eq!(asked.take(), [(ClientAction::Update, Some(other))]);

    // Asked before the client is looked up.
    assert_eq!(
        read(&owner, "unknown-client").await.unwrap_err().status,
        404
    );
    assert_eq!(
        asked.take(),
        [(ClientAction::Read, Some("unknown-client".into()))]
    );
}

#[tokio::test]
async fn names_the_client_of_another_owner() {
    let asked = Asked::default();
    let server = Server::new(OAuthOptions {
        scopes: Some(strings(&["m2m:read"])),
        client_privileges: asked.callback(|_| true),
        ..options()
    })
    .await;
    let (owner, admin) = (
        server.sign_up(ALLOWED).await,
        server.sign_up(FORBIDDEN).await,
    );
    let body = json!({ "grant_types": ["client_credentials"] });
    let client = server
        .call_as(&owner, "adminCreateOAuthClient", body)
        .await
        .unwrap();
    asked.take();
    let id = text(&client, "client_id");
    let body = json!({
        "client_id": id,
        "update": { "client_credentials_scopes": ["m2m:read"] },
    });
    let updated = server
        .call_as(&admin, "adminUpdateOAuthClient", body)
        .await
        .unwrap();
    assert_eq!(updated["client_credentials_scopes"], json!(["m2m:read"]));
    let question = (
        ClientAction::ConfigureClientCredentialsScopes,
        Some(id.to_owned()),
    );
    assert!(asked.take().contains(&question));
}
