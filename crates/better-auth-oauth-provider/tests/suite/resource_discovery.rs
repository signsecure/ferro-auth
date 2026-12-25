//! `resource-discovery.test.ts`

use std::fmt;
use std::sync::{Arc, Mutex};

use better_auth::api::ApiInput;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DriverError;
use better_auth_core::db::adapter::{AdapterAction, WhereArgs};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, Plugin};
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, OAuthOptions, OAuthProviderExtension, Provider, ResourceAction,
    ResourcePrivilegesInput, SharedContext,
};
use better_auth_oauth_provider::utils::get_client;
use better_auth_oauth_provider::{
    ClientRegistrationResult, RegisterClientMetadataDocumentInput, oauth_provider,
    register_client_metadata_document,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use better_auth_plugins_web::TableSchemaOverride;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::storage::Watch;
use super::common::*;

const A: &str = "https://api.example.com/a";
const B: &str = "https://api.example.com/b";
const APP: &str = "https://app.example.com/callback";
const DISCOVERY: &str = "test-client-discovery";
const ID: &str = "https://client.example.com/metadata.json";

struct Setup {
    server: Server,
    watch: Watch,
    provider: Provider,
}

impl Setup {
    async fn new(options: OAuthOptions) -> Self {
        let plugin = Arc::new(oauth_provider(options).unwrap());
        let provider = plugin.provider().clone();
        let plugins: Vec<Arc<dyn Plugin>> = vec![plugin, Arc::new(JwtPlugin::default())];
        let (server, watch) = Server::watched_with(plugins).await;
        watch.clear();
        Self {
            server,
            watch,
            provider,
        }
    }

    async fn context(&self) -> SharedContext {
        let context = self.server.auth.context().await.unwrap();
        Arc::new(AuthEndpointContext::new(context))
    }

    /// Registers or refreshes a client that publishes this document.
    async fn document(
        &self,
        document: Value,
        existing_client: Option<&Client>,
    ) -> Result<ClientRegistrationResult> {
        self.document_with(&self.provider, DISCOVERY, document, existing_client)
            .await
    }

    async fn document_with(
        &self,
        provider: &Provider,
        discovery: &str,
        document: Value,
        existing_client: Option<&Client>,
    ) -> Result<ClientRegistrationResult> {
        let input = RegisterClientMetadataDocumentInput {
            metadata: object(document),
            client_id: ID.into(),
            client_discovery_id: discovery.into(),
            existing_client: existing_client.cloned(),
        };
        let ctx = self.context().await;
        Box::pin(register_client_metadata_document(&ctx, provider, input)).await
    }

    async fn find(&self) -> Option<Client> {
        let ctx = self.context().await;
        get_client(&ctx, &self.provider, ID).await.unwrap()
    }

    async fn stored(&self) -> Value {
        let stored = self.server.record("oauthClient", &[("clientId", ID)]).await;
        stored.expect("the client is stored")
    }

    /// The resources of a client.
    async fn links(&self, client_id: &str) -> Vec<String> {
        let links = self.server.records("oauthClientResource").await;
        let links = links.iter().filter(|link| link["clientId"] == client_id);
        links
            .map(|link| text(link, "resourceId").to_owned())
            .collect()
    }

    /// Stores a client that no discovery owns.
    async fn add_managed(&self, name: &str) -> Client {
        self.add(name, None).await
    }

    async fn add(&self, name: &str, discovery: Option<&str>) -> Client {
        let now = Utc::now();
        let client = json!({
            "clientId": ID,
            "clientDiscoveryId": discovery,
            "name": name,
            "redirectUris": ["https://managed.example.com/callback"],
            "tokenEndpointAuthMethod": "none",
            "applicationType": "web",
            "grantTypes": ["authorization_code"],
            "responseTypes": ["code"],
            "createdAt": now,
            "updatedAt": now,
        });
        serde_json::from_value(self.server.insert("oauthClient", client).await).unwrap()
    }

    async fn register(&self, body: Value) -> Result<Value, Failure> {
        self.server
            .api("registerOAuthClient", ApiInput::new().body(body))
            .await
    }

    async fn is_stored(&self, name: &str) -> bool {
        self.server
            .record("oauthClient", &[("name", name)])
            .await
            .is_some()
    }
}

fn document(name: &str) -> Value {
    json!({
        "client_id": ID,
        "client_name": name,
        "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none",
    })
}

fn with_resources(resources: &[&str]) -> OAuthOptions {
    OAuthOptions {
        resources: resources.iter().map(|id| (*id).into()).collect(),
        ..options()
    }
}

/// Anyone can register clients and request the allowed resources.
fn open(resources: &[&str], defaults: Option<&[&str]>, allowed: Option<&[&str]>) -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        client_registration_default_resources: defaults.map(strings),
        client_registration_allowed_resources: allowed.map(strings),
        ..with_resources(resources)
    }
}

fn unique_error() -> DriverError {
    DriverError::new("unique constraint").with_code("23505")
}

// Dynamic registration.

#[tokio::test]
async fn links_default_and_requested_resources() {
    let setup = Setup::new(open(&[A, B], Some(&[A, A]), Some(&[B]))).await;
    let body = json!({ "redirect_uris": [APP], "resources": [B, A, B] });
    let client = setup.register(body).await.unwrap();
    assert_eq!(client["resources"], json!([A, B]));
    let mut links = setup.links(text(&client, "client_id")).await;
    links.sort();
    assert_eq!(links, [A, B]);
}

#[tokio::test]
async fn refuses_resources_that_may_not_be_requested() {
    let body = json!({ "redirect_uris": [APP], "resources": [B] });
    for options in [open(&[A, B], Some(&[A]), None), open(&[B], None, None)] {
        let setup = Setup::new(options).await;
        let failure = setup.register(body.clone()).await.unwrap_err();
        assert_eq!(failure.error(), "invalid_target");
    }

    let setup = Setup::new(open(&[B], None, Some(&[B]))).await;
    let disabled = json!({ "disabled": true });
    setup
        .server
        .update("oauthResource", &[("identifier", B)], disabled)
        .await;
    let failure = setup.register(body).await.unwrap_err();
    assert_eq!(failure.error(), "invalid_target");
}

#[test]
fn refuses_a_policy_with_unconfigured_resources() {
    let options = open(
        &[A],
        None,
        Some(&["https://api.example.com/not-configured"]),
    );
    let error = oauth_provider(options).err().unwrap().to_string();
    let (_, rest) = error.split_once("not-configured").expect(&error);
    assert!(rest.contains("not found in resources"), "{error}");
}

#[tokio::test]
async fn stores_resources_as_links_only() {
    let setup = Setup::new(open(&[A], None, Some(&[A]))).await;
    let body = json!({ "redirect_uris": [APP], "resources": [A] });
    let client = setup.register(body).await.unwrap();
    assert_eq!(client["resources"], json!([A]));
    let id = text(&client, "client_id");
    assert_eq!(setup.links(id).await, [A]);
    let stored = setup
        .server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap();
    assert!(!stored["metadata"].to_string().contains("resources"));

    let client = setup
        .register(json!({ "redirect_uris": [APP] }))
        .await
        .unwrap();
    assert_eq!(client.get("resources"), None);
}

// Managed clients.

type Questions = Arc<Mutex<Vec<(ResourceAction, Option<String>)>>>;
type Privileges = Option<AsyncCallback<ResourcePrivilegesInput, Option<bool>>>;

/// Allows links to all resources but one and records the questions.
fn privileges(denied: Option<&'static str>) -> (Questions, Privileges) {
    let questions = Questions::default();
    let asked = questions.clone();
    let callback = AsyncCallback::from_async(move |input: ResourcePrivilegesInput| {
        let is_allowed = input.resource_id.as_deref() != denied;
        asked
            .lock()
            .unwrap()
            .push((input.action, input.resource_id));
        async move { Ok(Some(is_allowed)) }
    });
    (questions, Some(callback))
}

#[tokio::test]
async fn links_the_resources_an_admin_selects() {
    let (questions, resource_privileges) = privileges(None);
    let setup = Setup::new(OAuthOptions {
        scopes: Some(strings(&["read:business"])),
        client_privileges: everyone(),
        resource_privileges,
        ..with_resources(&[A])
    })
    .await;
    let body = json!({
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["read:business"],
        "resources": [A, A],
    });
    let client = setup.server.admin_client(body).await;
    assert_eq!(client["resources"], json!([A]));
    assert_eq!(setup.links(text(&client, "client_id")).await, [A]);
    let question = (ResourceAction::Link, Some(A.to_owned()));
    assert!(questions.lock().unwrap().contains(&question));
}

#[tokio::test]
async fn asks_about_every_link_before_storing_a_client() {
    let (questions, resource_privileges) = privileges(Some(B));
    let setup = Setup::new(OAuthOptions {
        resource_privileges,
        ..with_resources(&[A, B])
    })
    .await;
    let body = json!({ "client_name": "denied", "resources": [A, B] });
    let failure = setup
        .server
        .as_user("adminCreateOAuthClient", body)
        .await
        .unwrap_err();
    assert_eq!(failure.status, 401);
    let link = |id: &str| (ResourceAction::Link, Some(id.to_owned()));
    assert_eq!(*questions.lock().unwrap(), [link(A), link(B)]);
    assert!(!setup.is_stored("denied").await);
    assert_eq!(
        setup.server.records("oauthClientResource").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn refuses_a_managed_client_with_an_unusable_resource() {
    let setup = Setup::new(with_resources(&[A, B])).await;
    let disabled = json!({ "disabled": true });
    setup
        .server
        .update("oauthResource", &[("identifier", B)], disabled)
        .await;
    let fragment = format!("{A}#part");
    for (resource, code, reason) in [
        (
            "https://api.example.com/missing",
            "invalid_target",
            "does not exist",
        ),
        (B, "invalid_target", "disabled"),
        (
            "managed-relative",
            "VALIDATION_ERROR",
            "must be an absolute URI",
        ),
        (&fragment, "VALIDATION_ERROR", "must not contain a fragment"),
    ] {
        let body = json!({
            "client_name": "refused",
            "grant_types": ["client_credentials"],
            "resources": [resource],
        });
        let failure = setup
            .server
            .as_user("adminCreateOAuthClient", body)
            .await
            .unwrap_err();
        assert_eq!(failure.status, 400);
        if code == "VALIDATION_ERROR" {
            assert_eq!(failure.body["code"], code);
            assert!(
                text(&failure.body, "message").contains(reason),
                "{}",
                failure.body
            );
        } else {
            assert_eq!(failure.error(), code);
            assert!(failure.description().contains(reason), "{}", failure.body);
        }
        assert!(!setup.is_stored("refused").await);
    }
}

#[tokio::test]
async fn users_cannot_select_resources() {
    let (questions, resource_privileges) = privileges(None);
    let setup = Setup::new(OAuthOptions {
        resource_privileges,
        ..with_resources(&[A])
    })
    .await;
    let body = json!({ "redirect_uris": [APP], "resources": [A] });
    let client = setup
        .server
        .as_user("createOAuthClient", body)
        .await
        .unwrap();
    assert_eq!(client.get("resources"), None);
    assert!(questions.lock().unwrap().is_empty());
    assert_eq!(
        setup.links(text(&client, "client_id")).await,
        [] as [&str; 0]
    );
}

#[tokio::test]
async fn managed_clients_get_the_default_resources() {
    let setup = Setup::new(OAuthOptions {
        client_registration_default_resources: Some(strings(&[A])),
        ..with_resources(&[A])
    })
    .await;
    let client = setup
        .server
        .admin_client(json!({ "redirect_uris": [APP] }))
        .await;
    assert_eq!(client["resources"], json!([A]));
    assert_eq!(setup.links(text(&client, "client_id")).await, [A]);
}

#[tokio::test]
async fn stores_no_client_when_a_link_fails() {
    let setup = Setup::new(with_resources(&[A])).await;
    let error = Error::msg("forced resource-link insertion failure");
    setup
        .watch
        .fail_once(AdapterAction::Create, "oauthClientResource", error);
    let body = json!({
        "client_name": "rolled-back",
        "redirect_uris": [APP],
        "resources": [A],
    });
    setup
        .server
        .as_user("adminCreateOAuthClient", body)
        .await
        .unwrap_err();
    assert_eq!(
        setup
            .watch
            .count(AdapterAction::Create, "oauthClientResource"),
        1
    );
    assert!(!setup.is_stored("rolled-back").await);
}

// The cache of trusted clients.

struct Discovery;

#[async_trait::async_trait]
impl ClientDiscovery for Discovery {
    fn id(&self) -> &str {
        DISCOVERY
    }

    fn matches(&self, client_id: &str) -> bool {
        client_id == ID
    }

    async fn resolve(
        &self,
        _ctx: &SharedContext,
        _provider: &Provider,
        _client_id: &str,
        existing: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(existing)
    }
}

fn trusting(has_discovery: bool) -> OAuthOptions {
    let extension = OAuthProviderExtension {
        client_discovery: vec![Arc::new(Discovery)],
        ..Default::default()
    };
    OAuthOptions {
        cached_trusted_clients: strings(&[ID]),
        extensions: has_discovery
            .then(|| Arc::new(extension))
            .into_iter()
            .collect(),
        ..options()
    }
}

#[tokio::test]
async fn does_not_cache_discovered_clients() {
    let setup = Setup::new(trusting(true)).await;
    setup
        .document(document("Trusted Discovery Client"), None)
        .await
        .unwrap();
    let found = setup.find().await.unwrap();
    assert_eq!(found.client_discovery_id.as_deref(), Some(DISCOVERY));
    setup.watch.clear();
    setup.find().await.unwrap();
    assert_eq!(setup.watch.count(AdapterAction::FindOne, "oauthClient"), 1);

    // Without the discovery the client is not known.
    let without = oauth_provider(trusting(false)).unwrap();
    let ctx = setup.context().await;
    let found = get_client(&ctx, without.provider(), ID).await.unwrap();
    assert!(found.is_none());
}

#[tokio::test]
async fn providers_do_not_share_cached_clients() {
    let one = Setup::new(trusting(true)).await;
    one.document(document("Provider One Client"), None)
        .await
        .unwrap();
    let name = |client: Option<Client>| client.unwrap().name.unwrap();
    assert_eq!(name(one.find().await), "Provider One Client");
    let two = Setup::new(trusting(false)).await;
    two.add_managed("Provider Two Client").await;
    assert_eq!(name(two.find().await), "Provider Two Client");
}

// Clients that publish their metadata.

#[tokio::test]
async fn a_client_without_its_discovery_is_unknown() {
    let setup = Setup::new(options()).await;
    let id = "removed-client-discovery";
    let provider = &setup.provider;
    setup
        .document_with(provider, id, document("Orphan"), None)
        .await
        .unwrap();
    assert!(setup.find().await.is_none());
}

#[tokio::test]
async fn keeps_an_omitted_application_type_unknown() {
    let setup = Setup::new(options()).await;
    let document = json!({
        "client_id": ID,
        "redirect_uris": ["http://127.0.0.1:5198/callback"],
        "token_endpoint_auth_method": "none",
    });
    let result = setup.document(document, None).await.unwrap();
    assert_eq!(result.client.application_type, None);
    assert_eq!(
        result.client.client_discovery_id.as_deref(),
        Some(DISCOVERY)
    );
    let stored = setup.stored().await;
    assert_eq!(stored["applicationType"], Value::Null);
    assert_eq!(stored["clientDiscoveryId"], DISCOVERY);
}

fn renamed(models: &[(&str, &str)]) -> OAuthOptions {
    let models = models.iter().map(|(model, name)| {
        let schema = TableSchemaOverride {
            model_name: Some((*name).into()),
            ..Default::default()
        };
        ((*model).to_owned(), schema)
    });
    OAuthOptions {
        schema: Some(models.collect()),
        ..options()
    }
}

#[tokio::test]
async fn uses_the_configured_client_model() {
    let setup = Setup::new(OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        ..renamed(&[("oauthClient", "customOAuthClient")])
    })
    .await;
    setup.document(document("Discovered"), None).await.unwrap();
    let client = setup
        .register(json!({ "redirect_uris": [APP] }))
        .await
        .unwrap();
    for id in [ID, text(&client, "client_id")] {
        let filter = [("clientId", id)];
        assert!(
            setup
                .server
                .record("customOAuthClient", &filter)
                .await
                .is_some()
        );
    }
}

#[tokio::test]
async fn a_refresh_keeps_what_the_operator_set() {
    let models = [
        ("oauthClient", "customOAuthClient"),
        ("oauthClientResource", "customOAuthClientResource"),
    ];
    let setup = Setup::new(OAuthOptions {
        resources: vec![A.into()],
        client_registration_default_resources: Some(strings(&[A])),
        ..renamed(&models)
    })
    .await;
    setup.document(document("Before"), None).await.unwrap();
    let settings = json!({ "disabled": true, "skipConsent": true, "enableEndSession": true });
    setup
        .server
        .update("customOAuthClient", &[("clientId", ID)], settings)
        .await;
    let stored = setup.stored().await;
    let existing = serde_json::from_value(stored).unwrap();

    let refreshed = setup
        .document(document("After"), Some(&existing))
        .await
        .unwrap();
    assert!(!refreshed.created);
    let client = refreshed.client;
    assert_eq!(client.name.as_deref(), Some("After"));
    assert_eq!(client.disabled, Some(true));
    assert_eq!(client.skip_consent, Some(true));
    assert_eq!(client.enable_end_session, Some(true));
    let links = setup.server.records("customOAuthClientResource").await;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["resourceId"], A);
}

#[tokio::test]
async fn a_refresh_clears_what_the_document_dropped() {
    let setup = Setup::new(options()).await;
    let short = json!({
        "client_id": ID,
        "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none",
    });
    let mut full = short.clone();
    full["client_name"] = "Listed Client".into();
    full["post_logout_redirect_uris"] = json!(["https://client.example.com/signed-out"]);
    full["dpop_bound_access_tokens"] = true.into();
    let created = setup.document(full.clone(), None).await.unwrap();
    let client = &created.client;
    assert_eq!(client.name.as_deref(), Some("Listed Client"));
    assert_eq!(
        json!(client.post_logout_redirect_uris),
        full["post_logout_redirect_uris"]
    );
    assert_eq!(client.dpop_bound_access_tokens, Some(true));

    setup.document(short, Some(client)).await.unwrap();
    let stored = setup.stored().await;
    assert_eq!(stored["name"], Value::Null);
    assert_eq!(stored["postLogoutRedirectUris"], json!([]));
    assert_eq!(stored["dpopBoundAccessTokens"], Value::Null);
}

// Several requests that discover a client at once.

#[tokio::test]
async fn a_late_registration_becomes_a_refresh() {
    let setup = Setup::new(options()).await;
    setup
        .document(document("First Writer"), None)
        .await
        .unwrap();
    let driver_errors = [
        unique_error(),
        DriverError {
            number: Some(2601),
            ..DriverError::new("unique violation").with_code("EREQUEST")
        },
        DriverError {
            number: Some(2627),
            ..DriverError::new("unique violation").with_code("EREQUEST")
        },
        DriverError {
            errcode: Some(2067),
            ..DriverError::new("unique violation").with_code("ERR_SQLITE_ERROR")
        },
    ];
    let wrapped = driver_errors.map(|cause| {
        let message = "Failed query: insert into \"oauth_client\"";
        Error::other(DriverError::new(message).with_cause(cause))
    });
    // The database raises its own error at first.
    for (index, error) in std::iter::once(None).chain(wrapped.map(Some)).enumerate() {
        if let Some(error) = error {
            setup
                .watch
                .fail_once(AdapterAction::Create, "oauthClient", error);
        }
        let name = format!("Writer {index}");
        let refreshed = setup.document(document(&name), None).await.unwrap();
        assert!(!refreshed.created);
        assert_eq!(refreshed.client.name, Some(name));
    }
}

/// An error that is its own cause.
#[derive(Debug)]
struct Circular;

impl fmt::Display for Circular {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("circular")
    }
}

impl std::error::Error for Circular {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self)
    }
}

#[tokio::test]
async fn other_failures_are_not_retried() {
    let setup = Setup::new(options()).await;
    let name = "Duplicate key, unique key";
    setup.document(document(name), None).await.unwrap();
    let syntax = DriverError::new("syntax error at or near \"SELECT\"").with_code("42601");
    let params = format!("Failed query: insert into \"oauth_client\"\nparams: {ID},{name}");
    let terminated = DriverError::new("Connection terminated unexpectedly");
    for error in [
        Error::other(DriverError::new("Failed query").with_cause(syntax)),
        Error::other(Circular),
        // The message names the parameters.
        Error::other(DriverError::new(params).with_cause(terminated)),
        Error::msg("storage unavailable"),
    ] {
        setup.watch.clear();
        setup
            .watch
            .fail_once(AdapterAction::Create, "oauthClient", error.clone());
        let failure = setup.document(document("Late"), None).await.unwrap_err();
        assert_eq!(failure.to_string(), error.to_string());
        assert_eq!(setup.watch.transactions(), 1);
        assert_eq!(setup.watch.count(AdapterAction::FindOne, "oauthClient"), 0);
    }
    assert_eq!(setup.stored().await["name"], name);
}

#[tokio::test]
async fn never_takes_over_a_managed_client() {
    let setup = Setup::new(options()).await;
    let managed = setup.add_managed("Managed Client").await;
    setup.watch.fail_once(
        AdapterAction::Create,
        "oauthClient",
        Error::other(unique_error()),
    );
    let failure = setup
        .document(document("Discovered"), None)
        .await
        .unwrap_err();
    assert_eq!(failure.to_string(), unique_error().to_string());
    setup
        .document(document("Discovered"), Some(&managed))
        .await
        .unwrap_err();

    // Nor one that replaced a discovered client.
    let mut stale = managed;
    stale.client_discovery_id = Some(DISCOVERY.into());
    let failure = setup
        .document(document("Stale"), Some(&stale))
        .await
        .unwrap_err();
    assert_eq!(
        Failure::from(failure).description(),
        "client no longer exists"
    );

    let stored = setup.stored().await;
    assert_eq!(stored["clientDiscoveryId"], Value::Null);
    assert_eq!(stored["name"], "Managed Client");
    assert_eq!(
        stored["redirectUris"],
        json!(["https://managed.example.com/callback"])
    );
}

#[tokio::test]
async fn a_replaced_client_is_not_refreshed() {
    let setup = Setup::new(options()).await;
    let created = setup.document(document("Discovered"), None).await.unwrap();
    let client = WhereArgs::new("oauthClient", conditions(&[("clientId", ID)]));
    setup.server.db().await.delete(client).await.unwrap();
    setup.add_managed("Replacement").await;
    let refreshed = setup
        .document(document("Stale"), Some(&created.client))
        .await;
    let failure = Failure::from(refreshed.unwrap_err());
    assert_eq!(failure.description(), "client no longer exists");
    assert_eq!(setup.stored().await["name"], "Replacement");
}

/// A provider that also links these resources by default.
fn linking(configured: &[&str], defaults: &[&str]) -> Provider {
    let options = OAuthOptions {
        client_registration_default_resources: Some(strings(defaults)),
        ..with_resources(configured)
    };
    oauth_provider(options).unwrap().provider().clone()
}

#[tokio::test]
async fn a_link_another_request_stored_is_kept() {
    let wrapped = DriverError::new("Failed query: insert").with_cause(unique_error());
    for error in [unique_error(), wrapped] {
        let setup = Setup::new(with_resources(&[A])).await;
        let created = setup.document(document("Before"), None).await.unwrap();
        setup.watch.clear();
        let link = "oauthClientResource";
        setup
            .watch
            .fail_once(AdapterAction::Create, link, Error::other(error));
        let database = setup.watch.inner();
        setup.watch.after_rollback(async move {
            let data = better_auth_core::record! {
                "clientId" => ID,
                "resourceId" => A,
                "createdAt" => Utc::now(),
            };
            let link = better_auth_core::db::adapter::CreateArgs {
                model: link.into(),
                data,
                ..Default::default()
            };
            database.create(link).await.unwrap();
        });
        let provider = linking(&[A], &[A]);
        let refreshed = setup
            .document_with(
                &provider,
                DISCOVERY,
                document("After"),
                Some(&created.client),
            )
            .await
            .unwrap();
        assert_eq!(setup.watch.transactions(), 2);
        assert!(!refreshed.created);
        assert_eq!(refreshed.client.name.as_deref(), Some("After"));
        assert_eq!(setup.links(ID).await, [A]);
    }
}

#[tokio::test]
async fn a_unique_error_without_a_stored_row_is_not_retried() {
    let setup = Setup::new(with_resources(&[A])).await;
    let created = setup.document(document("Before"), None).await.unwrap();
    let error = Error::other(unique_error());
    for (action, model) in [
        (AdapterAction::Create, "oauthClientResource"),
        (AdapterAction::Update, "oauthClient"),
    ] {
        setup.watch.clear();
        setup.watch.fail_once(action, model, error.clone());
        let provider = linking(&[A], &[A]);
        let failure = setup
            .document_with(
                &provider,
                DISCOVERY,
                document("After"),
                Some(&created.client),
            )
            .await
            .unwrap_err();
        assert_eq!(failure.to_string(), error.to_string());
        assert_eq!(setup.watch.transactions(), 1);
        assert_eq!(setup.links(ID).await, [] as [&str; 0]);
    }

    // The transaction itself fails.
    setup.watch.clear();
    setup.watch.fail_transaction(error.clone());
    let failure = setup.document(document("After"), None).await.unwrap_err();
    assert_eq!(failure.to_string(), error.to_string());
    assert_eq!(setup.watch.transactions(), 1);
}

#[tokio::test]
async fn a_refresh_is_all_or_nothing() {
    let setup = Setup::new(OAuthOptions {
        client_registration_default_resources: Some(strings(&[A])),
        ..with_resources(&[A, B])
    })
    .await;
    let created = setup.document(document("Before"), None).await.unwrap();
    let message = "forced refresh-link failure";
    let link = "oauthClientResource";
    setup
        .watch
        .fail_once(AdapterAction::Create, link, Error::msg(message));
    let provider = linking(&[A, B], &[A, B]);
    let failure = setup
        .document_with(
            &provider,
            DISCOVERY,
            document("After"),
            Some(&created.client),
        )
        .await
        .unwrap_err();
    assert_eq!(failure.to_string(), message);
    assert_eq!(setup.stored().await["name"], "Before");
    assert_eq!(setup.links(ID).await, [A]);
}
