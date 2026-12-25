//! `resource-startup.test.ts`

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use better_auth::api::ApiInput;
use better_auth_core::db::adapter::{AdapterAction, CreateArgs, DbAdapter, FindManyArgs};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback, DatabaseOption};
use better_auth_oauth_provider::types::{
    OAuthOptions, OAuthResourceInput, ResourceSeedMode, ResourceSeedScope,
};
use futures::future::BoxFuture;
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::common::storage::Watch;
use super::common::*;

const SCOPES: [ResourceSeedScope; 2] = [ResourceSeedScope::Adapter, ResourceSeedScope::Process];

/// A resource of one test, since the process remembers what it stored.
fn unique(name: &str) -> String {
    format!(
        "https://{name}-{}.example.com/mcp",
        random(8).to_lowercase().replace(['_', '-'], "x")
    )
}

fn provider_options(resources: Vec<OAuthResourceInput>) -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        client_registration_default_resources: Some(vec![resources[0].identifier.clone()]),
        resources,
        ..options()
    }
}

struct Boot {
    server: Server,
    watch: Watch,
    logs: Logs,
}

impl Boot {
    async fn new(options: OAuthOptions, watch: Watch) -> Self {
        let mut auth_options = BetterAuthOptions {
            plugins: plugins(options),
            ..Default::default()
        };
        let database = watch.sqlite(&auth_options).await;
        auth_options.database = Some(database);
        Self::with(auth_options, watch).await
    }

    async fn with(mut options: BetterAuthOptions, watch: Watch) -> Self {
        let logs = Logs::default();
        options.logger = logs.logger();
        let server = Server::without_user(options).await;
        server.auth.context().await.expect("the server starts");
        Self {
            server,
            watch,
            logs,
        }
    }

    async fn register(&self) -> Result<Value, Failure> {
        let body = json!({ "redirect_uris": ["https://app.example.com/callback"] });
        let input = ApiInput::new().body(body);
        self.server.api("registerOAuthClient", input).await
    }

    async fn assert_registers(&self, resource: &str) {
        let client = self.register().await.unwrap();
        assert_eq!(client["resources"], json!([resource]));
    }

    async fn rows(&self) -> Vec<Value> {
        let query = FindManyArgs::new("oauthResource", []);
        let rows = self.watch.inner().find_many(query).await.unwrap();
        let rows = rows.into_iter();
        rows.map(|row| serde_json::to_value(row).unwrap()).collect()
    }

    async fn identifiers(&self) -> Vec<String> {
        let rows = self.rows().await;
        let mut identifiers: Vec<_> = rows
            .iter()
            .map(|row| text(row, "identifier").into())
            .collect();
        identifiers.sort();
        identifiers
    }

    async fn rename(&self, identifier: &str, name: &str) {
        let update = better_auth_core::db::adapter::UpdateArgs::new(
            "oauthResource",
            conditions(&[("identifier", identifier)]),
            record! { "name" => name },
        );
        self.watch.inner().update(update).await.unwrap();
    }
}

fn is_resource(model: &str) -> bool {
    model == "oauthResource"
}

fn failing() -> Watch {
    let watch = Watch::default();
    watch.fail(|_, model| is_resource(model));
    watch
}

/// Blocks the next lookup of a resource until it is released.
fn block_lookup(watch: &Watch) -> (Arc<Notify>, Arc<Notify>) {
    let (blocked, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let is_done = AtomicBool::new(false);
    let signals = (blocked.clone(), release.clone());
    watch.before(move |action, model| {
        let blocks = action == AdapterAction::FindOne
            && is_resource(&model)
            && !is_done.swap(true, Ordering::SeqCst);
        let (blocked, release) = signals.clone();
        Box::pin(async move {
            if blocks {
                blocked.notify_one();
                release.notified().await;
            }
            Ok(())
        })
    });
    (blocked, release)
}

/// Another instance stores the row just before this one tries to.
fn overtaken(resource: String) -> Watch {
    let watch = Watch::default();
    let (inner, is_done) = (watch.clone(), Arc::new(AtomicBool::new(false)));
    watch.before(move |action, model| {
        let is_create = action == AdapterAction::Create && is_resource(&model);
        if !is_create || is_done.swap(true, Ordering::SeqCst) {
            return Box::pin(async { Ok(()) }) as BoxFuture<'static, Result<()>>;
        }
        let (inner, resource) = (inner.inner(), resource.clone());
        Box::pin(async move {
            let row = record! {
                "identifier" => resource.as_str(),
                "name" => resource.as_str(),
                "disabled" => false,
            };
            inner.create(CreateArgs::new("oauthResource", row)).await?;
            Err(Error::msg("duplicate key value"))
        })
    });
    watch
}

#[tokio::test]
async fn starts_without_storage_and_seeds_once_it_recovers() {
    for scope in SCOPES {
        let resource = unique("recovers");
        let options = OAuthOptions {
            resource_seed_scope: scope,
            ..provider_options(vec![resource.as_str().into()])
        };
        let boot = Boot::new(options, failing()).await;
        let body = json!({ "email": "a@test.com", "password": "password123", "name": "A" });
        let signed_up = assert_ok(&boot.server.post("/sign-up/email", body).await);
        assert_eq!(signed_up["user"]["email"], "a@test.com");
        let errors = boot.logs.errors();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0]
                .0
                .contains("could not seed `resources` at startup")
        );
        assert_eq!(errors[0].1, "fetch failed");

        let failure = boot.register().await.unwrap_err();
        assert_eq!(failure.body["message"], "fetch failed");
        boot.watch.recover();
        boot.assert_registers(&resource).await;
        assert_eq!(boot.rows().await.len(), 1);
    }
}

#[tokio::test]
async fn accepts_a_row_another_instance_stored() {
    let resource = unique("overtaken");
    let options = provider_options(vec![resource.as_str().into()]);
    let boot = Boot::new(options, overtaken(resource.clone())).await;
    assert!(boot.logs.errors().is_empty());
    assert_eq!(boot.rows().await.len(), 1);
    boot.assert_registers(&resource).await;
}

#[tokio::test]
async fn merges_into_a_row_another_instance_stored() {
    let resource = unique("merged");
    let input = OAuthResourceInput {
        access_token_ttl: Some(300),
        ..resource.as_str().into()
    };
    let options = OAuthOptions {
        resource_seed_mode: ResourceSeedMode::Merge,
        ..provider_options(vec![input])
    };
    let boot = Boot::new(options, overtaken(resource.clone())).await;
    let rows = boot.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["identifier"], resource);
    assert_eq!(rows[0]["accessTokenTtl"], 300);
}

#[tokio::test]
async fn does_not_wait_for_the_seed_of_another_request() {
    for scope in SCOPES {
        let resource = unique("pending");
        let input = OAuthResourceInput {
            name: Some("From config".into()),
            ..resource.as_str().into()
        };
        let options = OAuthOptions {
            resource_seed_scope: scope,
            resource_seed_mode: ResourceSeedMode::Merge,
            ..provider_options(vec![input])
        };
        let boot = Boot::new(options, failing()).await;
        let (blocked, release) = block_lookup(&boot.watch);
        let second = async {
            blocked.notified().await;
            boot.assert_registers(&resource).await;
            // The seed that still runs must not undo this.
            boot.rename(&resource, "Edited by admin").await;
            release.notify_one();
        };
        tokio::join!(boot.assert_registers(&resource), second);
        let rows = boot.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], "Edited by admin");
    }
}

#[tokio::test]
async fn reports_why_a_row_could_not_be_stored() {
    let watch = Watch::default();
    let creates = Arc::new(AtomicUsize::new(0));
    watch.before(move |action, model| {
        let failure = match action {
            _ if !is_resource(&model) => None,
            AdapterAction::Create => {
                creates.fetch_add(1, Ordering::SeqCst);
                Some("value too long for column")
            }
            _ if creates.load(Ordering::SeqCst) > 0 => Some("connection lost"),
            _ => None,
        };
        Box::pin(async move { failure.map_or(Ok(()), |message| Err(Error::msg(message))) })
    });
    let options = provider_options(vec![unique("too-long").as_str().into()]);
    let errors = Boot::new(options, watch).await.logs.errors();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].1, "value too long for column");
}

/// The options of instances that share a database.
async fn shared(watch: &Watch, share_adapter: bool) -> DatabaseOption {
    let schema = BetterAuthOptions {
        plugins: plugins(options()),
        ..Default::default()
    };
    let database = watch.sqlite(&schema).await;
    let DatabaseOption::Factory(create) = database else {
        panic!("the database is created on demand");
    };
    let adapter: Arc<std::sync::OnceLock<Arc<dyn DbAdapter>>> = Arc::default();
    DatabaseOption::Factory(Callback(Arc::new(move |options| {
        if !share_adapter {
            return create(options);
        }
        if let Some(adapter) = adapter.get() {
            return Ok(adapter.clone());
        }
        let created = create(options)?;
        Ok(adapter.get_or_init(|| created).clone())
    })))
}

async fn boot_shared(database: &DatabaseOption, watch: &Watch, options: OAuthOptions) -> Boot {
    let options = BetterAuthOptions {
        plugins: plugins(options),
        database: Some(database.clone()),
        ..Default::default()
    };
    Boot::with(options, watch.clone()).await
}

#[tokio::test]
async fn seeds_the_resources_of_each_instance_that_shares_an_adapter() {
    let watch = Watch::default();
    let database = shared(&watch, true).await;
    let mut expected = vec![unique("first"), unique("second")];
    let mut last = None;
    for resource in &expected {
        let options = provider_options(vec![resource.as_str().into()]);
        last = Some(boot_shared(&database, &watch, options).await);
    }
    expected.sort();
    assert_eq!(last.unwrap().identifiers().await, expected);
}

fn once_per_process(resources: Vec<OAuthResourceInput>) -> OAuthOptions {
    OAuthOptions {
        resource_seed_scope: ResourceSeedScope::Process,
        ..provider_options(resources)
    }
}

#[tokio::test]
async fn seeds_each_configuration_once_per_process() {
    let watch = Watch::default();
    let database = shared(&watch, false).await;
    let (first, other) = (unique("a-first"), unique("b-other"));
    let boot = async |resource: &str| {
        let options = once_per_process(vec![resource.into()]);
        boot_shared(&database, &watch, options).await
    };
    let reads = || watch.count(AdapterAction::FindOne, "oauthResource");
    boot(&first).await;
    assert_eq!(reads(), 1);
    let second = boot(&first).await;
    assert_eq!(reads(), 1);
    boot(&other).await;
    assert_eq!(reads(), 2);
    assert_eq!(second.identifiers().await, [first.clone(), other]);
    watch.clear();
    second.assert_registers(&first).await;
    assert_eq!(reads(), 1);
}

#[tokio::test]
async fn retries_only_the_resources_that_failed() {
    let (first, second) = (unique("a-stored"), unique("b-failed"));
    let named = |identifier: &str, name: &str| OAuthResourceInput {
        name: Some(name.into()),
        ..identifier.into()
    };
    let watch = Watch::default();
    let creates = Arc::new(AtomicUsize::new(0));
    watch.fail(move |action, model| {
        let is_create = action == AdapterAction::Create && is_resource(model);
        is_create && creates.fetch_add(1, Ordering::SeqCst) == 1
    });
    let options = OAuthOptions {
        resource_seed_mode: ResourceSeedMode::Merge,
        ..once_per_process(vec![
            named(&first, "From config"),
            named(&second, "Second from config"),
        ])
    };
    let boot = Boot::new(options, watch).await;
    assert_eq!(boot.identifiers().await, std::slice::from_ref(&first));
    boot.rename(&first, "Edited by admin").await;
    boot.watch.clear();
    boot.register().await.unwrap();
    assert_eq!(boot.watch.count(AdapterAction::FindOne, "oauthResource"), 2);
    let rows = boot.rows().await;
    let names: Vec<_> = rows.iter().map(|row| text(row, "name")).collect();
    assert_eq!(names, ["Edited by admin", "Second from config"]);
}

#[tokio::test]
async fn seeds_a_resource_another_instance_skipped() {
    let watch = Watch::default();
    let database = shared(&watch, false).await;
    let resource = unique("skipped");
    let refusing = OAuthOptions {
        identifier_validator: Some(AsyncCallback::from_async(|_| async { Ok(false) })),
        ..once_per_process(vec![resource.as_str().into()])
    };
    let skipped = boot_shared(&database, &watch, refusing).await;
    assert!(skipped.identifiers().await.is_empty());
    let options = once_per_process(vec![resource.as_str().into()]);
    let seeded = boot_shared(&database, &watch, options).await;
    assert_eq!(seeded.identifiers().await, [resource]);
}

#[derive(Debug)]
struct QueryFailed(&'static str, Option<Box<QueryFailed>>);

impl fmt::Display for QueryFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for QueryFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.1.as_deref().map(|cause| cause as _)
    }
}

#[tokio::test]
async fn waits_quietly_for_a_missing_table() {
    const FAILED: &str = "Failed query: select \"id\" from \"oauth_resource\" ...";
    for (message, cause) in [
        (
            "[# Drizzle Adapter]: The model \"oauthResource\" was not found in the schema object. Please pass the schema directly to the adapter options.",
            None,
        ),
        (FAILED, Some("relation \"oauth_resource\" does not exist")),
        (
            "Model oauthResource does not exist in the database. If you haven't generated the Prisma client, you need to run 'npx prisma generate'",
            None,
        ),
        ("no such table: oauthResource", None),
    ] {
        let watch = Watch::default();
        watch.before(move |_, model| {
            Box::pin(async move {
                if !is_resource(&model) {
                    return Ok(());
                }
                let cause = cause.map(|cause| Box::new(QueryFailed(cause, None)));
                Err(Error::other(QueryFailed(message, cause)))
            })
        });
        let resource = unique("table");
        let options = provider_options(vec![resource.as_str().into()]);
        let boot = Boot::new(options, watch).await;
        assert!(boot.logs.errors().is_empty());
        let failure = boot.register().await.unwrap_err();
        assert_eq!(failure.body["message"], message);
        boot.watch.recover();
        boot.assert_registers(&resource).await;
        assert_eq!(boot.rows().await.len(), 1);
    }
}
