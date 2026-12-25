//! Ported from `auth/schema-check.test.ts`. Every test runs in full and in
//! minimal mode.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use better_auth::api::ApiInput;
use better_auth::{BetterAuth, BetterAuthBuilder, BetterAuthOptions};
use better_auth_adapters::MemoryDb;
use better_auth_core::db::adapter::DbAdapter;
use better_auth_core::db::schema_check::{SchemaCheck, register_schema_check};
use better_auth_core::db::schema_diff::{SchemaFinding, SchemaSource};
use better_auth_core::env::{LogLevel, LoggerOptions, RuntimeProbe};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{
    AuthResponse, BaseUrlConfig, Callback, DatabaseOption, DynamicBaseUrlConfig, PluginInit,
    RequestOutcome,
};
use futures::future::BoxFuture;
use serde_json::Value;
use tokio::sync::watch;

use crate::common::{Calls, Logs, TestPlugin, Watch, error_of, headers, options};

fn issuer_drift() -> Vec<SchemaFinding> {
    vec![SchemaFinding::UnexpectedRequiredColumn {
        table: "account".into(),
        column: "issuer".into(),
    }]
}

/// Looks for findings, given how often it did before.
type Find = Arc<dyn Fn(usize) -> BoxFuture<'static, Result<Vec<SchemaFinding>>> + Send + Sync>;

/// A lookup and how often it ran.
#[derive(Clone)]
struct Lookup {
    find: Find,
    count: Arc<AtomicUsize>,
}

impl Lookup {
    fn new<Fut>(find: impl Fn(usize) -> Fut + Send + Sync + 'static) -> Self
    where
        Fut: Future<Output = Result<Vec<SchemaFinding>>> + Send + 'static,
    {
        Self {
            find: Arc::new(move |call| Box::pin(find(call))),
            count: Arc::default(),
        }
    }

    fn finds(findings: fn() -> Vec<SchemaFinding>) -> Self {
        Self::new(move |_| async move { Ok(findings()) })
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    async fn started(&self) {
        while self.count() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn check(&self, probe: &RuntimeProbe<'_>) -> Arc<SchemaCheck> {
        let lookup = self.clone();
        let find = move || (lookup.find)(lookup.count.fetch_add(1, Ordering::SeqCst));
        SchemaCheck::with_runtime_probe(find, SchemaSource::Database, probe).shared()
    }
}

/// A lookup that waits until it is told to finish.
fn pending(
    done: &watch::Receiver<Option<Vec<SchemaFinding>>>,
) -> impl Future<Output = Vec<SchemaFinding>> + use<> {
    let mut done = done.clone();
    async move {
        done.wait_for(Option::is_some)
            .await
            .unwrap()
            .clone()
            .unwrap()
    }
}

fn checked_adapter(
    options: Arc<BetterAuthOptions>,
    lookup: &Lookup,
    probe: &RuntimeProbe<'_>,
) -> Result<Arc<dyn DbAdapter>> {
    let adapter: Arc<dyn DbAdapter> = MemoryDb::default().adapter(options)?;
    register_schema_check(&adapter, lookup.check(probe), true);
    Ok(adapter)
}

struct Test {
    auth: BetterAuth,
    logs: Logs,
}

impl Test {
    fn build(minimal: bool, logs: Logs, change: impl FnOnce(&mut BetterAuthOptions)) -> Self {
        let options = options(|options| {
            options.base_url = Some("https://auth.example.com".into());
            options.secret = Some("schema-validation-test-secret-at-least-32-characters".into());
            options.logger = Some(logs.logger());
            change(options);
        });
        let builder = BetterAuthBuilder::new(options);
        let builder = if minimal { builder.minimal() } else { builder };
        let auth = builder.build();
        Self { auth, logs }
    }

    fn new(minimal: bool, lookup: &Lookup) -> Self {
        Self::with(minimal, lookup, |_| {})
    }

    fn with(minimal: bool, lookup: &Lookup, change: impl FnOnce(&mut BetterAuthOptions)) -> Self {
        Self::on(minimal, lookup, RuntimeProbe::default(), change)
    }

    fn on(
        minimal: bool,
        lookup: &Lookup,
        probe: RuntimeProbe<'static>,
        change: impl FnOnce(&mut BetterAuthOptions),
    ) -> Self {
        let lookup = lookup.clone();
        Self::build(minimal, Logs::new(), move |options| {
            options.database = Some(DatabaseOption::Factory(Callback(Arc::new(
                move |options| checked_adapter(options, &lookup, &probe),
            ))));
            change(options);
        })
    }

    async fn session(&self) -> Result<Value> {
        // Without any headers the call would fail.
        let input = ApiInput::new().headers(headers([("accept", "application/json")]));
        let output = self.auth.api().call("getSession", input).await?;
        Ok(output.json().clone())
    }

    async fn request(&self) -> Result<(u16, Value)> {
        let request = http::Request::get("https://auth.example.com/api/auth/get-session");
        let request = request.body(Default::default()).unwrap();
        let response = self.auth.try_handler(request).await?;
        let body = serde_json::from_slice(response.body()).unwrap();
        Ok((response.status().as_u16(), body))
    }
}

#[track_caller]
fn assert_mismatch(error: Error) {
    assert!(matches!(error, Error::SchemaMismatch(_)), "{error}");
}

/// Runs a test in both modes.
macro_rules! in_both_modes {
    ($($(#[$doc:meta])* async fn $name:ident($minimal:ident: bool) $body:block)*) => {
        $($(#[$doc])* async fn $name($minimal: bool) $body)*
        mod full {
            $(#[tokio::test] async fn $name() { super::$name(false).await })*
        }
        mod minimal {
            $(#[tokio::test] async fn $name() { super::$name(true).await })*
        }
    };
}

async fn reports_skipped_validation(
    minimal: bool,
    validate_schema: Option<bool>,
    disabled: bool,
    level: Option<LogLevel>,
) {
    let logs = Logs::new();
    let test = Test::build(minimal, logs.clone(), |options| {
        // An adapter that does not register a check.
        let mut watch = Watch::default();
        watch.id = Some("custom");
        options.database = Some(watch.memory());
        options.advanced.database.validate_schema = validate_schema;
        options.logger = Some(logs.logger_with(LoggerOptions {
            level: Some(LogLevel::Debug),
            disabled,
            ..Default::default()
        }));
    });
    test.auth.context().await.unwrap();
    let logged: Vec<_> = logs
        .all()
        .into_iter()
        .map(|it| (it.level, it.message))
        .collect();
    let message = "Schema validation is not available for adapter \"custom\". Skipping schema validation. Database operations will proceed normally.";
    let expected: Vec<_> = level
        .map(|level| (level, message.to_owned()))
        .into_iter()
        .collect();
    assert_eq!(logged, expected);

    assert_eq!(test.request().await.unwrap().0, 200);
    assert_eq!(test.session().await.unwrap(), Value::Null);
    assert_eq!(logs.len(), expected.len());
}

/// See <https://github.com/better-auth/better-auth/issues/11651>.
async fn validates_on_cloudflare_workers(minimal: bool, findings: fn() -> Vec<SchemaFinding>) {
    let (finish, done) = watch::channel(None);
    let lookup = Lookup::new(move |call| {
        let pending = pending(&done);
        async move { Ok(if call == 0 { pending.await } else { findings() }) }
    });
    let probe = RuntimeProbe {
        user_agent: Some("Cloudflare-Workers"),
        ..Default::default()
    };
    let test = Arc::new(Test::on(minimal, &lookup, probe, |_| {}));
    let stalled = tokio::spawn({
        let test = test.clone();
        async move { test.session().await }
    });
    lookup.started().await;

    let mismatched = !findings().is_empty();
    let assert_session = |result: Result<Value>| {
        if mismatched {
            assert_mismatch(error_of(result));
        } else {
            assert_eq!(result.unwrap(), Value::Null);
        }
    };
    let (session, request) = tokio::join!(test.session(), test.request());
    assert_session(session);
    assert_session(request.map(|(status, body)| {
        assert_eq!(status, 200);
        body
    }));
    let count = lookup.count();
    assert!(count > 1);
    finish.send_replace(Some(vec![]));
    // The stale lookup follows the newer result.
    assert_session(stalled.await.unwrap());
    assert_session(test.session().await);
    assert_eq!(lookup.count(), count);
}

in_both_modes! {
    async fn warns_about_skipped_validation_that_was_asked_for(minimal: bool) {
        reports_skipped_validation(minimal, Some(true), false, Some(LogLevel::Warn)).await;
    }

    async fn reports_skipped_validation_when_debugging(minimal: bool) {
        reports_skipped_validation(minimal, None, false, Some(LogLevel::Debug)).await;
    }

    async fn does_not_report_disabled_validation(minimal: bool) {
        reports_skipped_validation(minimal, Some(false), false, None).await;
    }

    async fn does_not_report_skipped_validation_with_a_disabled_logger(minimal: bool) {
        reports_skipped_validation(minimal, Some(true), true, None).await;
    }

    /// See <https://github.com/better-auth/better-auth/issues/12400>.
    async fn validates_on_first_use_and_reports_a_mismatch_by_throwing(minimal: bool) {
        let lookup = Lookup::finds(issuer_drift);
        let logs = Logs::new();
        let test = Test::with(minimal, &lookup, |options| {
            options.advanced.database.validate_schema = Some(true);
            options.logger = Some(logs.logger_at(Some(LogLevel::Debug)));
        });
        test.auth.context().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(lookup.count(), 0);

        assert_mismatch(error_of(test.session().await));
        assert_eq!(lookup.count(), 1);
        assert!(logs.is_empty(), "{:?}", logs.all());
    }

    async fn shares_one_verdict_with_concurrent_requests(minimal: bool) {
        let (finish, done) = watch::channel(None);
        let lookup = Lookup::new(move |_| {
            let pending = pending(&done);
            async move { Ok(pending.await) }
        });
        let test = Test::new(minimal, &lookup);
        let (session, request, ()) = tokio::join!(test.session(), test.request(), async {
            lookup.started().await;
            finish.send_replace(Some(issuer_drift()));
        });
        assert_mismatch(error_of(session));
        assert_mismatch(error_of(request));
        assert_mismatch(error_of(test.session().await));
        assert_eq!(lookup.count(), 1);
    }

    async fn validates_requests_on_cloudflare_workers_when_clean(minimal: bool) {
        validates_on_cloudflare_workers(minimal, Vec::new).await;
    }

    async fn validates_requests_on_cloudflare_workers_with_a_mismatch(minimal: bool) {
        validates_on_cloudflare_workers(minimal, issuer_drift).await;
    }

    async fn validates_before_a_plugin_can_handle_an_http_request(minimal: bool) {
        let handled = Calls::new();
        let calls = handled.clone();
        let plugin = TestPlugin::new("request-handler").on_request(move |_| {
            calls.push(());
            let response = AuthResponse::new("handled by plugin".into());
            async { Ok(RequestOutcome::Respond(response)) }
        });
        let test = Test::with(minimal, &Lookup::finds(issuer_drift), |options| {
            options.plugins = vec![plugin.build()];
        });
        assert_mismatch(error_of(test.request().await));
        assert!(handled.is_empty());
    }

    async fn retries_connectivity_failures_on_the_next_request(minimal: bool) {
        let lookup = Lookup::new(|call| async move {
            if call == 0 {
                return Err(Error::msg("connect ECONNREFUSED"));
            }
            Ok(vec![])
        });
        let test = Test::new(minimal, &lookup);
        let error = error_of(test.session().await);
        assert_eq!(error.to_string(), "connect ECONNREFUSED");
        assert!(test.logs.is_empty(), "{:?}", test.logs.all());
        assert_eq!(test.session().await.unwrap(), Value::Null);
        assert_eq!(test.session().await.unwrap(), Value::Null);
        assert_eq!(lookup.count(), 2);
    }

    async fn leaves_configuration_accessible_for_migration_tooling_after_a_mismatch(minimal: bool) {
        let test = Test::new(minimal, &Lookup::finds(issuer_drift));
        let error = error_of(test.session().await);
        assert!(error.to_string().contains("1.7.0 through 1.7.2"), "{error}");
        let context = test.auth.context().await.unwrap();
        assert_eq!(context.adapter.id(), "memory");
        assert!(matches!(
            test.auth.options().database,
            Some(DatabaseOption::Factory(_))
        ));
    }

    async fn preserves_context_initialization_failures(minimal: bool) {
        let lookup = Lookup::finds(Vec::new);
        let test = Test::with(minimal, &lookup, |options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig::default()));
        });
        let error = error_of(test.auth.context().await);
        let message = "baseURL.allowedHosts cannot be empty";
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(lookup.count(), 0);
    }

    async fn does_not_report_a_plugin_initialization_failure_as_a_schema_error(minimal: bool) {
        let lookup = Lookup::finds(Vec::new);
        let plugin = TestPlugin::new("failing-init")
            .init(|_| Err(Error::msg("plugin initialization failed")));
        let test = Test::with(minimal, &lookup, |options| {
            options.plugins = vec![plugin.build()];
        });
        let error = error_of(test.auth.context().await);
        assert_eq!(error.to_string(), "plugin initialization failed");
        let error = error_of(test.session().await);
        assert_eq!(error.to_string(), "plugin initialization failed");
        assert_eq!(lookup.count(), 0);
        assert!(test.logs.is_empty(), "{:?}", test.logs.all());
    }

    async fn checks_the_adapter_selected_during_plugin_initialization(minimal: bool) {
        let initial = Lookup::finds(Vec::new);
        let plugin = TestPlugin::new("context-adapter").init(|context| {
            let lookup = Lookup::finds(issuer_drift);
            let adapter = checked_adapter(context.options.clone(), &lookup, &RuntimeProbe::default())?;
            Ok(PluginInit {
                context: Some(Box::new(move |context| context.adapter = adapter)),
                ..Default::default()
            })
        });
        let test = Test::with(minimal, &initial, |options| {
            options.plugins = vec![plugin.build()];
        });
        assert_mismatch(error_of(test.session().await));
        assert_eq!(initial.count(), 0);
    }
}
