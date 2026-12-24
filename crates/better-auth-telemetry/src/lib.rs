//! Anonymous telemetry client and project/runtime detection for Better Auth.
//!
//! Ported from `packages/telemetry/src/index.ts`.

pub mod detectors;
pub mod node;
pub mod project_id;
pub mod types;
pub mod utils;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use better_auth_core::env::{Env, LogArg, logger};
use better_auth_core::types::{
    AsyncCallback, BaseUrlConfig, BetterAuthOptions, TelemetryEvent as CoreTelemetryEvent,
};
use serde_json::json;

pub use detectors::{
    DATABASES, FRAMEWORKS, SystemInfo, detect_auth_config, detect_database, detect_database_in,
    detect_environment, detect_environment_with_env, detect_framework, detect_framework_in,
    detect_package_manager, detect_package_manager_with_env, detect_runtime,
    detect_runtime_with_probe, detect_system_info, detect_system_info_with_env,
    get_telemetry_auth_config, get_vendor, get_vendor_with_probe, is_ci, is_ci_with_env,
};
pub use project_id::{
    compute_project_id, get_project_id, get_project_id_in, is_valid_anonymous_id,
    sanitize_anonymous_id, sanitize_base_url_for_hash, try_compute_project_id, try_get_project_id,
    try_get_project_id_in,
};
pub use types::{
    DetectionInfo, DetectorOverrides, ProjectIdResolver, REDACTED_VALUE, TelemetryContext,
    TelemetryError, TelemetryEvent, TelemetryOptions, TrackCallback, contains_credential_url,
    is_sensitive_key, sanitize_payload, sanitize_telemetry_event,
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const INIT_PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

fn extract_static_base_url(options: &BetterAuthOptions) -> Option<String> {
    match &options.base_url {
        Some(BaseUrlConfig::Static(url)) if !url.is_empty() => Some(url.clone()),
        _ => None,
    }
}

/// Evaluates whether telemetry is enabled given `options`, `context`, and `env`.
///
/// Opt-out rules:
/// - Explicit `options.telemetry.enabled == Some(false)` ALWAYS disables
///   telemetry immediately, even when `BETTER_AUTH_TELEMETRY=1` is set.
/// - `DO_NOT_TRACK` set to a truthy value (`1`, `true`, etc.) always disables telemetry.
/// - `BETTER_AUTH_TELEMETRY` explicitly set to `"0"` or `"false"` disables telemetry.
/// - Otherwise enabled when `(BETTER_AUTH_TELEMETRY truthy || options.telemetry.enabled == Some(true))`
///   and `(skip_test_check || !env.is_test())`.
pub fn is_telemetry_enabled(
    options: &BetterAuthOptions,
    context: &TelemetryContext,
    env: &Env,
) -> bool {
    if options.telemetry.enabled == Some(false) {
        return false;
    }

    if env.get_bool("DO_NOT_TRACK", false) {
        return false;
    }

    if let Some(raw) = env.get("BETTER_AUTH_TELEMETRY")
        && !raw.is_empty()
        && (raw == "0" || raw.eq_ignore_ascii_case("false"))
    {
        return false;
    }

    let option_enabled = options.telemetry.enabled == Some(true);
    let env_enabled = env.get_bool("BETTER_AUTH_TELEMETRY", false);

    (env_enabled || option_enabled) && (context.skip_test_check || !env.is_test())
}

/// Resolves the telemetry endpoint from explicit context override, `env`, or
/// compile-time `BETTER_AUTH_TELEMETRY_ENDPOINT`.
pub(crate) fn resolve_endpoint(context: &TelemetryContext, env: &Env) -> Option<String> {
    context
        .endpoint
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.get("BETTER_AUTH_TELEMETRY_ENDPOINT")
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            option_env!("BETTER_AUTH_TELEMETRY_ENDPOINT")
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
}

/// Telemetry client returned by [`create_telemetry`] and
/// [`create_telemetry_with_options`].
#[derive(Clone)]
pub struct TelemetryClient {
    inner: Arc<TelemetryClientInner>,
}

struct TelemetryClientInner {
    enabled: bool,
    debug: bool,
    endpoint: Option<String>,
    custom_track: Option<TrackCallback>,
    base_url: Option<String>,
    anonymous_id: Mutex<Option<String>>,
    project_id_resolver: Option<ProjectIdResolver>,
    http_client: Option<reqwest::Client>,
}

impl std::fmt::Debug for TelemetryClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_endpoint = self.inner.endpoint.as_ref().map(|_| REDACTED_VALUE);
        f.debug_struct("TelemetryClient")
            .field("enabled", &self.inner.enabled)
            .field("debug", &self.inner.debug)
            .field("endpoint", &redacted_endpoint)
            .field("has_custom_track", &self.inner.custom_track.is_some())
            .finish()
    }
}

impl TelemetryClient {
    fn noop() -> Self {
        Self {
            inner: Arc::new(TelemetryClientInner {
                enabled: false,
                debug: false,
                endpoint: None,
                custom_track: None,
                base_url: None,
                anonymous_id: Mutex::new(None),
                project_id_resolver: None,
                http_client: None,
            }),
        }
    }

    /// Whether this client is actively enabled and will publish events.
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    /// Whether debug logging mode is active (logs events instead of HTTP POST).
    pub fn is_debug(&self) -> bool {
        self.inner.debug
    }

    /// The resolved telemetry endpoint URL, if any.
    pub fn endpoint(&self) -> Option<&str> {
        self.inner.endpoint.as_deref()
    }

    /// Returns the cached anonymous project ID, if already generated.
    pub fn anonymous_id(&self) -> Option<String> {
        self.inner
            .anonymous_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn resolve_anonymous_id(&self) -> Result<String, TelemetryError> {
        if let Some(id) = self.anonymous_id() {
            return Ok(id);
        }

        let raw = match &self.inner.project_id_resolver {
            Some(resolver) => resolver.call(self.inner.base_url.clone()).await?,
            None => try_get_project_id(self.inner.base_url.as_deref()).await?,
        };

        if raw.trim().is_empty() {
            return Err(TelemetryError::ProjectId("empty_id".to_owned()));
        }

        let sanitized = sanitize_anonymous_id(&raw);

        let mut guard = self
            .inner
            .anonymous_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let id = guard.get_or_insert(sanitized).clone();
        Ok(id)
    }

    async fn dispatch(&self, event: TelemetryEvent) {
        // Single validation and redaction boundary BEFORE every sink
        // (custom callbacks, debug logging, and HTTP transport).
        let event = sanitize_telemetry_event(event);

        if let Some(custom_track) = &self.inner.custom_track {
            if let Err(err) = custom_track.call(event).await {
                logger().error(
                    "telemetry customTrack failed",
                    &[LogArg::from(err.category())],
                );
            }
            return;
        }

        let Some(endpoint) = &self.inner.endpoint else {
            return;
        };

        if self.inner.debug {
            let pretty = serde_json::to_string_pretty(&event).unwrap_or_default();
            tracing::info!(target: "better_auth_telemetry", "telemetry event\n{pretty}");
            logger().info("telemetry event", &[LogArg::from(pretty)]);
            return;
        }

        let Some(client) = &self.inner.http_client else {
            return;
        };

        match client.post(endpoint).json(&event).send().await {
            Ok(response) => {
                if !response.status().is_success() {
                    logger().error(
                        "telemetry HTTP publish returned non-success status",
                        &[LogArg::from(response.status().as_u16().to_string())],
                    );
                }
            }
            Err(err) => {
                let sanitized_err = err.without_url();
                logger().error(
                    "telemetry HTTP publish failed",
                    &[LogArg::from(sanitized_err.to_string())],
                );
            }
        }
    }

    /// Publishes a telemetry event safely without propagating transport or
    /// callback errors.
    ///
    /// Lazily resolves `anonymous_id` if initial generation failed (e.g.
    /// restricted global scopes in edge runtimes).
    pub async fn publish(&self, event: TelemetryEvent) {
        if !self.inner.enabled {
            return;
        }

        let anonymous_id = match self.resolve_anonymous_id().await {
            Ok(id) => id,
            Err(err) => {
                logger().error(
                    "telemetry project id generation failed",
                    &[LogArg::from(err.category())],
                );
                return;
            }
        };

        self.dispatch(TelemetryEvent {
            event_type: event.event_type,
            payload: event.payload,
            anonymous_id: Some(anonymous_id),
        })
        .await;
    }

    /// Schedules [`publish`](Self::publish) in the background on the current
    /// Tokio runtime without awaiting network I/O.
    ///
    /// Never panics if invoked outside a Tokio runtime.
    pub fn publish_background(&self, event: TelemetryEvent) {
        if !self.inner.enabled {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            logger().error(
                "telemetry background publish skipped",
                &[LogArg::from("no_tokio_runtime")],
            );
            return;
        };
        let client = self.clone();
        handle.spawn(async move {
            let _ = tokio::time::timeout(INIT_PUBLISH_TIMEOUT, client.publish(event)).await;
        });
    }

    /// Adapts this client into the callback type expected by
    /// `better_auth_core::types::AuthContext::publish_telemetry`.
    pub fn into_core_callback(&self) -> AsyncCallback<CoreTelemetryEvent> {
        let client = self.clone();
        AsyncCallback::from_async(move |event: CoreTelemetryEvent| {
            let client = client.clone();
            async move {
                client.publish(event.into()).await;
                Ok(())
            }
        })
    }
}

/// Creates a [`TelemetryClient`] from [`BetterAuthOptions`] and an optional
/// [`TelemetryContext`].
///
/// Mirrors `createTelemetry(options, context)` in
/// `packages/telemetry/src/index.ts`.
///
/// Initialization event publication is spawned asynchronously with a bounded
/// timeout when a Tokio runtime is active so startup never stalls on a slow
/// endpoint or hung callback.
pub async fn create_telemetry(
    options: &BetterAuthOptions,
    context: Option<TelemetryContext>,
) -> TelemetryClient {
    let context = context.unwrap_or_default();
    let env = context.env.clone().unwrap_or_else(Env::process);

    let debug_enabled = options.telemetry.debug.unwrap_or(false)
        || env.get_bool("BETTER_AUTH_TELEMETRY_DEBUG", false);

    let endpoint = resolve_endpoint(&context, &env);

    // Return noop if no endpoint and no custom track function
    if endpoint.is_none() && context.custom_track.is_none() {
        return TelemetryClient::noop();
    }

    let enabled = is_telemetry_enabled(options, &context, &env);
    let base_url = extract_static_base_url(options);

    let http_client = if endpoint.is_some() && context.custom_track.is_none() && !debug_enabled {
        reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()
    } else {
        None
    };

    let client = TelemetryClient {
        inner: Arc::new(TelemetryClientInner {
            enabled,
            debug: debug_enabled,
            endpoint,
            custom_track: context.custom_track.clone(),
            base_url,
            anonymous_id: Mutex::new(None),
            project_id_resolver: context.detectors.project_id_resolver.clone(),
            http_client,
        }),
    };

    if enabled {
        let config = get_telemetry_auth_config(options, Some(&context)).await;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let init_client = client.clone();
            let init_context = context;
            let init_env = env;
            handle.spawn(async move {
                let _ = tokio::time::timeout(INIT_PUBLISH_TIMEOUT, async move {
                    // Workers forbid random values outside a request, so
                    // `publish` retries if initial project ID generation fails.
                    let Ok(anonymous_id) = init_client.resolve_anonymous_id().await else {
                        return;
                    };

                    let runtime = init_context
                        .detectors
                        .runtime
                        .clone()
                        .unwrap_or_else(detect_runtime);
                    let database = match &init_context.detectors.database {
                        Some(override_db) => override_db.clone(),
                        None => detect_database().await,
                    };
                    let framework = match &init_context.detectors.framework {
                        Some(override_fw) => override_fw.clone(),
                        None => detect_framework().await,
                    };
                    let environment = init_context
                        .detectors
                        .environment
                        .clone()
                        .unwrap_or_else(|| detect_environment_with_env(&init_env).to_owned());
                    let system_info = match &init_context.detectors.system_info {
                        Some(override_sys) => override_sys.clone(),
                        None => serde_json::to_value(detect_system_info_with_env(&init_env))
                            .unwrap_or_default(),
                    };
                    let package_manager = match &init_context.detectors.package_manager {
                        Some(override_pm) => override_pm.clone(),
                        None => detect_package_manager_with_env(&init_env),
                    };

                    let payload = json!({
                        "config": config,
                        "runtime": runtime,
                        "database": database,
                        "framework": framework,
                        "environment": environment,
                        "systemInfo": system_info,
                        "packageManager": package_manager,
                    });

                    init_client
                        .dispatch(TelemetryEvent {
                            event_type: "init".to_owned(),
                            payload,
                            anonymous_id: Some(anonymous_id),
                        })
                        .await;
                })
                .await;
            });
        } else {
            logger().error(
                "telemetry init publish skipped",
                &[LogArg::from("no_tokio_runtime")],
            );
        }
    }

    client
}

/// Creates a [`TelemetryClient`] from standalone [`TelemetryOptions`].
pub async fn create_telemetry_with_options(options: TelemetryOptions) -> TelemetryClient {
    let mut auth_options = options.auth_options.unwrap_or_default();
    if options.enabled.is_some() {
        auth_options.telemetry.enabled = options.enabled;
    }
    if options.debug.is_some() {
        auth_options.telemetry.debug = options.debug;
    }

    let mut context = options.context;
    if options.endpoint.is_some() {
        context.endpoint = options.endpoint;
    }
    if options.publish.is_some() {
        context.custom_track = options.publish;
    }

    create_telemetry(&auth_options, Some(context)).await
}
