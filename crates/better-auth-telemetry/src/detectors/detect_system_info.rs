//! System information, deployment vendor, and CI detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-system-info.ts`.

use better_auth_core::env::{Env, RuntimeProbe};
use serde::{Deserialize, Serialize};

/// Sanitized host system metadata reported in telemetry `init` events.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    /// Cloud / hosting platform vendor (e.g. `"vercel"`, `"cloudflare"`, `"aws"`).
    pub deployment_vendor: Option<String>,
    /// Operating system platform (e.g. `"linux"`, `"macos"`, `"windows"`).
    pub system_platform: Option<String>,
    /// OS release version when available.
    pub system_release: Option<String>,
    /// CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    pub system_architecture: Option<String>,
    /// Logical CPU count.
    pub cpu_count: Option<usize>,
    /// Primary CPU model name.
    pub cpu_model: Option<String>,
    /// Primary CPU speed in MHz.
    pub cpu_speed: Option<u64>,
    /// Total system memory in bytes.
    pub memory: Option<u64>,
    /// Whether running under Windows Subsystem for Linux.
    #[serde(rename = "isWSL")]
    pub is_wsl: Option<bool>,
    /// Whether running inside a Docker container.
    pub is_docker: Option<bool>,
    /// Whether stdout is attached to a TTY.
    #[serde(rename = "isTTY")]
    pub is_tty: Option<bool>,
}

/// Detects the hosting/deployment vendor from the current process environment.
pub fn get_vendor(env: &Env) -> Option<&'static str> {
    get_vendor_with_probe(env, RuntimeProbe::default())
}

/// Detects the hosting/deployment vendor from `env` and an explicit
/// [`RuntimeProbe`].
pub fn get_vendor_with_probe(env: &Env, probe: RuntimeProbe<'_>) -> Option<&'static str> {
    let has_any = |keys: &[&str]| {
        keys.iter()
            .any(|k| env.get(k).is_some_and(|v| !v.is_empty()))
    };

    if has_any(&["CF_PAGES", "CF_PAGES_URL", "CF_ACCOUNT_ID"]) || probe.is_workerd() {
        return Some("cloudflare");
    }
    if has_any(&["VERCEL", "VERCEL_URL", "VERCEL_ENV"]) {
        return Some("vercel");
    }
    if has_any(&["NETLIFY", "NETLIFY_URL"]) {
        return Some("netlify");
    }
    if has_any(&[
        "RENDER",
        "RENDER_URL",
        "RENDER_INTERNAL_HOSTNAME",
        "RENDER_SERVICE_ID",
    ]) {
        return Some("render");
    }
    if has_any(&[
        "AWS_LAMBDA_FUNCTION_NAME",
        "AWS_EXECUTION_ENV",
        "LAMBDA_TASK_ROOT",
    ]) {
        return Some("aws");
    }
    if has_any(&[
        "GOOGLE_CLOUD_FUNCTION_NAME",
        "GOOGLE_CLOUD_PROJECT",
        "GCP_PROJECT",
        "K_SERVICE",
    ]) {
        return Some("gcp");
    }
    if has_any(&[
        "AZURE_FUNCTION_NAME",
        "FUNCTIONS_WORKER_RUNTIME",
        "WEBSITE_INSTANCE_ID",
        "WEBSITE_SITE_NAME",
    ]) {
        return Some("azure");
    }
    if has_any(&["DENO_DEPLOYMENT_ID", "DENO_REGION"]) {
        return Some("deno-deploy");
    }
    if has_any(&["FLY_APP_NAME", "FLY_REGION", "FLY_ALLOC_ID"]) {
        return Some("fly-io");
    }
    if has_any(&["RAILWAY_STATIC_URL", "RAILWAY_ENVIRONMENT_NAME"]) {
        return Some("railway");
    }
    if has_any(&["DYNO", "HEROKU_APP_NAME"]) {
        return Some("heroku");
    }
    if has_any(&["DO_DEPLOYMENT_ID", "DO_APP_NAME", "DIGITALOCEAN"]) {
        return Some("digitalocean");
    }
    if has_any(&["KOYEB", "KOYEB_DEPLOYMENT_ID", "KOYEB_APP_NAME"]) {
        return Some("koyeb");
    }
    None
}

/// Default (edge/no-os) system info detector: reports only `deploymentVendor`.
pub async fn detect_system_info() -> SystemInfo {
    detect_system_info_with_env(&Env::process())
}

/// Default (edge/no-os) system info detector reading from `env`.
pub fn detect_system_info_with_env(env: &Env) -> SystemInfo {
    SystemInfo {
        deployment_vendor: get_vendor(env).map(str::to_owned),
        ..Default::default()
    }
}

/// Whether the current process is running in a CI environment.
pub fn is_ci() -> bool {
    is_ci_with_env(&Env::process())
}

/// Whether `env` indicates a CI environment.
///
/// Mirrors `isCI()` in `packages/telemetry/src/detectors/detect-system-info.ts`.
pub fn is_ci_with_env(env: &Env) -> bool {
    if env.get("CI").as_deref() == Some("false") {
        return false;
    }

    const CI_VARS: &[&str] = &[
        "BUILD_ID",
        "BUILD_NUMBER",
        "CI",
        "CI_APP_ID",
        "CI_BUILD_ID",
        "CI_BUILD_NUMBER",
        "CI_NAME",
        "CONTINUOUS_INTEGRATION",
        "RUN_ID",
    ];

    CI_VARS.iter().any(|key| env.contains(key))
}
