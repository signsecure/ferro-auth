//! Native / Node-equivalent telemetry implementation with filesystem and OS
//! detection (`package.json`, container/WSL checks, CPU/TTY info).
//!
//! Ported from `packages/telemetry/src/node.ts`.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth_core::env::Env;
use better_auth_core::types::BetterAuthOptions;

use crate::TelemetryClient;
use crate::detectors::detect_database::detect_database_in;
use crate::detectors::detect_framework::detect_framework_in;
use crate::detectors::detect_system_info::{SystemInfo, get_vendor};
use crate::project_id::try_get_project_id_in;
use crate::types::{DetectionInfo, ProjectIdResolver, TelemetryContext};

#[cfg(test)]
static NATIVE_DETECTOR_INVOCATIONS: AtomicUsize = AtomicUsize::new(0);

/// Returns whether the host appears to be running inside Docker.
pub fn is_docker() -> bool {
    if Path::new("/.dockerenv").exists() {
        return true;
    }
    std::fs::read_to_string("/proc/self/cgroup")
        .map(|contents| contents.contains("docker"))
        .unwrap_or(false)
}

/// Returns whether the host appears to be running inside a Linux container.
pub fn is_inside_container() -> bool {
    Path::new("/run/.containerenv").exists() || is_docker()
}

/// Returns whether the host appears to be running under Windows Subsystem for
/// Linux (WSL).
pub fn is_wsl() -> bool {
    if std::env::consts::OS != "linux" {
        return false;
    }
    if is_inside_container() {
        return false;
    }
    std::fs::read_to_string("/proc/version")
        .map(|contents| contents.to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Collects native OS system info (platform, arch, CPU count, Docker/WSL, TTY,
/// deployment vendor).
pub async fn detect_system_info() -> SystemInfo {
    detect_system_info_with_env(&Env::process())
}

/// Collects native OS system info reading deployment vendor from `env`.
pub fn detect_system_info_with_env(env: &Env) -> SystemInfo {
    let cpu_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .ok();

    SystemInfo {
        deployment_vendor: get_vendor(env).map(str::to_owned),
        system_platform: Some(std::env::consts::OS.to_owned()),
        system_release: None,
        system_architecture: Some(std::env::consts::ARCH.to_owned()),
        cpu_count,
        cpu_model: None,
        cpu_speed: None,
        memory: None,
        is_wsl: Some(is_wsl()),
        is_docker: Some(is_docker()),
        is_tty: Some(std::io::stdout().is_terminal()),
    }
}

/// Detects database packages from `<cwd>/node_modules` and `<cwd>/package.json`.
pub async fn detect_database_node() -> Option<DetectionInfo> {
    let cwd = std::env::current_dir().ok()?;
    detect_database_in(&cwd).await
}

/// Detects web framework packages from `<cwd>/node_modules` and
/// `<cwd>/package.json`.
pub async fn detect_framework_node() -> Option<DetectionInfo> {
    let cwd = std::env::current_dir().ok()?;
    detect_framework_in(&cwd).await
}

/// Creates a telemetry client backed by filesystem & native OS detectors
/// (mirroring `packages/telemetry/src/node.ts`).
pub async fn create_telemetry(
    options: &BetterAuthOptions,
    context: Option<TelemetryContext>,
) -> TelemetryClient {
    create_telemetry_in(options, context, std::env::current_dir().ok()).await
}

/// Like [`create_telemetry`], scanning `project_root` instead of `current_dir`.
///
/// Evaluates sink availability and opt-out / enabled status BEFORE executing
/// any native system or filesystem (`package.json`) detectors.
pub async fn create_telemetry_in(
    options: &BetterAuthOptions,
    context: Option<TelemetryContext>,
    project_root: Option<PathBuf>,
) -> TelemetryClient {
    let mut ctx = context.unwrap_or_default();
    let env = ctx.env.clone().unwrap_or_else(Env::process);

    let has_sink = crate::resolve_endpoint(&ctx, &env).is_some() || ctx.custom_track.is_some();
    if !has_sink || !crate::is_telemetry_enabled(options, &ctx, &env) {
        return crate::create_telemetry(options, Some(ctx)).await;
    }

    #[cfg(test)]
    NATIVE_DETECTOR_INVOCATIONS.fetch_add(1, Ordering::SeqCst);

    if ctx.detectors.system_info.is_none() {
        let info = detect_system_info_with_env(&env);
        ctx.detectors.system_info = Some(serde_json::to_value(info).unwrap_or_default());
    }

    if let Some(root) = &project_root {
        if ctx.detectors.database.is_none() {
            ctx.detectors.database = Some(detect_database_in(root).await);
        }
        if ctx.detectors.framework.is_none() {
            ctx.detectors.framework = Some(detect_framework_in(root).await);
        }
    }

    if ctx.detectors.project_id_resolver.is_none() {
        let root_clone = project_root;
        ctx.detectors.project_id_resolver = Some(ProjectIdResolver::from_async(move |base_url| {
            let root = root_clone.clone();
            async move { try_get_project_id_in(base_url.as_deref(), root.as_deref()).await }
        }));
    }

    crate::create_telemetry(options, Some(ctx)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TrackCallback;
    use better_auth_core::types::TelemetryOptions as CoreTelemetryOptions;

    #[tokio::test]
    async fn disabled_native_telemetry_skips_all_native_detectors() {
        let before = NATIVE_DETECTOR_INVOCATIONS.load(Ordering::SeqCst);

        // 1. Disabled via explicit option (even with BETTER_AUTH_TELEMETRY=1)
        let opts_disabled = BetterAuthOptions {
            telemetry: CoreTelemetryOptions {
                enabled: Some(false),
                debug: None,
            },
            ..Default::default()
        };
        let client = create_telemetry_in(
            &opts_disabled,
            Some(TelemetryContext {
                custom_track: Some(TrackCallback::from_async(|_| async { Ok(()) })),
                skip_test_check: true,
                env: Some(Env::from_vars([("BETTER_AUTH_TELEMETRY", "1")])),
                ..Default::default()
            }),
            Some(PathBuf::from(".")),
        )
        .await;
        assert!(!client.is_enabled());

        // 2. Disabled via DO_NOT_TRACK=1
        let opts_enabled = BetterAuthOptions {
            telemetry: CoreTelemetryOptions {
                enabled: Some(true),
                debug: None,
            },
            ..Default::default()
        };
        let client_dnt = create_telemetry_in(
            &opts_enabled,
            Some(TelemetryContext {
                custom_track: Some(TrackCallback::from_async(|_| async { Ok(()) })),
                skip_test_check: true,
                env: Some(Env::from_vars([("DO_NOT_TRACK", "1")])),
                ..Default::default()
            }),
            Some(PathBuf::from(".")),
        )
        .await;
        assert!(!client_dnt.is_enabled());

        // 3. No endpoint and no custom_track
        let client_no_sink = create_telemetry_in(
            &opts_enabled,
            Some(TelemetryContext {
                skip_test_check: true,
                env: Some(Env::from_vars::<&str, &str>([])),
                ..Default::default()
            }),
            Some(PathBuf::from(".")),
        )
        .await;
        assert!(!client_no_sink.is_enabled());

        assert_eq!(
            NATIVE_DETECTOR_INVOCATIONS.load(Ordering::SeqCst),
            before,
            "disabled native telemetry must not run system or filesystem detectors"
        );
    }
}
