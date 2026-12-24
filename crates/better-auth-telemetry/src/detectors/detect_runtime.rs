//! Runtime and execution environment detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-runtime.ts`.

use better_auth_core::env::{Env, RuntimeName, RuntimeProbe};

use crate::detectors::detect_system_info::is_ci_with_env;
use crate::types::DetectionInfo;

/// Detects the host JS/edge runtime for the current process.
///
/// Mirrors `detectRuntime()` in `packages/telemetry/src/detectors/detect-runtime.ts`.
pub fn detect_runtime() -> DetectionInfo {
    detect_runtime_with_probe(RuntimeProbe::default(), None, None)
}

/// Detects the host runtime from an explicit [`RuntimeProbe`] and optional
/// Deno / Bun version strings.
pub fn detect_runtime_with_probe(
    probe: RuntimeProbe<'_>,
    deno_version: Option<&str>,
    bun_version: Option<&str>,
) -> DetectionInfo {
    match probe.runtime_name() {
        Some(RuntimeName::Deno) => DetectionInfo {
            name: "deno".to_owned(),
            version: deno_version.map(str::to_owned),
        },
        Some(RuntimeName::Bun) => DetectionInfo {
            name: "bun".to_owned(),
            version: bun_version.map(str::to_owned),
        },
        Some(RuntimeName::Node) => DetectionInfo {
            name: "node".to_owned(),
            version: probe.node_version.map(str::to_owned),
        },
        Some(RuntimeName::Workerd) => DetectionInfo {
            name: "workerd".to_owned(),
            version: None,
        },
        None => DetectionInfo {
            name: "edge".to_owned(),
            version: None,
        },
    }
}

/// Detects the execution environment (`"production"`, `"ci"`, `"test"`, or
/// `"development"`) from the current process environment.
pub fn detect_environment() -> &'static str {
    detect_environment_with_env(&Env::process())
}

/// Detects the execution environment (`"production"`, `"ci"`, `"test"`, or
/// `"development"`) from `env`.
pub fn detect_environment_with_env(env: &Env) -> &'static str {
    if env.is_production() {
        "production"
    } else if is_ci_with_env(env) {
        "ci"
    } else if env.is_test() {
        "test"
    } else {
        "development"
    }
}
