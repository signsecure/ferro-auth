//! Package manager detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-project-info.ts`.

use better_auth_core::env::Env;

use crate::types::DetectionInfo;
use crate::utils::package_json::sanitize_version;

fn is_safe_package_manager_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Detects the active package manager from `npm_config_user_agent` in the
/// current process environment.
pub fn detect_package_manager() -> Option<DetectionInfo> {
    detect_package_manager_with_env(&Env::process())
}

/// Detects the active package manager from `npm_config_user_agent` in `env`.
///
/// Rejects malformed package manager names and unsafe version specs (such as
/// URLs, filesystem paths, or credential-bearing strings).
pub fn detect_package_manager_with_env(env: &Env) -> Option<DetectionInfo> {
    let user_agent = env.get("npm_config_user_agent")?;
    if user_agent.is_empty() {
        return None;
    }

    let pm_spec = user_agent.split_whitespace().next()?;
    let (raw_name, raw_version) = pm_spec.split_once('/')?;

    if !is_safe_package_manager_name(raw_name) {
        return None;
    }

    let version = sanitize_version(raw_version)?;

    let name = if raw_name == "npminstall" {
        "cnpm"
    } else {
        raw_name
    };

    Some(DetectionInfo {
        name: name.to_owned(),
        version: Some(version),
    })
}
