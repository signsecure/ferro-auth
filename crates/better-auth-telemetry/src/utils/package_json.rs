//! Non-filesystem (edge/default) `package.json` stubs plus filesystem helpers
//! used by the native/Node telemetry build.
//!
//! Ported from `packages/telemetry/src/utils/package-json.ts` and the
//! `package.json` helpers in `packages/telemetry/src/node.ts`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

/// Maximum accepted byte length for a telemetry version string.
const MAX_VERSION_LEN: usize = 64;

/// Validates that `raw` is a safe semver/range version string matching
/// `^[~^><=v0-9a-zA-Z.*+\-\s]+$` with no URL schemes (`://`), `@`, `/`, `\`,
/// `?`, `#`, or `:` characters.
///
/// Returns `None` for Git URLs, filesystem paths, arbitrary URLs, or
/// credential-bearing specs (e.g. `git+https://user:TOKEN@...`).
pub fn sanitize_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_VERSION_LEN {
        return None;
    }
    if trimmed.contains("://") {
        return None;
    }

    let valid_chars = trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'~' | b'^' | b'>' | b'<' | b'=' | b'.' | b'*' | b'+' | b'-' | b' '
            )
    });
    if !valid_chars {
        return None;
    }

    // Require at least one ASCII digit or wildcard `*` so arbitrary words
    // cannot pass as versions.
    if !trimmed.bytes().any(|b| b.is_ascii_digit() || b == b'*') {
        return None;
    }

    Some(trimmed.to_owned())
}

/// Parsed subset of a `package.json` manifest.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageJson {
    /// Package name.
    pub name: Option<String>,
    /// Package version.
    pub version: Option<String>,
    /// Runtime dependencies.
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
    /// Development dependencies.
    #[serde(default)]
    pub dev_dependencies: BTreeMap<String, String>,
    /// Peer dependencies.
    #[serde(default)]
    pub peer_dependencies: BTreeMap<String, String>,
}

impl PackageJson {
    /// Looks up a package version across `dependencies`, `devDependencies`, and
    /// `peerDependencies`.
    pub fn dependency_version(&self, pkg: &str) -> Option<&str> {
        self.dependencies
            .get(pkg)
            .or_else(|| self.dev_dependencies.get(pkg))
            .or_else(|| self.peer_dependencies.get(pkg))
            .map(String::as_str)
    }
}

/// Default (edge/no-fs) stub: always returns `None`.
pub async fn get_package_version(_pkg: &str) -> Option<String> {
    None
}

/// Default (edge/no-fs) stub: always returns `None`.
pub async fn get_name_from_local_package_json() -> Option<String> {
    None
}

/// Reads and parses `<root>/package.json`, returning `None` if absent or invalid.
pub async fn read_root_package_json_in(root: &Path) -> Option<PackageJson> {
    let raw = tokio::fs::read_to_string(root.join("package.json"))
        .await
        .ok()?;
    serde_json::from_str(&raw).ok()
}

/// Resolves the installed version of `pkg` under `<root>/node_modules/<pkg>/package.json`,
/// falling back to the version range in `<root>/package.json`.
///
/// Only safe semver/range strings accepted by [`sanitize_version`] are returned;
/// Git URLs, filesystem paths, arbitrary URLs, and credential specs yield `None`.
pub async fn get_package_version_in(root: &Path, pkg: &str) -> Option<String> {
    let mut pkg_path = root.join("node_modules");
    for segment in pkg.split('/') {
        pkg_path.push(segment);
    }
    pkg_path.push("package.json");

    if let Ok(raw) = tokio::fs::read_to_string(&pkg_path).await
        && let Ok(parsed) = serde_json::from_str::<PackageJson>(&raw)
        && let Some(version) = parsed.version.as_deref().and_then(sanitize_version)
    {
        return Some(version);
    }

    let root_pkg = read_root_package_json_in(root).await?;
    root_pkg.dependency_version(pkg).and_then(sanitize_version)
}

/// Reads the `name` field of `<root>/package.json`, if present.
pub async fn get_name_from_package_json_in(root: &Path) -> Option<String> {
    read_root_package_json_in(root).await?.name
}
