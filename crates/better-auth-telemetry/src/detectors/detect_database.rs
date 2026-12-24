//! Database driver/ORM detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-database.ts`.

use std::path::Path;

use crate::types::DetectionInfo;
use crate::utils::package_json::{get_package_version, get_package_version_in, sanitize_version};

/// Mapping of npm package names to normalized database identifiers, in upstream
/// detection priority order.
pub const DATABASES: &[(&str, &str)] = &[
    ("pg", "postgresql"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("sqlite3", "sqlite"),
    ("better-sqlite3", "sqlite"),
    ("@prisma/client", "prisma"),
    ("mongoose", "mongodb"),
    ("mongodb", "mongodb"),
    ("drizzle-orm", "drizzle"),
];

/// Default (edge/no-fs) database detector.
///
/// Mirrors `packages/telemetry/src/detectors/detect-database.ts`.
pub async fn detect_database() -> Option<DetectionInfo> {
    for &(pkg, name) in DATABASES {
        if let Some(version) = get_package_version(pkg)
            .await
            .as_deref()
            .and_then(sanitize_version)
        {
            return Some(DetectionInfo {
                name: name.to_owned(),
                version: Some(version),
            });
        }
    }
    None
}

/// Filesystem-backed database detector inspecting `<root>/node_modules` and
/// `<root>/package.json`.
pub async fn detect_database_in(root: &Path) -> Option<DetectionInfo> {
    for &(pkg, name) in DATABASES {
        if let Some(version) = get_package_version_in(root, pkg)
            .await
            .as_deref()
            .and_then(sanitize_version)
        {
            return Some(DetectionInfo {
                name: name.to_owned(),
                version: Some(version),
            });
        }
    }
    None
}
