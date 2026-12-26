//! Web framework detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-framework.ts`.

use std::path::Path;

use crate::types::DetectionInfo;
use crate::utils::package_json::{get_package_version, get_package_version_in, sanitize_version};

/// Mapping of npm package names to normalized framework identifiers, in
/// upstream detection priority order.
pub const FRAMEWORKS: &[(&str, &str)] = &[
    ("next", "next"),
    ("nuxt", "nuxt"),
    ("react-router", "react-router"),
    ("astro", "astro"),
    ("@sveltejs/kit", "sveltekit"),
    ("solid-start", "solid-start"),
    ("tanstack-start", "tanstack-start"),
    ("hono", "hono"),
    ("express", "express"),
    ("elysia", "elysia"),
    ("expo", "expo"),
];

/// Default (edge/no-fs) framework detector.
///
/// Mirrors `packages/telemetry/src/detectors/detect-framework.ts`.
pub async fn detect_framework() -> Option<DetectionInfo> {
    for &(pkg, name) in FRAMEWORKS {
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

/// Filesystem-backed framework detector inspecting `<root>/node_modules` and
/// `<root>/package.json`.
pub async fn detect_framework_in(root: &Path) -> Option<DetectionInfo> {
    for &(pkg, name) in FRAMEWORKS {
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
