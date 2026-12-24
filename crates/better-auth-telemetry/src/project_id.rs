//! Deterministic anonymized project ID generation.
//!
//! Ported from `packages/telemetry/src/project-id.ts`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, Mutex, PoisonError};

use crate::types::TelemetryError;
use crate::utils::hash::hash_to_base64;
use crate::utils::id::{generate_id, try_generate_id};
use crate::utils::package_json::{get_name_from_local_package_json, get_name_from_package_json_in};

/// Cache keyed strictly by the SHA-256 hash of the sanitized URL (or `None`),
/// never storing raw URLs or credentials in process-global memory.
static PROJECT_ID_CACHE: LazyLock<Mutex<HashMap<Option<String>, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Strips userinfo (`user:pass@`), query string (`?...`), and fragment (`#...`)
/// from a URL before hashing so secrets embedded in URLs never influence or
/// linger in project ID derivation.
pub fn sanitize_base_url_for_hash(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut normalized = parsed.to_string();
        if parsed.path() == "/" && normalized.ends_with('/') {
            normalized.pop();
        }
        return normalized;
    }

    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path = &rest[authority_end..];
        if let Some((_, host)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host}{path}");
        }
    }
    without_query.to_owned()
}

/// Returns whether `id` conforms to a safe anonymous identifier format:
/// either a 44-character standard Base64 SHA-256 digest or a bounded
/// `[A-Za-z0-9_-]{1,64}` opaque identifier (never a URL, path, or credential).
pub fn is_valid_anonymous_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    // 44-char standard Base64 SHA-256 digest (32 bytes -> 43 chars + '=')
    if id.len() == 44
        && id.ends_with('=')
        && id[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return true;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Ensures an anonymous ID is safe to emit. Valid opaque or SHA-256 Base64 IDs
/// are preserved; anything else (e.g. URLs, credentials, paths, whitespace, or
/// oversized strings) is stripped of URL credentials/query/fragment and hashed
/// with SHA-256 Base64.
pub fn sanitize_anonymous_id(raw: &str) -> String {
    if is_valid_anonymous_id(raw) {
        return raw.to_owned();
    }
    let cleaned = sanitize_base_url_for_hash(raw);
    hash_to_base64(cleaned)
}

/// Fallible counterpart of [`compute_project_id`], returning an error instead
/// of panicking if OS randomness is unavailable when no `base_url` or
/// `project_name` is provided.
pub fn try_compute_project_id(
    base_url: Option<&str>,
    project_name: Option<&str>,
) -> Result<String, TelemetryError> {
    let clean_url = base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_base_url_for_hash)
        .filter(|s| !s.is_empty());

    if let Some(name) = project_name.filter(|s| !s.is_empty()) {
        let input = match clean_url {
            Some(url) => format!("{url}{name}"),
            None => name.to_owned(),
        };
        return Ok(hash_to_base64(input));
    }

    if let Some(url) = clean_url {
        return Ok(hash_to_base64(url));
    }

    try_generate_id(Some(32))
}

/// Computes a deterministic anonymized project ID from an optional `base_url`
/// and optional `project_name` without touching process-wide caches.
///
/// Strips userinfo, query, and fragment from `base_url` before hashing.
/// Never exposes the raw URL, project name, or any secret.
pub fn compute_project_id(base_url: Option<&str>, project_name: Option<&str>) -> String {
    try_compute_project_id(base_url, project_name).unwrap_or_else(|_| generate_id(Some(32)))
}

/// Fallible counterpart of [`get_project_id`].
///
/// Caches per hashed sanitized `base_url` so raw URLs are never retained in
/// process-global memory.
pub async fn try_get_project_id(base_url: Option<&str>) -> Result<String, TelemetryError> {
    let cache_key = base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| hash_to_base64(sanitize_base_url_for_hash(u)));

    if let Some(cached) = PROJECT_ID_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&cache_key)
        .cloned()
    {
        return Ok(cached);
    }

    let project_name = get_name_from_local_package_json().await;
    let id = try_compute_project_id(base_url, project_name.as_deref())?;
    let mut cache = PROJECT_ID_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(cache.entry(cache_key).or_insert(id).clone())
}

/// Returns the cached anonymized project ID for the edge/default runtime.
///
/// Matches upstream `getProjectId(baseUrl)` in `packages/telemetry/src/project-id.ts`.
pub async fn get_project_id(base_url: Option<&str>) -> String {
    try_get_project_id(base_url)
        .await
        .unwrap_or_else(|_| generate_id(Some(32)))
}

/// Fallibly computes an anonymized project ID using `<root>/package.json` if
/// present.
pub async fn try_get_project_id_in(
    base_url: Option<&str>,
    root: Option<&Path>,
) -> Result<String, TelemetryError> {
    let project_name = match root {
        Some(dir) => get_name_from_package_json_in(dir).await,
        None => None,
    };
    try_compute_project_id(base_url, project_name.as_deref())
}

/// Computes an anonymized project ID using `<root>/package.json` if present.
pub async fn get_project_id_in(base_url: Option<&str>, root: Option<&Path>) -> String {
    try_get_project_id_in(base_url, root)
        .await
        .unwrap_or_else(|_| generate_id(Some(32)))
}
