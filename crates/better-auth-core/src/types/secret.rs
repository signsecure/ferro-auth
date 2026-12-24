//! Secrets and their versions.
//!
//! Ported from `packages/better-auth/src/context/secret-utils.ts`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use super::{BetterAuthOptions, VersionedSecret};
use crate::env::{Env, Logger};
use crate::error::{BetterAuthError, Result};

/// The largest secret version, `Number.MAX_SAFE_INTEGER` in JavaScript.
///
/// Versions are stored next to the data they encrypt, so both implementations
/// have to agree on them.
pub const MAX_SECRET_VERSION: u64 = 9_007_199_254_740_991;

/// The secret used outside of production when none is configured.
pub const DEFAULT_SECRET: &str = "better-auth-secret-12345678901234567890";

/// Versioned secrets, which allow rotating a secret without invalidating the
/// data encrypted with an earlier one.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretConfig {
    /// Secrets by version.
    pub keys: BTreeMap<u64, String>,
    /// The version used for new encryption, the first one configured.
    pub current_version: u64,
    /// Decrypts payloads that predate versioned secrets.
    pub legacy_secret: Option<String>,
}

impl SecretConfig {
    /// Checks versioned secrets and prepares them for use. The first one
    /// becomes the current one.
    ///
    /// An empty `legacy_secret`, or [`DEFAULT_SECRET`], is ignored.
    ///
    /// # Errors
    ///
    /// Fails without a secret, and for an empty secret, a repeated version, or
    /// a version above [`MAX_SECRET_VERSION`].
    pub fn new(secrets: &[VersionedSecret], legacy_secret: Option<String>) -> Result<Self> {
        let Some(current) = secrets.first() else {
            return invalid("`secrets` array must contain at least one entry.");
        };
        let mut keys = BTreeMap::new();
        for VersionedSecret { version, value } in secrets {
            if *version > MAX_SECRET_VERSION {
                return invalid(format!(
                    "Invalid version {version} in `secrets`. Version must not exceed {MAX_SECRET_VERSION}."
                ));
            }
            if value.is_empty() {
                return invalid(format!(
                    "Empty secret value for version {version} in `secrets`."
                ));
            }
            if keys.insert(*version, value.clone()).is_some() {
                return invalid(format!(
                    "Duplicate version {version} in `secrets`. Each version must be unique."
                ));
            }
        }
        Ok(Self {
            keys,
            current_version: current.version,
            legacy_secret: legacy_secret
                .filter(|secret| !secret.is_empty() && secret != DEFAULT_SECRET),
        })
    }

    /// The secret used for new encryption.
    pub fn current_secret(&self) -> Option<&str> {
        self.keys.get(&self.current_version).map(String::as_str)
    }
}

/// Lists versions only, so secrets do not end up in logs.
impl fmt::Debug for SecretConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretConfig")
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .field("current_version", &self.current_version)
            .field(
                "legacy_secret",
                &self.legacy_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Parses `BETTER_AUTH_SECRETS`, a list like `2:new-secret,1:old-secret`.
///
/// # Errors
///
/// Fails for an entry without a version or secret. The error names the entry
/// by its position, since it may be a secret.
pub fn parse_secrets_env(value: &str) -> Result<Vec<VersionedSecret>> {
    value
        .split(',')
        .enumerate()
        .map(|(index, entry)| {
            let position = index + 1;
            let Some((version, value)) = entry.trim().split_once(':') else {
                return invalid(format!(
                    "Invalid BETTER_AUTH_SECRETS entry at position {position}. Expected format: \"<version>:<secret>\""
                ));
            };
            let Some(version) = parse_version(version) else {
                return invalid(format!(
                    "Invalid version in BETTER_AUTH_SECRETS entry at position {position}. Version must be a non-negative integer up to {MAX_SECRET_VERSION}."
                ));
            };
            let value = value.trim();
            if value.is_empty() {
                return invalid(format!(
                    "Empty secret value for version {version} in BETTER_AUTH_SECRETS."
                ));
            }
            Ok(VersionedSecret {
                version,
                value: value.to_owned(),
            })
        })
        .collect()
}

/// Reads the leading digits, as `parseInt` does.
fn parse_version(text: &str) -> Option<u64> {
    let text = text.trim_start();
    let text = text.strip_prefix('+').unwrap_or(text);
    let end = text
        .find(|char: char| !char.is_ascii_digit())
        .unwrap_or(text.len());
    let version = text[..end].parse().ok()?;
    (version <= MAX_SECRET_VERSION).then_some(version)
}

/// Finds the secret in the options or the environment, and checks it.
///
/// Returns the current secret and, when there are several, all of them.
pub(super) fn resolve_secret(
    options: &BetterAuthOptions,
    env: &Env,
    logger: &Logger,
) -> Result<(String, Option<SecretConfig>)> {
    let from_env = |key| env.get(key).filter(|value| !value.is_empty());
    let secret = options
        .secret
        .clone()
        .filter(|secret| !secret.is_empty())
        .or_else(|| from_env("BETTER_AUTH_SECRET"))
        .or_else(|| from_env("AUTH_SECRET"));

    let env_secrets = match &options.secrets {
        Some(_) => None,
        None => from_env("BETTER_AUTH_SECRETS")
            .map(|value| parse_secrets_env(&value))
            .transpose()?,
    };
    if let Some(secrets) = options.secrets.as_ref().or(env_secrets.as_ref()) {
        let config = SecretConfig::new(secrets, secret)?;
        let current = config.current_secret().unwrap_or_default().to_owned();
        if utf16_len(&current) < 32 {
            logger.warn(
                &format!(
                    "[better-auth] Warning: the current secret (version {}) should be at least 32 characters long for adequate security.",
                    config.current_version
                ),
                &[],
            );
        }
        if entropy(&current) < 120.0 {
            logger.warn(
                "[better-auth] Warning: the current secret appears low-entropy. Use a randomly generated secret for production.",
                &[],
            );
        }
        return Ok((current, Some(config)));
    }

    let secret = secret.unwrap_or_else(|| DEFAULT_SECRET.to_owned());
    if env.is_test() {
        return Ok((secret, None));
    }
    if secret == DEFAULT_SECRET && env.is_production() {
        return invalid(
            "You are using the default secret. Please set `BETTER_AUTH_SECRET` in your environment variables or pass `secret` in your auth config.",
        );
    }
    if utf16_len(&secret) < 32 {
        logger.warn(
            "[better-auth] Warning: your BETTER_AUTH_SECRET should be at least 32 characters long for adequate security. Generate one with `npx auth secret` or `openssl rand -base64 32`.",
            &[],
        );
    }
    if entropy(&secret) < 120.0 {
        logger.warn(
            "[better-auth] Warning: your BETTER_AUTH_SECRET appears low-entropy. Use a randomly generated secret for production.",
            &[],
        );
    }
    Ok((secret, None))
}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(BetterAuthError::new(message).into())
}

/// The length JavaScript reports for a string.
pub(super) fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Estimates the entropy of a string in bits.
fn entropy(text: &str) -> f64 {
    let unique: HashSet<char> = text.chars().collect();
    if unique.is_empty() {
        return 0.0;
    }
    utf16_len(text) as f64 * (unique.len() as f64).log2()
}

#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;
