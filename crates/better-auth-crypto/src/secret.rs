use crate::{CryptoError::Config, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const DEFAULT_SECRET: &str = "better-auth-secret-12345678901234567890";

const MAX_VERSION: u64 = (1 << 53) - 1;

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretConfig {
    #[serde(deserialize_with = "deserialize_keys")]
    pub keys: BTreeMap<u64, String>,
    #[serde(deserialize_with = "deserialize_version")]
    pub current_version: u64,
    pub legacy_secret: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum SecretKey {
    Single(String),
    Rotated(SecretConfig),
}

impl From<&str> for SecretKey {
    fn from(s: &str) -> Self {
        Self::Single(s.to_owned())
    }
}
impl From<String> for SecretKey {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}
impl From<SecretConfig> for SecretKey {
    fn from(c: SecretConfig) -> Self {
        Self::Rotated(c)
    }
}

impl SecretKey {
    pub fn current(&self) -> Result<&str> {
        match self {
            Self::Single(s) => Ok(s),
            Self::Rotated(c) if c.current_version > MAX_VERSION => Err(Config(
                "Secret version exceeds JavaScript's safe integer range".into(),
            )),
            Self::Rotated(c) => c
                .keys
                .get(&c.current_version)
                .filter(|v| !v.is_empty())
                .map(String::as_str)
                .ok_or_else(|| {
                    Config(format!(
                        "Secret version {} not found in keys",
                        c.current_version
                    ))
                }),
        }
    }

    pub fn all(&self) -> Vec<&str> {
        let mut secrets = Vec::new();
        if let Ok(current) = self.current() {
            secrets.push(current)
        }
        if let Self::Rotated(c) = self {
            for value in c.keys.values().chain(c.legacy_secret.iter()) {
                if !value.is_empty() && !secrets.contains(&value.as_str()) {
                    secrets.push(value)
                }
            }
        }
        secrets
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct VersionedSecret {
    #[serde(deserialize_with = "deserialize_version")]
    pub version: u64,
    pub value: String,
}

macro_rules! redacted_debug {
    ($($ty:ty),*) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[REDACTED]")
            }
        }
    )*};
}
redacted_debug!(SecretKey, SecretConfig, VersionedSecret);

fn deserialize_keys<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<u64, String>, D::Error> {
    // Untagged SecretKey buffers JSON map keys as strings. Apply the same
    // canonical decimal and safe-integer checks as for currentVersion.
    #[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
    struct KeyVersion(#[serde(deserialize_with = "deserialize_version")] u64);
    Ok(BTreeMap::<KeyVersion, String>::deserialize(d)?
        .into_iter()
        .map(|(KeyVersion(version), value)| (version, value))
        .collect())
}

fn deserialize_version<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Version {
        Integer(u64),
        Text(String),
    }
    match Version::deserialize(d)? {
        Version::Integer(n) => Some(n),
        Version::Text(s) => s
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == s.trim()),
    }
    .filter(|&v| v <= MAX_VERSION)
    .ok_or_else(|| {
        serde::de::Error::custom(
            "Version must be a non-negative integer within JavaScript's safe range.",
        )
    })
}

// JS parseInt(text, 10) accepts a leading sign and stops at the first non-digit.
pub(crate) fn parse_decimal_prefix(text: &str) -> Option<i64> {
    let s = text.trim_start();
    let start = usize::from(s.starts_with(['+', '-']));
    let end = start + s[start..].bytes().take_while(u8::is_ascii_digit).count();
    s[..end].parse().ok()
}

pub(crate) fn parse_version(text: &str) -> Option<u64> {
    u64::try_from(parse_decimal_prefix(text)?)
        .ok()
        .filter(|&v| v <= MAX_VERSION)
}

pub fn parse_secrets_env(value: Option<&str>) -> Result<Option<Vec<VersionedSecret>>> {
    value
        .filter(|s| !s.is_empty())
        .map(parse_secrets)
        .transpose()
}

pub fn parse_secrets(value: &str) -> Result<Vec<VersionedSecret>> {
    let mut entries = Vec::new();
    for (i, entry) in value.split(',').enumerate() {
        // Report positions only. An entry without a colon may itself be a secret.
        let pos = i + 1;
        let Some((raw, value)) = entry.trim().split_once(':') else {
            return Err(Config(format!(
                "Invalid BETTER_AUTH_SECRETS entry at position {pos}. Expected format: \"<version>:<secret>\""
            )));
        };
        let Some(version) = parse_version(raw) else {
            return Err(Config(format!(
                "Invalid version in BETTER_AUTH_SECRETS entry at position {pos}. Version must be a non-negative integer."
            )));
        };
        let value = value.trim();
        if value.is_empty() {
            return Err(Config(format!(
                "Empty secret value for version {version} in BETTER_AUTH_SECRETS."
            )));
        }
        entries.push(VersionedSecret {
            version,
            value: value.to_owned(),
        });
    }
    Ok(entries)
}

pub fn estimate_entropy(value: &str) -> f64 {
    let unique = value.chars().collect::<HashSet<_>>().len();
    if unique == 0 {
        0.0
    } else {
        (unique as f64).log2() * value.encode_utf16().count() as f64
    }
}

fn warn_strength(secret: &str, label: &str) {
    if secret.encode_utf16().count() < 32 {
        tracing::warn!(
            "[better-auth] Warning: {label} should be at least 32 characters long for adequate security."
        )
    }
    if estimate_entropy(secret) < 120.0 {
        tracing::warn!(
            "[better-auth] Warning: {label} appears low-entropy. Use a randomly generated secret for production."
        )
    }
}

pub fn validate_secret(secret: &str, production: bool, test: bool) -> Result<()> {
    if test {
        return Ok(());
    }
    if secret == DEFAULT_SECRET {
        let message = "You are using the default secret. Please set `BETTER_AUTH_SECRET` in your environment variables or pass `secret` in your auth config.";
        if production {
            return Err(Config(message.into()));
        }
        tracing::warn!("{message}");
    }
    if secret.is_empty() {
        return Err(Config("BETTER_AUTH_SECRET is missing. Set it in your environment or pass `secret` to betterAuth({ secret }).".into()));
    }
    warn_strength(secret, "your BETTER_AUTH_SECRET");
    Ok(())
}

pub fn validate_secrets_array(secrets: &[VersionedSecret]) -> Result<()> {
    let Some(first) = secrets.first() else {
        return Err(Config(
            "`secrets` array must contain at least one entry.".into(),
        ));
    };
    let mut seen = HashSet::new();
    for VersionedSecret { version, value } in secrets {
        if *version > MAX_VERSION {
            return Err(Config(format!(
                "Invalid version {version} in `secrets`. Version must be a non-negative integer within JavaScript's safe range."
            )));
        }
        if value.is_empty() {
            return Err(Config(format!(
                "Empty secret value for version {version} in `secrets`."
            )));
        }
        if !seen.insert(version) {
            return Err(Config(format!(
                "Duplicate version {version} in `secrets`. Each version must be unique."
            )));
        }
    }
    warn_strength(
        &first.value,
        &format!("the current secret (version {})", first.version),
    );
    Ok(())
}

pub fn build_secret_config(secrets: &[VersionedSecret], legacy: &str) -> Result<SecretConfig> {
    validate_secrets_array(secrets)?;
    Ok(SecretConfig {
        current_version: secrets[0].version,
        keys: secrets
            .iter()
            .map(|s| (s.version, s.value.clone()))
            .collect(),
        legacy_secret: (!legacy.is_empty() && legacy != DEFAULT_SECRET).then(|| legacy.to_owned()),
    })
}

pub fn resolve_secret_config(
    secret: Option<&str>,
    secrets: Option<&[VersionedSecret]>,
) -> Result<SecretKey> {
    let env = |key| std::env::var(key).ok().filter(|s| !s.is_empty());
    let legacy = secret
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| env("BETTER_AUTH_SECRET"))
        .or_else(|| env("AUTH_SECRET"))
        .unwrap_or_default();
    let parsed;
    let entries = match secrets {
        Some(entries) => Some(entries),
        None => {
            parsed = parse_secrets_env(env("BETTER_AUTH_SECRETS").as_deref())?;
            parsed.as_deref()
        }
    };
    if let Some(entries) = entries {
        return build_secret_config(entries, &legacy).map(SecretKey::Rotated);
    }
    let mode = env("NODE_ENV");
    let single = if legacy.is_empty() {
        DEFAULT_SECRET
    } else {
        &legacy
    };
    validate_secret(
        single,
        mode.as_deref() == Some("production"),
        mode.as_deref() == Some("test") || env("TEST").is_some_and(|v| v != "false"),
    )?;
    Ok(single.into())
}
