//! Configuration and environment variable resolution for `better-auth-server`.

use std::env;

use anyhow::{Context, Result, bail};

/// Default test secret (meets the 32-byte minimum requirement).
pub const DEFAULT_TEST_SECRET: &str = "better-auth-rust-test-secret-32-bytes-min";

/// Default test Stripe webhook signing secret.
pub const DEFAULT_TEST_STRIPE_WEBHOOK_SECRET: &str = "whsec_better_auth_rust_test";

/// Server configuration resolved from environment variables or constructed programmatically.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Interface to bind to (default `"127.0.0.1"`).
    pub host: String,
    /// Port to bind to (default `3000`; `0` requests an OS-assigned ephemeral port).
    pub port: u16,
    /// Explicit public base URL (without `/api/auth`). When `None`, derived from the bound socket address.
    pub base_url: Option<String>,
    /// Better Auth secret used for signing and encryption.
    pub secret: String,
    /// SQLite database path (default `":memory:"`).
    pub db_path: String,
    /// Additional trusted origin patterns (the resolved `base_url` is always included).
    pub trusted_origins: Vec<String>,
    /// Stripe webhook signing secret.
    pub stripe_webhook_secret: String,
    /// Optional Stripe API secret key for live mode (when `test_mode` is false).
    pub stripe_secret_key: Option<String>,
    /// Whether test mode (`/__test/*`, `InMemoryStripeClient`, permissive DCR, disabled rate limiting) is active.
    pub test_mode: bool,
    /// Explicit rate-limit toggle (in test mode defaults to `false` unless `BETTER_AUTH_RATE_LIMIT=1`).
    pub rate_limit_enabled: bool,
    /// Cookie cache strategy enabled flag (defaults to `true` with Compact strategy).
    pub cookie_cache_enabled: bool,
    /// Cookie prefix (defaults to `"better-auth"`).
    pub cookie_prefix: String,
}

impl ServerConfig {
    /// Builds a configuration suitable for local/offline testing with an in-memory SQLite DB.
    #[must_use]
    pub fn test_defaults(base_url: impl Into<String>) -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 0,
            base_url: Some(base_url.into().trim_end_matches('/').to_owned()),
            secret: DEFAULT_TEST_SECRET.to_owned(),
            db_path: ":memory:".to_owned(),
            trusted_origins: Vec::new(),
            stripe_webhook_secret: DEFAULT_TEST_STRIPE_WEBHOOK_SECRET.to_owned(),
            stripe_secret_key: None,
            test_mode: true,
            rate_limit_enabled: false,
            cookie_cache_enabled: true,
            cookie_prefix: "better-auth".to_owned(),
        }
    }

    /// Loads configuration from process environment variables.
    ///
    /// # Errors
    ///
    /// Fails if `BETTER_AUTH_PORT`/`PORT` cannot be parsed as a `u16`, or if
    /// `BETTER_AUTH_SECRET` is missing when `BETTER_AUTH_TEST_MODE` is not enabled.
    pub fn from_env() -> Result<Self> {
        let host = non_empty_env("BETTER_AUTH_HOST").unwrap_or_else(|| "127.0.0.1".to_owned());

        let port_raw = non_empty_env("BETTER_AUTH_PORT").or_else(|| non_empty_env("PORT"));
        let port = match port_raw {
            Some(raw) => raw
                .parse::<u16>()
                .with_context(|| format!("invalid BETTER_AUTH_PORT/PORT value: {raw}"))?,
            None => 3000,
        };

        let test_mode = parse_bool_env("BETTER_AUTH_TEST_MODE");

        let base_url =
            non_empty_env("BETTER_AUTH_URL").map(|url| url.trim_end_matches('/').to_owned());

        let secret = match non_empty_env("BETTER_AUTH_SECRET") {
            Some(secret) => secret,
            None if test_mode => DEFAULT_TEST_SECRET.to_owned(),
            None => bail!(
                "BETTER_AUTH_SECRET environment variable is required when BETTER_AUTH_TEST_MODE is not enabled"
            ),
        };

        let db_path = non_empty_env("BETTER_AUTH_DB_PATH").unwrap_or_else(|| ":memory:".to_owned());

        let trusted_origins = non_empty_env("BETTER_AUTH_TRUSTED_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let stripe_webhook_secret = match non_empty_env("BETTER_AUTH_STRIPE_WEBHOOK_SECRET") {
            Some(secret) => secret,
            None if test_mode => DEFAULT_TEST_STRIPE_WEBHOOK_SECRET.to_owned(),
            None => String::new(),
        };

        let stripe_secret_key = non_empty_env("BETTER_AUTH_STRIPE_SECRET_KEY")
            .or_else(|| non_empty_env("STRIPE_SECRET_KEY"));

        let rate_limit_enabled = if test_mode {
            parse_bool_env("BETTER_AUTH_RATE_LIMIT")
        } else {
            non_empty_env("BETTER_AUTH_RATE_LIMIT")
                .map(|v| is_truthy_str(&v))
                .unwrap_or(true)
        };

        Ok(Self {
            host,
            port,
            base_url,
            secret,
            db_path,
            trusted_origins,
            stripe_webhook_secret,
            stripe_secret_key,
            test_mode,
            rate_limit_enabled,
            cookie_cache_enabled: true,
            cookie_prefix: "better-auth".to_owned(),
        })
    }

    /// Resolves the effective `base_url` given the bound socket address.
    #[must_use]
    pub fn resolve_base_url(&self, bound_addr: std::net::SocketAddr) -> String {
        self.base_url
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http://{bound_addr}"))
    }

    /// Returns a copy of this configuration with its resolved `base_url` populated.
    #[must_use]
    pub fn with_resolved_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into().trim_end_matches('/').to_owned());
        self
    }

    /// Returns the resolved base URL, falling back to `http://{host}:{port}`.
    #[must_use]
    pub fn effective_base_url(&self) -> String {
        self.base_url
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http://{}:{}", self.host, self.port))
    }

    /// Builds the deduplicated list of trusted origins (always including `base_url`).
    #[must_use]
    pub fn all_trusted_origins(&self, base_url: &str) -> Vec<String> {
        let mut origins = vec![base_url.trim_end_matches('/').to_owned()];
        for origin in &self.trusted_origins {
            let trimmed = origin.trim().trim_end_matches('/').to_owned();
            if !trimmed.is_empty() && !origins.contains(&trimmed) {
                origins.push(trimmed);
            }
        }
        origins
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn is_truthy_str(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

fn parse_bool_env(name: &str) -> bool {
    non_empty_env(name).is_some_and(|v| is_truthy_str(&v))
}
