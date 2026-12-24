use std::collections::HashMap;

/// A read-only view of environment variables.
///
/// The free functions of this module read the process environment. `Env` lets
/// the same rules apply to variables that come from somewhere else, such as a
/// host that exposes them through its own API.
#[derive(Debug, Clone, Default)]
pub struct Env {
    /// `None` reads the process environment.
    vars: Option<HashMap<String, String>>,
}

impl Env {
    /// The environment of the current process.
    pub const fn process() -> Self {
        Self { vars: None }
    }

    /// An environment made of the given variables.
    pub fn from_vars<K: Into<String>, V: Into<String>>(
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        Self {
            vars: Some(
                vars.into_iter()
                    .map(|(key, value)| (key.into(), value.into()))
                    .collect(),
            ),
        }
    }

    /// The first source that is available, or an empty environment.
    ///
    /// Only that source is read. Its missing variables are not looked up in the
    /// ones after it.
    pub fn first_available(sources: impl IntoIterator<Item = Option<Env>>) -> Self {
        sources
            .into_iter()
            .flatten()
            .next()
            .unwrap_or_else(|| Self {
                vars: Some(HashMap::new()),
            })
    }

    /// Reads a variable.
    pub fn get(&self, key: &str) -> Option<String> {
        match &self.vars {
            Some(vars) => vars.get(key).cloned(),
            None => std::env::var(key).ok(),
        }
    }

    /// Whether a variable is set, even to an empty string.
    pub fn contains(&self, key: &str) -> bool {
        match &self.vars {
            Some(vars) => vars.contains_key(key),
            None => std::env::var_os(key).is_some(),
        }
    }

    /// Reads a flag: `0`, and `false` in any casing, are false, and an unset or
    /// empty variable yields `fallback`.
    pub fn get_bool(&self, key: &str, fallback: bool) -> bool {
        match self.get(key) {
            Some(value) if !value.is_empty() => {
                value != "0" && !value.eq_ignore_ascii_case("false")
            }
            _ => fallback,
        }
    }

    /// `NODE_ENV`, or an empty string.
    pub fn node_env(&self) -> String {
        self.get("NODE_ENV").unwrap_or_default()
    }

    /// Whether `NODE_ENV` is `production`.
    pub fn is_production(&self) -> bool {
        self.node_env() == "production"
    }

    /// Whether `NODE_ENV` is `dev` or `development`.
    pub fn is_development(&self) -> bool {
        matches!(self.node_env().as_str(), "dev" | "development")
    }

    /// Whether `NODE_ENV` is `test`, or `TEST` is set to anything but `false`.
    pub fn is_test(&self) -> bool {
        self.node_env() == "test"
            || self
                .get("TEST")
                .is_some_and(|value| !value.is_empty() && value != "false")
    }
}

/// Reads a variable of the process environment.
pub fn env_var(key: &str) -> Option<String> {
    Env::process().get(key)
}

/// Reads a variable of the process environment, or returns `fallback`.
pub fn env_var_or(key: &str, fallback: &str) -> String {
    env_var(key).unwrap_or_else(|| fallback.to_owned())
}

/// Reads a flag of the process environment. See [`Env::get_bool`].
pub fn boolean_env_var(key: &str, fallback: bool) -> bool {
    Env::process().get_bool(key, fallback)
}

/// `NODE_ENV` of the process, or an empty string.
pub fn node_env() -> String {
    Env::process().node_env()
}

/// Whether the process runs with `NODE_ENV=production`.
pub fn is_production() -> bool {
    Env::process().is_production()
}

/// Whether the process runs with `NODE_ENV=development` or `NODE_ENV=dev`.
pub fn is_development() -> bool {
    Env::process().is_development()
}

/// Whether the process runs with `NODE_ENV=test` or `TEST` set.
pub fn is_test() -> bool {
    Env::process().is_test()
}

/// The environment variables Better Auth reads.
pub mod vars {
    use super::{env_var, env_var_or};

    /// `BETTER_AUTH_SECRET`.
    pub fn better_auth_secret() -> Option<String> {
        env_var("BETTER_AUTH_SECRET")
    }

    /// `BETTER_AUTH_SECRETS`, a list like `2:new-secret,1:old-secret`.
    pub fn better_auth_secrets() -> Option<String> {
        env_var("BETTER_AUTH_SECRETS")
    }

    /// `AUTH_SECRET`.
    pub fn auth_secret() -> Option<String> {
        env_var("AUTH_SECRET")
    }

    /// `BETTER_AUTH_TELEMETRY`.
    pub fn better_auth_telemetry() -> Option<String> {
        env_var("BETTER_AUTH_TELEMETRY")
    }

    /// `BETTER_AUTH_TELEMETRY_ID`.
    pub fn better_auth_telemetry_id() -> Option<String> {
        env_var("BETTER_AUTH_TELEMETRY_ID")
    }

    /// `NODE_ENV`, `development` by default.
    pub fn node_env() -> String {
        env_var_or("NODE_ENV", "development")
    }

    /// `PACKAGE_VERSION`, `0.0.0` by default.
    pub fn package_version() -> String {
        env_var_or("PACKAGE_VERSION", "0.0.0")
    }

    /// `BETTER_AUTH_TELEMETRY_ENDPOINT`, or the one set at compile time.
    pub fn better_auth_telemetry_endpoint() -> Option<String> {
        env_var("BETTER_AUTH_TELEMETRY_ENDPOINT")
            .or_else(|| option_env!("BETTER_AUTH_TELEMETRY_ENDPOINT").map(str::to_owned))
    }
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/env/env-impl.test.ts`. The sources that
    //! file stubs as globals are passed to [`Env::first_available`].

    use super::*;

    fn production() -> Option<Env> {
        Some(Env::from_vars([("NODE_ENV", "production")]))
    }

    #[test]
    fn detects_production_from_the_process_environment() {
        let env = Env::first_available([production(), None, None]);
        assert_eq!(env.node_env(), "production");
        assert!(env.is_production());
    }

    /// Falling back to development defaults here would accept the default
    /// secret and skip rate limiting in production.
    #[test]
    fn detects_production_from_a_host_api_when_the_process_has_no_environment() {
        let env = Env::first_available([None, production(), None]);
        assert_eq!(env.node_env(), "production");
        assert!(env.is_production());
    }

    #[test]
    fn detects_production_from_a_shimmed_source() {
        let env = Env::first_available([None, None, production()]);
        assert_eq!(env.node_env(), "production");
        assert!(env.is_production());
    }

    #[test]
    fn is_not_production_when_no_source_reports_production() {
        for env in [
            Env::first_available([Some(Env::from_vars::<String, String>([])), production()]),
            Env::first_available([]),
        ] {
            assert_eq!(env.node_env(), "");
            assert!(!env.is_production());
            assert!(!env.is_development());
        }
    }

    #[test]
    fn reads_flags() {
        let env = Env::from_vars([("ON", "1"), ("OFF", "0"), ("NO", "False"), ("EMPTY", "")]);
        assert!(env.get_bool("ON", false));
        assert!(!env.get_bool("OFF", true));
        assert!(!env.get_bool("NO", true));
        assert!(env.get_bool("EMPTY", true));
        assert!(!env.get_bool("MISSING", false));
    }
}
