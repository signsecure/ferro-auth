//! Creating the auth context from the options.

pub mod helpers;
mod hook_spans;
pub mod store_capabilities;

use std::sync::Arc;

use better_auth_adapters::{InternalAdapterImpl, MemoryDb, SqliteAdapter};
use better_auth_core::db::adapter::DbAdapter;
use better_auth_core::db::schema_check::{runtime_schema_check_for, schema_check_for};
use better_auth_core::env::Env;
use better_auth_core::error::{BetterAuthError, Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, BaseUrlConfig, BetterAuthOptions, DEFAULT_SECRET, DatabaseOption,
    GenerateId, PasswordVerification, SourcedDatabaseHooks,
};
use better_auth_crypto::{hash_password, verify_password};
use better_auth_telemetry::{TelemetryContext, create_telemetry};
use better_auth_utils::find_invalid_trusted_proxies;
use better_auth_utils::url::get_origin;

use crate::api::check_endpoint_conflicts;
use crate::api::middlewares::origin_check::CouplingWarning;
use crate::api::rate_limiter::RateLimiterState;
use crate::cookies::{create_cookie_getter, get_cookies};
use helpers::{RuntimeEnv, get_base_url, get_trusted_origins, get_trusted_providers, is_dynamic};
use hook_spans::with_spans;

/// How an instance is set up.
#[derive(Clone, Default)]
pub(crate) struct Setup {
    /// The database the instance opens itself.
    pub sqlite: Option<SqliteAdapter>,
    /// The environment variables, by default those of the process.
    pub env: Option<Env>,
    /// Leaves out migrations.
    pub is_minimal: bool,
}

const NO_MIGRATIONS_IN_MINIMAL: &str = "Migrations are not supported in 'better-auth/minimal'. Please use 'better-auth' for migration support.";
const NO_DIRECT_DATABASE_IN_MINIMAL: &str = "Direct database connection requires Kysely. Please use `better-auth` instead of `better-auth/minimal`, or provide an adapter (drizzleAdapter, prismaAdapter, etc.)";
const NO_DATABASE_TO_MIGRATE: &str = "Database is not provided or it's an adapter. Migrations are only supported with a database instance.";

fn misconfigured(message: impl Into<String>) -> Error {
    BetterAuthError::new(message.into()).into()
}

fn create_adapter(options: &Arc<BetterAuthOptions>, setup: &Setup) -> Result<Arc<dyn DbAdapter>> {
    if let Some(sqlite) = &setup.sqlite {
        if setup.is_minimal {
            return Err(misconfigured(NO_DIRECT_DATABASE_IN_MINIMAL));
        }
        return Ok(sqlite.adapter(options.clone())?);
    }
    match &options.database {
        Some(DatabaseOption::Factory(create)) => create(options.clone()),
        Some(DatabaseOption::Adapter(adapter)) => Ok(adapter.clone()),
        Some(DatabaseOption::D1(_)) if setup.is_minimal => {
            Err(misconfigured(NO_DIRECT_DATABASE_IN_MINIMAL))
        }
        Some(DatabaseOption::D1(_)) => Err(misconfigured("Failed to initialize database adapter")),
        None => Ok(MemoryDb::default().adapter(options.clone())?),
    }
}

fn run_migrations(options: &Arc<BetterAuthOptions>, setup: &Setup) -> AsyncCallback<()> {
    let options = options.clone();
    let setup = setup.clone();
    AsyncCallback::from_async(move |()| {
        let options = options.clone();
        let setup = setup.clone();
        async move {
            if setup.is_minimal {
                return Err(misconfigured(NO_MIGRATIONS_IN_MINIMAL));
            }
            match &setup.sqlite {
                Some(sqlite) => sqlite.migrate(&options).await,
                None => Err(misconfigured(NO_DATABASE_TO_MIGRATE)),
            }
        }
    })
}

/// Password hashing takes long enough to hold up other tasks.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::result::Result<T, better_auth_crypto::CryptoError> + Send + 'static,
) -> Result<T> {
    let result = tokio::task::spawn_blocking(f).await;
    result.map_err(Error::other)?.map_err(Error::other)
}

fn check_options(options: &BetterAuthOptions, adapter: &dyn DbAdapter) -> Result<()> {
    let logger = options.logger.clone().unwrap_or_default();
    if let Some(BaseUrlConfig::Dynamic(config)) = &options.base_url
        && config.allowed_hosts.is_empty()
    {
        return Err(misconfigured(
            "baseURL.allowedHosts cannot be empty. Provide at least one allowed host pattern (e.g., [\"myapp.com\", \"*.vercel.app\"]).",
        ));
    }
    let disables_ids = matches!(
        options.advanced.database.generate_id,
        Some(GenerateId::Disabled)
    );
    if adapter.id() == "memory" && disables_ids {
        logger.error(
            "[better-auth] Misconfiguration detected.\nYou are using the memory DB with generateId: false.\nThis will cause no id to be generated for any model.\nMost of the features of Better Auth will not work correctly.",
            &[],
        );
    }
    if let Some(proxies) = &options.advanced.ip_address.trusted_proxies {
        let invalid = find_invalid_trusted_proxies(proxies);
        if !invalid.is_empty() {
            logger.warn(
                &format!(
                    "Ignoring invalid `advanced.ipAddress.trustedProxies` entries: {}. Each entry must be an IP address or CIDR range.",
                    invalid.join(", ")
                ),
                &[],
            );
        }
    }
    Ok(())
}

/// Refuses to serve a release build with the secret that everyone knows, which
/// takes the place of one that was not configured. With it anyone could sign
/// cookies.
fn check_secret(secret: &str, env: &Env, is_release: bool) -> Result<()> {
    if !is_release || secret != DEFAULT_SECRET || env.is_test() || env.is_development() {
        return Ok(());
    }
    Err(misconfigured(
        "No secret is configured. Release builds do not fall back to the default secret, since it is public. Set the `secret` option or `BETTER_AUTH_SECRET`. To use the default secret for local development, set `NODE_ENV=development`.",
    ))
}

/// Zero counts as unset for these options, as it does upstream.
fn drop_zeros(options: &mut BetterAuthOptions) {
    fn clear<T: PartialEq + Default>(value: &mut Option<T>) {
        if value.as_ref().is_some_and(|value| *value == T::default()) {
            *value = None;
        }
    }
    clear(&mut options.rate_limit.window);
    clear(&mut options.rate_limit.max);
    clear(&mut options.email_and_password.min_password_length);
    clear(&mut options.email_and_password.max_password_length);
}

/// Creates the context every request of an instance shares.
pub(crate) async fn create_auth_context(
    mut options: BetterAuthOptions,
    setup: Setup,
) -> Result<AuthContext> {
    let env = setup.env.clone().unwrap_or_else(Env::process);
    drop_zeros(&mut options);
    let adapter = create_adapter(&Arc::new(options.clone()), &setup)?;
    if setup.sqlite.is_some() {
        // Tells everyone who asks that there is a database.
        options.database = Some(DatabaseOption::Adapter(adapter.clone()));
    }
    check_options(&options, &*adapter)?;

    let base_url = if is_dynamic(&options) {
        None
    } else {
        let base_url = get_base_url(&options, None, &env)?;
        if base_url.is_none() {
            options.logger.clone().unwrap_or_default().warn("[better-auth] Base URL is not set. Set the baseURL option or BETTER_AUTH_URL env, or use a dynamic baseURL with allowedHosts for multi-host setups. Without it the origin is derived from the incoming request, and callbacks and redirects may not work correctly.", &[]);
        }
        let origin = base_url.as_deref().and_then(get_origin);
        options.base_url = Some(BaseUrlConfig::Static(origin.unwrap_or_default()));
        base_url
    };
    options.base_path = Some(helpers::base_path(&options).to_owned());

    let mut context = AuthContext::new_with_env(Arc::new(options), adapter, &env)?;
    check_secret(&context.secret.0, &env, !cfg!(debug_assertions))?;
    context.extensions.insert(RuntimeEnv(env.clone()));
    context.extensions.insert(RateLimiterState::default());
    context.extensions.insert(CouplingWarning::default());
    context.base_url = base_url.unwrap_or_default();
    check_endpoint_conflicts(&context.options.plugins, &context.logger);
    let is_production = env.is_production();
    context.auth_cookies = get_cookies(&context.options, is_production)?;
    context.create_auth_cookie = Some(create_cookie_getter(&context.options, is_production)?);
    context.trusted_origins = get_trusted_origins(&context.options, None, &env).await?;
    context.trusted_providers = get_trusted_providers(&context.options, None).await?;
    let password = &mut context.password;
    password.hash.get_or_insert_with(|| {
        AsyncCallback::from_async(|password: String| blocking(move || hash_password(&password)))
    });
    password.verify.get_or_insert_with(|| {
        AsyncCallback::from_async(|PasswordVerification { hash, password }| {
            blocking(move || verify_password(&hash, &password))
        })
    });
    let telemetry = TelemetryContext {
        adapter: Some(context.adapter.id().to_owned()),
        database: Some(match &setup.sqlite {
            Some(_) => "sqlite".into(),
            None => "adapter".into(),
        }),
        env: Some(env),
        ..Default::default()
    };
    let telemetry = create_telemetry(&context.options, Some(telemetry)).await;
    context.publish_telemetry = Some(telemetry.into_core_callback());
    // Plugins may write to the database while they start, which the hooks of
    // the options have to see.
    let hooks_of_options = SourcedDatabaseHooks {
        source: "user".into(),
        hooks: context.options.database_hooks.clone(),
    };
    let hooks = vec![with_spans(hooks_of_options, &context.options)];
    set_internal_adapter(&mut context, hooks);
    context.run_migrations = Some(run_migrations(&context.options, &setup));

    let hooks = context.init_plugins().await?;
    let hooks = hooks
        .into_iter()
        .map(|sourced| with_spans(sourced, &context.options))
        .collect();
    set_internal_adapter(&mut context, hooks);
    context.run_migrations = Some(run_migrations(&context.options, &setup));
    context.check_schema = runtime_schema_check_for(&context.adapter);
    context.explicit_schema_check = schema_check_for(&context.adapter);
    log_missing_schema_check(&context);
    Ok(context)
}

fn set_internal_adapter(
    context: &mut AuthContext,
    hooks: Vec<better_auth_core::types::DatabaseHooks>,
) {
    let adapter = InternalAdapterImpl::new(context.adapter.clone(), context.options.clone());
    context.internal_adapter = Some(Arc::new(adapter.with_hooks(hooks)));
}

fn log_missing_schema_check(context: &AuthContext) {
    let validate = context.options.advanced.database.validate_schema;
    if context.check_schema.is_some() || validate == Some(false) {
        return;
    }
    let message = format!(
        "Schema validation is not available for adapter \"{}\". Skipping schema validation. Database operations will proceed normally.",
        context.adapter.id()
    );
    if validate == Some(true) {
        context.logger.warn(&message, &[]);
    } else {
        context.logger.debug(&message, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [(&str, &str); 0] = [];

    #[test]
    fn release_builds_need_a_secret() {
        let production = Env::from_vars([("NODE_ENV", "production")]);
        for env in [Env::from_vars(NONE), production] {
            let error = check_secret(DEFAULT_SECRET, &env, true).unwrap_err();
            assert!(error.to_string().contains("BETTER_AUTH_SECRET"), "{error}");
            check_secret("a-secret-of-at-least-32-characters", &env, true).unwrap();
        }
    }

    #[test]
    fn the_default_secret_is_for_tests_and_development() {
        for variable in [
            ("NODE_ENV", "test"),
            ("TEST", "1"),
            ("NODE_ENV", "development"),
        ] {
            check_secret(DEFAULT_SECRET, &Env::from_vars([variable]), true).unwrap();
        }
        check_secret(DEFAULT_SECRET, &Env::from_vars(NONE), false).unwrap();
    }
}
