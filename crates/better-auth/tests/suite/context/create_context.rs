//! Ported from `context/create-context.test.ts`.
//!
//! The JWT plugin lives in another crate, so a stand-in makes its checks. The
//! environment is passed in instead of being changed for the whole process.

use std::sync::Arc;
use std::time::Duration;

use better_auth::BetterAuthBuilder;
use better_auth_adapters::SqliteAdapter;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::SecondaryStorage;
use better_auth_core::env::{Env, LogLevel};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthRequest, BetterAuthOptions, Callback, CookieCacheStrategy,
    DEFAULT_SECRET, DatabaseHooks, EmailAndPasswordOptions, GenerateId, HookDecision, HttpMethod,
    PartialBetterAuthOptions, PasswordVerification, Plugin, PluginInit, RateLimitStorageKind,
    RefreshCacheOption, SkipOriginCheck, SocialProvider, StoreStateStrategy, TrustedProviders,
};
use better_auth_social_providers::providers::{DiscordOptions, GitHubOptions, GoogleOptions};
use better_auth_social_providers::{
    ProviderConfig, SocialProvidersConfig, create_social_providers,
};
use http::HeaderMap;
use serde_json::{Value, json};

use crate::common::{
    Altered, Calls, Logs, TestPlugin, TestStorage, create_user, credentials, endpoint, error_of,
    instance, options, trusting,
};

const URL: &str = "http://localhost:3000";

async fn try_init_in(
    vars: &[(&str, &str)],
    change: impl FnOnce(&mut BetterAuthOptions),
) -> Result<Arc<AuthContext>> {
    let env = Env::from_vars([("NODE_ENV", "test")].iter().chain(vars).copied());
    let options = options(change);
    BetterAuthBuilder::new(options)
        .env(env)
        .build()
        .context()
        .await
}

/// The context of an instance without a database.
async fn try_init(change: impl FnOnce(&mut BetterAuthOptions)) -> Result<Arc<AuthContext>> {
    let with_url = |options: &mut BetterAuthOptions| {
        options.base_url = Some(URL.into());
        change(options);
    };
    try_init_in(&[], with_url).await
}

async fn init(change: impl FnOnce(&mut BetterAuthOptions)) -> Arc<AuthContext> {
    try_init(change).await.unwrap()
}

async fn init_with_database(change: impl FnOnce(&mut BetterAuthOptions)) -> Arc<AuthContext> {
    let options = options(|options| {
        options.base_url = Some(URL.into());
        change(options);
    });
    let auth = BetterAuthBuilder::new(options)
        .env(Env::from_vars([("NODE_ENV", "test")]))
        .sqlite(SqliteAdapter::in_memory().unwrap())
        .build();
    auth.context().await.unwrap()
}

/// A plugin that changes the context.
fn patching(
    id: &str,
    patch: impl Fn(&mut AuthContext) + Clone + Send + Sync + 'static,
) -> Arc<dyn Plugin> {
    let init = move |_: &AuthContext| {
        let patch = patch.clone();
        Ok(PluginInit {
            context: Some(Box::new(move |context: &mut AuthContext| patch(context))),
            options: None,
        })
    };
    TestPlugin::new(id).init(init).build()
}

/// A plugin that has defaults for the options.
fn defaulting(
    id: &str,
    change: impl Fn(&mut PartialBetterAuthOptions) + Send + Sync + 'static,
) -> Arc<dyn Plugin> {
    let init = move |_: &AuthContext| {
        let mut options = PartialBetterAuthOptions::default();
        change(&mut options);
        Ok(PluginInit {
            context: None,
            options: Some(options),
        })
    };
    TestPlugin::new(id).init(init).build()
}

/// A plugin that notes when its async init starts and ends.
fn slow(id: &str, order: &Calls<String>, delay: u64) -> Arc<dyn Plugin> {
    let mut plugin = TestPlugin::new(id);
    let (id, order) = (id.to_owned(), order.clone());
    plugin.init = Some(AsyncCallback::from_async(move |_| {
        let (id, order) = (id.clone(), order.clone());
        async move {
            order.push(format!("{id}-start"));
            tokio::time::sleep(Duration::from_millis(delay)).await;
            order.push(format!("{id}-end"));
            Ok(PluginInit::default())
        }
    }));
    plugin.build()
}

/// A plugin that notes when it is initialized.
fn quick(id: &str, order: &Calls<String>) -> Arc<dyn Plugin> {
    let (name, order) = (id.to_owned(), order.clone());
    let init = move |_: &AuthContext| {
        order.push(name.clone());
        Ok(PluginInit::default())
    };
    TestPlugin::new(id).init(init).build()
}

fn serving(id: &str, path: &str, method: HttpMethod) -> Arc<dyn Plugin> {
    let handler = |_| async { Ok(json!({ "ok": true })) };
    TestPlugin::new(id)
        .endpoint(id, endpoint(path, method, handler))
        .build()
}

fn storage() -> Option<Arc<dyn SecondaryStorage>> {
    Some(Arc::new(TestStorage::new()))
}

fn provider<'a>(context: &'a AuthContext, id: &str) -> Option<&'a Arc<dyn SocialProvider>> {
    context.social_providers.iter().find(|it| it.id() == id)
}

async fn github_provider() -> Vec<Arc<dyn SocialProvider>> {
    let config = SocialProvidersConfig {
        github: Some(GitHubOptions::from(credentials()).into()),
        ..Default::default()
    };
    create_social_providers(config).await.unwrap()
}

#[tokio::test]
async fn should_infer_the_base_url_from_env() {
    let vars = [("BETTER_AUTH_URL", "http://localhost:5147")];
    let context = try_init_in(&vars, |_| {}).await.unwrap();
    assert_eq!(base_url_option(&context), "http://localhost:5147");
    assert_eq!(context.base_url, "http://localhost:5147/api/auth");
}

/// The base URL in the options, as a string.
fn base_url_option(context: &AuthContext) -> &str {
    use better_auth_core::types::BaseUrlConfig;
    match &context.options.base_url {
        Some(BaseUrlConfig::Static(url)) => url,
        other => panic!("not a static base URL: {other:?}"),
    }
}

#[tokio::test]
async fn should_respect_base_path() {
    let context = init(|options| {
        options.base_path = Some("/custom-path".into());
        options.base_url = Some("http://localhost:5147".into());
    })
    .await;
    assert_eq!(context.base_url, "http://localhost:5147/custom-path");
}

#[tokio::test]
async fn should_work_with_base_path() {
    let test = instance(|options| options.base_path = Some("/custom-path".into())).await;
    let response = test.get("/ok").await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.json()["ok"], true);
    let request = http::Request::get("http://localhost:3000/custom-path/ok");
    let response = test
        .auth
        .handler(request.body(Default::default()).unwrap())
        .await;
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn should_execute_plugins_init() {
    let calls = Calls::new();
    let recorded = calls.clone();
    let context = init(|options| {
        let init = move |context: &AuthContext| {
            recorded.push(context.base_url.clone());
            let patch = |context: &mut AuthContext| context.base_url = "http://test.test".into();
            Ok(PluginInit {
                context: Some(Box::new(patch)),
                options: None,
            })
        };
        options.plugins = vec![TestPlugin::new("test").init(init).build()];
    })
    .await;
    assert_eq!(calls.all(), ["http://localhost:3000/api/auth"]);
    assert_eq!(context.base_url, "http://test.test");
}

#[tokio::test]
async fn should_work_with_custom_path() {
    let context = init(|options| options.base_path = Some("/custom-path".into())).await;
    assert_eq!(context.base_url, "http://localhost:3000/custom-path");
}

fn enabling_passwords() -> Arc<dyn Plugin> {
    defaulting("test-plugin", |options| {
        options.email_and_password.enabled = Some(true);
    })
}

#[tokio::test]
async fn should_allow_plugins_to_set_config_values() {
    let context = init(|options| options.plugins = vec![enabling_passwords()]).await;
    assert_eq!(context.options.email_and_password.enabled, Some(true));
}

#[tokio::test]
async fn should_not_allow_plugins_to_set_config_values_if_they_are_set_in_the_main_config() {
    let context = init(|options| {
        options.email_and_password.enabled = Some(false);
        options.plugins = vec![enabling_passwords()];
    })
    .await;
    assert_eq!(context.options.email_and_password.enabled, Some(false));
}

#[tokio::test]
async fn should_properly_pass_modified_context_from_one_plugin_to_another() {
    let github = github_provider().await;
    let mock: Arc<dyn SocialProvider> = Arc::new(Altered {
        id: Some("test-oauth-provider"),
        ..Altered::new(github[0].clone())
    });
    let seen = Calls::new();
    let recorded = seen.clone();
    let context = init(|options| {
        options.social_providers = github;
        let add = move |context: &mut AuthContext| {
            context.social_providers.insert(0, mock.clone());
        };
        let look = move |context: &AuthContext| {
            recorded.push(context.social_providers.len());
            Ok(PluginInit::default())
        };
        options.plugins = vec![
            patching("test-oauth-plugin", add),
            TestPlugin::new("test-oauth-plugin-2").init(look).build(),
        ];
    })
    .await;
    assert_eq!(seen.all(), [2]);
    assert_eq!(context.social_providers.len(), 2);
    let added = provider(&context, "test-oauth-provider").unwrap();
    assert!(added.supports_token_refresh());
    assert!(provider(&context, "github").is_some());
}

#[tokio::test]
async fn should_init_async_plugin() {
    let mut plugin = TestPlugin::new("test-async");
    plugin.init = Some(AsyncCallback::from_async(|_| async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let patch = |context: &mut AuthContext| context.base_url = "http://async.test".into();
        Ok(PluginInit {
            context: Some(Box::new(patch)),
            options: None,
        })
    }));
    let context = init(|options| options.plugins = vec![plugin.build()]).await;
    assert_eq!(context.base_url, "http://async.test");
}

async fn resolved(url: &str, path: Option<&str>) -> String {
    let context = init(|options| {
        options.base_url = Some(url.into());
        options.base_path = path.map(Into::into);
    })
    .await;
    context.base_url.clone()
}

#[tokio::test]
async fn handles_empty_base_path() {
    let url = resolved("http://localhost:5147/", Some("")).await;
    assert_eq!(url, "http://localhost:5147");
}

#[tokio::test]
async fn handles_root_base_path() {
    let url = resolved("http://localhost:5147/", Some("/")).await;
    assert_eq!(url, "http://localhost:5147");
}

#[tokio::test]
async fn normalizes_trailing_slashes_with_default_path() {
    let url = resolved("http://localhost:5147////", None).await;
    assert_eq!(url, "http://localhost:5147/api/auth");
}

mod secret_management {
    use super::*;

    #[tokio::test]
    async fn should_use_the_secret_option_as_highest_priority() {
        let secret = "options-secret-that-is-long-enough-for-validation";
        let vars = [(
            "BETTER_AUTH_SECRET",
            "env-secret-that-is-long-enough-for-validation-test",
        )];
        let context = try_init_in(&vars, |options| options.secret = Some(secret.into()));
        assert_eq!(context.await.unwrap().secret.0, secret);
    }

    #[tokio::test]
    async fn should_use_better_auth_secret_from_env() {
        let secret = "better-auth-secret-that-is-long-enough-for-validation";
        let context = try_init_in(&[("BETTER_AUTH_SECRET", secret)], |_| {}).await;
        assert_eq!(context.unwrap().secret.0, secret);
    }

    #[tokio::test]
    async fn should_fall_back_to_auth_secret_from_env() {
        let secret = "auth-secret-that-is-long-enough-for-validation-test";
        let context = try_init_in(&[("AUTH_SECRET", secret)], |_| {}).await;
        assert_eq!(context.unwrap().secret.0, secret);
    }
}

mod session_configuration {
    use super::*;

    const REFRESH_WARNING: &str = "`session.cookieCache.refreshCache` is enabled while `database` or `secondaryStorage` is configured";

    #[tokio::test]
    async fn should_use_default_session_values() {
        let session = init(|_| {}).await.session_config.clone();
        assert_eq!(session.update_age, 24 * 60 * 60);
        assert_eq!(session.expires_in, 60 * 60 * 24 * 7);
        assert_eq!(session.fresh_age, 60 * 60 * 24);
    }

    #[tokio::test]
    async fn should_allow_a_fresh_age_of_0() {
        let context = init(|options| options.session.fresh_age = Some(0)).await;
        assert_eq!(context.session_config.fresh_age, 0);
    }

    #[tokio::test]
    async fn should_not_refresh_the_cookie_when_undefined() {
        let context = init_with_database(|_| {}).await;
        assert_eq!(context.session_config.cookie_refresh_update_age, None);
    }

    #[tokio::test]
    async fn should_refresh_the_cookie_when_no_database_is_provided() {
        let context = init(|_| {}).await;
        assert!(context.session_config.cookie_refresh_update_age.is_some());
    }

    async fn update_age(refresh: RefreshCacheOption, max_age: Option<i64>) -> Option<i64> {
        let context = init(|options| {
            options.session.cookie_cache.refresh_cache = Some(refresh);
            options.session.cookie_cache.max_age = max_age;
        })
        .await;
        context.session_config.cookie_refresh_update_age
    }

    #[tokio::test]
    async fn should_not_refresh_the_cookie_when_explicitly_false() {
        assert_eq!(
            update_age(RefreshCacheOption::Enabled(false), None).await,
            None
        );
    }

    #[tokio::test]
    async fn should_calculate_update_age_as_20_percent_of_max_age() {
        let age = update_age(RefreshCacheOption::Enabled(true), Some(1000)).await;
        assert_eq!(age, Some(200));
    }

    #[tokio::test]
    async fn should_not_refresh_the_cookie_and_warn_with_a_database() {
        let logs = Logs::new();
        let context = init_with_database(|options| {
            options.logger = Some(logs.logger_at(Some(LogLevel::Warn)));
            options.session.cookie_cache.refresh_cache = Some(RefreshCacheOption::Enabled(true));
        })
        .await;
        assert_eq!(context.session_config.cookie_refresh_update_age, None);
        assert!(
            logs.warnings()
                .iter()
                .any(|it| it.contains(REFRESH_WARNING))
        );
    }

    #[tokio::test]
    async fn should_not_refresh_the_cookie_and_warn_with_secondary_storage() {
        let logs = Logs::new();
        let context = init(|options| {
            options.logger = Some(logs.logger_at(Some(LogLevel::Warn)));
            options.secondary_storage = storage();
            options.session.cookie_cache.refresh_cache = Some(RefreshCacheOption::Enabled(true));
        })
        .await;
        assert_eq!(context.session_config.cookie_refresh_update_age, None);
        assert!(
            logs.warnings()
                .iter()
                .any(|it| it.contains(REFRESH_WARNING))
        );
    }

    #[tokio::test]
    async fn should_use_the_default_max_age_for_the_calculation_in_stateless_mode() {
        let age = update_age(RefreshCacheOption::Enabled(true), None).await;
        assert_eq!(age, Some(120_960));
    }

    #[tokio::test]
    async fn should_use_a_custom_update_age() {
        let age = update_age(RefreshCacheOption::UpdateAge(Some(500)), None).await;
        assert_eq!(age, Some(500));
    }

    /// The checks of `jwt({ sessionCookieCache: true })`.
    fn signing_the_cookie_cache(signs_remotely: bool, grace_period: i64) -> Arc<dyn Plugin> {
        let init = move |context: &AuthContext| {
            let cache = &context.options.session.cookie_cache;
            if cache.strategy != Some(CookieCacheStrategy::Jwt) {
                return Err(Error::msg(
                    "`jwt({ sessionCookieCache: true })` requires `session.cookieCache.strategy = \"jwt\"`.",
                ));
            }
            if signs_remotely {
                return Err(Error::msg(
                    "`jwt({ sessionCookieCache: true })` requires locally managed JWT plugin keys and does not support `jwt.sign`.",
                ));
            }
            let max_age = cache.max_age.unwrap_or(300);
            if max_age > grace_period {
                let warning = format!(
                    "`session.cookieCache.maxAge` ({max_age}s) exceeds the JWT plugin JWKS grace period ({grace_period}s)"
                );
                context.logger.warn(&warning, &[]);
            }
            Ok(PluginInit::default())
        };
        TestPlugin::new("jwt").init(init).build()
    }

    #[tokio::test]
    async fn should_require_the_jwt_strategy_for_jwt_plugin_signing() {
        let result = try_init(|options| {
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.strategy = Some(CookieCacheStrategy::Compact);
            options.plugins = vec![signing_the_cookie_cache(false, 300)];
        });
        let error = error_of(result.await).to_string();
        assert!(
            error.contains("requires `session.cookieCache.strategy = \"jwt\"`."),
            "{error}"
        );
    }

    #[tokio::test]
    async fn should_reject_remote_signing_for_the_cookie_cache() {
        let result = try_init(|options| {
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.strategy = Some(CookieCacheStrategy::Jwt);
            options.plugins = vec![signing_the_cookie_cache(true, 300)];
        });
        let error = error_of(result.await).to_string();
        assert!(error.contains("does not support `jwt.sign`."), "{error}");
    }

    #[tokio::test]
    async fn should_warn_when_max_age_exceeds_the_jwks_grace_period() {
        let logs = Logs::new();
        init(|options| {
            options.logger = Some(logs.logger_at(Some(LogLevel::Warn)));
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.strategy = Some(CookieCacheStrategy::Jwt);
            options.session.cookie_cache.max_age = Some(301);
            options.plugins = vec![signing_the_cookie_cache(false, 300)];
        })
        .await;
        assert!(logs.contains(
            "`session.cookieCache.maxAge` (301s) exceeds the JWT plugin JWKS grace period (300s)"
        ));
    }

    #[tokio::test]
    async fn should_allow_custom_session_timeouts() {
        let context = init(|options| {
            options.session.update_age = Some(1000);
            options.session.expires_in = Some(2000);
            options.session.fresh_age = Some(500);
        })
        .await;
        assert_eq!(context.session_config.update_age, 1000);
        assert_eq!(context.session_config.expires_in, 2000);
        assert_eq!(context.session_config.fresh_age, 500);
    }
}

mod rate_limiting {
    use super::*;

    #[tokio::test]
    async fn should_use_memory_storage_by_default() {
        let context = init(|_| {}).await;
        assert_eq!(context.rate_limit.storage, RateLimitStorageKind::Memory);
    }

    #[tokio::test]
    async fn should_use_secondary_storage_when_provided() {
        let context = init(|options| options.secondary_storage = storage()).await;
        assert_eq!(
            context.rate_limit.storage,
            RateLimitStorageKind::SecondaryStorage
        );
    }

    #[tokio::test]
    async fn should_use_default_window_and_max_values() {
        let context = init(|_| {}).await;
        assert_eq!(
            (context.rate_limit.window, context.rate_limit.max),
            (10, 100)
        );
    }

    #[tokio::test]
    async fn should_allow_custom_rate_limit_values() {
        let context = init(|options| {
            options.rate_limit.window = Some(60);
            options.rate_limit.max = Some(500);
        })
        .await;
        assert_eq!(
            (context.rate_limit.window, context.rate_limit.max),
            (60, 500)
        );
    }
}

mod security_checks {
    use super::*;

    #[tokio::test]
    async fn should_skip_origin_check_in_test_environment_by_default() {
        let context = init(|_| {}).await;
        assert_eq!(context.skip_origin_check, SkipOriginCheck::All(true));
    }

    #[tokio::test]
    async fn should_respect_explicit_disable_origin_check_setting() {
        let context = init(|options| options.advanced.disable_origin_check = Some(false)).await;
        assert_eq!(context.skip_origin_check, SkipOriginCheck::All(false));
    }

    #[tokio::test]
    async fn should_respect_disable_csrf_check_setting() {
        let context = init(|options| options.advanced.disable_csrf_check = Some(true)).await;
        assert!(context.skip_csrf_check);
    }

    #[tokio::test]
    async fn should_not_skip_csrf_check_by_default() {
        assert!(!init(|_| {}).await.skip_csrf_check);
    }
}

mod social_providers {
    use super::*;

    async fn with(config: SocialProvidersConfig) -> Arc<AuthContext> {
        let providers = create_social_providers(config).await.unwrap();
        init(|options| options.social_providers = providers).await
    }

    #[tokio::test]
    async fn should_filter_out_disabled_providers() {
        let github = ProviderConfig::Disabled(GitHubOptions::from(credentials()));
        let context = with(SocialProvidersConfig {
            github: Some(github),
            ..Default::default()
        });
        assert!(context.await.social_providers.is_empty());
    }

    #[tokio::test]
    async fn should_filter_out_null_providers() {
        let context = with(SocialProvidersConfig {
            github: None,
            google: Some(ProviderConfig::lazy(|| async { Ok(None) })),
            ..Default::default()
        });
        assert!(context.await.social_providers.is_empty());
    }

    #[tokio::test]
    async fn should_pass_disable_implicit_sign_up_to_provider() {
        let mut provider_options = credentials();
        provider_options.disable_implicit_sign_up = true;
        let context = with(SocialProvidersConfig {
            github: Some(GitHubOptions::from(provider_options).into()),
            ..Default::default()
        })
        .await;
        assert!(
            provider(&context, "github")
                .unwrap()
                .disable_implicit_sign_up()
        );
    }
}

mod trusted_origins {
    use super::*;

    #[tokio::test]
    async fn should_include_the_base_url() {
        let context = init(|_| {}).await;
        assert!(context.trusted_origins.contains(&URL.to_owned()));
    }

    #[tokio::test]
    async fn should_include_custom_trusted_origins() {
        let custom = ["http://example.com", "http://test.com"];
        let context = init(|options| options.trusted_origins = trusting(&custom)).await;
        for origin in [URL, custom[0], custom[1]] {
            assert!(
                context.trusted_origins.contains(&origin.to_owned()),
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn should_include_origins_from_env() {
        let vars = [(
            "BETTER_AUTH_TRUSTED_ORIGINS",
            "http://app1.com,http://app2.com",
        )];
        let context = try_init_in(&vars, |options| options.base_url = Some(URL.into()));
        let context = context.await.unwrap();
        for origin in ["http://app1.com", "http://app2.com", URL] {
            assert!(
                context.trusted_origins.contains(&origin.to_owned()),
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn should_filter_out_empty_origins() {
        let custom = trusting(&["", "http://valid.com"]);
        let context = init(|options| options.trusted_origins = custom).await;
        assert_eq!(context.trusted_origins, [URL, "http://valid.com"]);
    }

    #[tokio::test]
    async fn should_handle_an_empty_base_url_gracefully() {
        let context = try_init_in(&[], |_| {}).await.unwrap();
        assert!(context.trusted_origins.is_empty());
    }
}

mod trusted_providers {
    use better_auth::test_utils::TestInstance;

    use super::*;

    type Requests = Calls<Option<Arc<AuthRequest>>>;

    #[tokio::test]
    async fn should_include_static_trusted_providers() {
        let context = init(|options| {
            let providers = vec!["google".into(), "github".into()];
            options.account.account_linking.trusted_providers =
                Some(TrustedProviders::Static(providers));
        });
        assert_eq!(context.await.trusted_providers, ["google", "github"]);
    }

    /// Trusts what the function returns, and records its calls.
    fn dynamic(
        providers: impl Fn(Option<&AuthRequest>) -> Vec<&'static str> + Send + Sync + 'static,
    ) -> (Option<TrustedProviders>, Requests) {
        let calls = Requests::new();
        let recorded = calls.clone();
        let callback = AsyncCallback::from_async(move |request: Option<Arc<AuthRequest>>| {
            let providers = providers(request.as_deref());
            recorded.push(request);
            async { Ok(providers.into_iter().map(str::to_owned).collect()) }
        });
        (Some(TrustedProviders::Dynamic(callback)), calls)
    }

    #[tokio::test]
    async fn should_resolve_dynamic_trusted_providers_from_function() {
        let (trusted, _) = dynamic(|_| vec!["google", "microsoft"]);
        let context = init(|options| {
            options.account.account_linking.trusted_providers = trusted;
        });
        assert_eq!(context.await.trusted_providers, ["google", "microsoft"]);
    }

    #[tokio::test]
    async fn should_be_empty_when_no_trusted_providers_are_configured() {
        assert!(init(|_| {}).await.trusted_providers.is_empty());
    }

    /// An instance with an endpoint that returns the trusted providers.
    async fn reporting(trusted: Option<TrustedProviders>) -> TestInstance {
        instance(|options| {
            options.account.account_linking.trusted_providers = trusted;
            let report = |ctx: Arc<AuthEndpointContext>| async move {
                Ok(json!({ "trustedProviders": ctx.context.trusted_providers }))
            };
            let endpoint = endpoint("/test-trusted-providers", HttpMethod::Get, report);
            options.plugins = vec![
                TestPlugin::new("test-trusted-providers")
                    .endpoint("getTrustedProviders", endpoint)
                    .build(),
            ];
        })
        .await
    }

    #[tokio::test]
    async fn should_pass_the_request_to_the_function() {
        let (trusted, calls) = dynamic(|_| vec!["google", "github"]);
        let test = reporting(trusted).await;
        test.get("/test-trusted-providers").await;
        let request = calls.last().expect("it gets the request");
        assert_eq!(request.uri().path(), "/api/auth/test-trusted-providers");
    }

    #[tokio::test]
    async fn should_re_resolve_trusted_providers_per_request() {
        let (trusted, calls) = dynamic(|_| vec!["provider-a", "provider-b"]);
        let test = reporting(trusted).await;
        let before = calls.len();
        assert!(calls.all().iter().all(|request| request.is_none()));
        let response = test.get("/test-trusted-providers").await;
        assert_eq!(calls.len(), before + 1);
        assert!(calls.last().is_some());
        let providers = &response.json()["trustedProviders"];
        assert_eq!(*providers, json!(["provider-a", "provider-b"]));
    }

    #[tokio::test]
    async fn should_use_different_trusted_providers_for_different_requests() {
        let (trusted, calls) = dynamic(|request| match request.map(|it| it.uri().query()) {
            None => vec![],
            Some(Some("variant=first")) => vec!["google", "github"],
            Some(_) => vec!["microsoft", "apple"],
        });
        let test = reporting(trusted).await;
        let before = calls.len();
        let first = test
            .get("/test-trusted-providers")
            .query("variant", "first")
            .await;
        let second = test
            .get("/test-trusted-providers")
            .query("variant", "second")
            .await;
        assert_eq!(calls.len(), before + 2);
        assert_eq!(
            first.json()["trustedProviders"],
            json!(["google", "github"])
        );
        assert_eq!(
            second.json()["trustedProviders"],
            json!(["microsoft", "apple"])
        );
    }
}

mod generating_ids {
    use super::*;

    fn custom(id: &'static str, calls: &Calls<(String, Option<usize>)>) -> Option<GenerateId> {
        let calls = calls.clone();
        Some(GenerateId::Custom(Callback(Arc::new(
            move |params: better_auth_core::types::GenerateIdParams<'_>| {
                calls.push((params.model.to_owned(), params.size));
                Some(id.to_owned())
            },
        ))))
    }

    #[tokio::test]
    async fn should_use_the_database_option() {
        let calls = Calls::new();
        let generate = custom("db-id", &calls);
        let context = init(|options| options.advanced.database.generate_id = generate).await;
        let id = context.generate_id("session", Some(32));
        assert_eq!(calls.all(), [("session".to_owned(), Some(32))]);
        assert_eq!(id.as_deref(), Some("db-id"));
    }

    #[tokio::test]
    async fn should_generate_ids_by_default() {
        let id = init(|_| {}).await.generate_id("user", Some(16)).unwrap();
        assert_eq!(id.len(), 16);
    }

    #[tokio::test]
    async fn should_generate_uuids() {
        let context = init(|options| {
            options.advanced.database.generate_id = Some(GenerateId::Uuid);
        });
        let id = context.await.generate_id("user", None).unwrap();
        let lengths: Vec<_> = id.split('-').map(str::len).collect();
        assert_eq!(lengths, [8, 4, 4, 4, 12]);
        assert!(
            id.chars().all(|c| c == '-' || c.is_ascii_hexdigit()),
            "{id}"
        );
    }

    #[tokio::test]
    async fn should_leave_serial_ids_to_the_database() {
        let context = init(|options| {
            options.advanced.database.generate_id = Some(GenerateId::Serial);
        });
        assert_eq!(context.await.generate_id("user", None), None);
    }

    #[tokio::test]
    async fn should_report_disabled_ids_without_a_database() {
        let logs = Logs::new();
        let context = init(|options| {
            options.logger = Some(logs.logger());
            options.advanced.database.generate_id = Some(GenerateId::Disabled);
        })
        .await;
        let errors = logs.errors();
        assert!(
            errors
                .iter()
                .any(|it| it.contains("Misconfiguration detected")),
            "{errors:?}"
        );
        assert_eq!(context.generate_id("user", None), None);
    }

    #[tokio::test]
    async fn should_pass_the_function_to_the_internal_adapter() {
        let calls = Calls::new();
        let generate = custom("custom-id", &calls);
        let context = init(|options| options.advanced.database.generate_id = generate).await;
        assert!(context.internal_adapter.is_some());
        assert_eq!(
            context.generate_id("user", Some(16)).as_deref(),
            Some("custom-id")
        );
    }
}

mod password_configuration {
    use super::*;

    #[tokio::test]
    async fn should_use_default_password_length_limits() {
        let password = init(|_| {}).await.password.clone();
        assert_eq!(password.min_password_length, 8);
        assert_eq!(password.max_password_length, 128);
    }

    #[tokio::test]
    async fn should_allow_custom_password_length_limits() {
        let context = init(|options| {
            options.email_and_password = EmailAndPasswordOptions {
                enabled: Some(true),
                min_password_length: Some(12),
                max_password_length: Some(256),
                ..Default::default()
            };
        })
        .await;
        assert_eq!(context.password.min_password_length, 12);
        assert_eq!(context.password.max_password_length, 256);
    }

    #[tokio::test]
    async fn should_use_custom_hash_and_verify_functions() {
        let (password, calls) = crate::common::recorded_password();
        let context = init(|options| {
            options.email_and_password.enabled = Some(true);
            options.email_and_password.password = password;
        })
        .await;
        let hash = context.password.hash.as_ref().unwrap()("secret".into())
            .await
            .unwrap();
        assert_eq!(hash, "hashed:secret");
        let password = "secret".to_owned();
        let verify = context.password.verify.as_ref().unwrap();
        assert!(
            verify(PasswordVerification { hash, password })
                .await
                .unwrap()
        );
        assert_eq!(calls.all(), ["secret", "secret"]);
    }

    #[tokio::test]
    async fn should_have_all_password_utility_methods() {
        let context = init(|_| {}).await;
        let hash = context.password.hash.as_ref().unwrap()("secret".into())
            .await
            .unwrap();
        let verify = context.password.verify.as_ref().unwrap();
        let password = "secret".to_owned();
        assert!(
            verify(PasswordVerification { hash, password })
                .await
                .unwrap()
        );
        let ctx = AuthEndpointContext::new(context.clone());
        let checked = context.password.check_password("nobody", &ctx).await;
        assert_eq!(
            crate::common::api_error(checked).code(),
            Some("INVALID_PASSWORD")
        );
    }
}

mod oauth_configuration {
    use super::*;

    #[tokio::test]
    async fn should_store_state_in_a_cookie_without_a_database() {
        let context = init(|_| {}).await;
        assert_eq!(
            context.oauth_config.store_state_strategy,
            StoreStateStrategy::Cookie
        );
    }

    #[tokio::test]
    async fn should_allow_storing_state_in_a_cookie() {
        let context = init(|options| {
            options.account.store_state_strategy = Some(StoreStateStrategy::Cookie);
        });
        let strategy = context.await.oauth_config.store_state_strategy;
        assert_eq!(strategy, StoreStateStrategy::Cookie);
    }

    #[tokio::test]
    async fn should_respect_the_skip_state_cookie_check_setting() {
        let context = init(|options| options.account.skip_state_cookie_check = Some(true)).await;
        assert!(context.oauth_config.skip_state_cookie_check);
    }

    #[tokio::test]
    async fn should_store_state_in_the_database_with_only_secondary_storage() {
        let context = init(|options| options.secondary_storage = storage()).await;
        assert_eq!(
            context.oauth_config.store_state_strategy,
            StoreStateStrategy::Database
        );
    }

    /// Secondary storage holds no accounts, so the account cookie has to stay.
    #[tokio::test]
    async fn should_keep_the_account_cookie_with_only_secondary_storage() {
        let context = init(|options| options.secondary_storage = storage()).await;
        assert_eq!(context.options.account.store_account_cookie, Some(true));
    }
}

#[tokio::test]
async fn should_use_the_default_app_name() {
    assert_eq!(init(|_| {}).await.app_name, "Better Auth");
}

#[tokio::test]
async fn should_allow_a_custom_app_name() {
    let context = init(|options| options.app_name = Some("My Custom App".into())).await;
    assert_eq!(context.app_name, "My Custom App");
}

#[tokio::test]
async fn should_create_a_logger_with_all_methods() {
    let logs = Logs::new();
    let logger = logs.logger_at(Some(LogLevel::Debug));
    let context = init(|options| options.logger = Some(logger)).await;
    logs.clear();
    context.logger.debug("debug", &[]);
    context.logger.info("info", &[]);
    context.logger.warn("warn", &[]);
    context.logger.error("error", &[]);
    let messages: Vec<_> = logs.all().into_iter().map(|it| it.message).collect();
    assert_eq!(messages, ["debug", "info", "warn", "error"]);

    init(|_| {})
        .await
        .logger
        .debug("the default logger works too", &[]);
}

mod database_hooks {
    use super::*;

    /// Hooks that record their name when a user or a session is created.
    fn hooks(name: &'static str, on: &str, calls: &Calls<&'static str>) -> DatabaseHooks {
        let calls = calls.clone();
        let mut hooks = DatabaseHooks::default();
        let model = match on {
            "user" => &mut hooks.user,
            "session" => &mut hooks.session,
            _ => &mut hooks.account,
        };
        model.create.before = Some(AsyncCallback::from_async(move |_| {
            calls.push(name);
            async { Ok(HookDecision::Continue) }
        }));
        hooks
    }

    fn plugin(id: &'static str, on: &'static str, calls: &Calls<&'static str>) -> Arc<dyn Plugin> {
        let calls = calls.clone();
        defaulting(id, move |options| {
            options.database_hooks = Some(hooks(id, on, &calls));
        })
    }

    /// The hooks that run for a new user with an account and a session.
    async fn run(calls: &Calls<&'static str>, change: impl FnOnce(&mut BetterAuthOptions)) {
        let test = instance(change).await;
        calls.clear();
        let user = create_user(&test, "hooks@example.com").await;
        let context = test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        adapter
            .create_session(&user, Default::default())
            .await
            .unwrap();
        crate::common::create_account(&test, &user, "github", "1", Default::default()).await;
    }

    #[tokio::test]
    async fn should_merge_database_hooks_from_plugins() {
        let calls = Calls::new();
        run(&calls, |options| {
            options.database_hooks = hooks("global", "user", &calls);
            options.plugins = vec![
                plugin("test-plugin-1", "session", &calls),
                plugin("test-plugin-2", "account", &calls),
            ];
        })
        .await;
        assert_eq!(calls.all(), ["global", "test-plugin-1", "test-plugin-2"]);
    }

    #[tokio::test]
    async fn should_handle_plugins_without_database_hooks() {
        let plugin = defaulting("test-plugin-no-hooks", |_| {});
        let context = init(|options| options.plugins = vec![plugin]).await;
        assert!(context.internal_adapter.is_some());
    }

    #[tokio::test]
    async fn should_collect_database_hooks_from_all_plugins() {
        let calls = Calls::new();
        run(&calls, |options| {
            options.plugins = vec![
                plugin("plugin-1", "user", &calls),
                plugin("plugin-2", "session", &calls),
            ];
        })
        .await;
        assert_eq!(calls.all(), ["plugin-1", "plugin-2"]);
    }

    #[tokio::test]
    async fn should_recreate_the_internal_adapter_with_plugin_hooks() {
        let calls = Calls::new();
        run(&calls, |options| {
            options.database_hooks = hooks("global", "user", &calls);
            options.plugins = vec![plugin("with-hooks", "user", &calls)];
        })
        .await;
        assert_eq!(calls.all(), ["with-hooks", "global"]);
    }
}

#[tokio::test]
async fn should_initialize_telemetry_and_have_a_publish_function() {
    use better_auth_core::types::TelemetryEvent;

    let context = init(|_| {}).await;
    let event = TelemetryEvent {
        event_type: "test".into(),
        anonymous_id: None,
        payload: Value::Null,
    };
    context.publish_telemetry.as_ref().unwrap()(event)
        .await
        .unwrap();
}

mod endpoint_conflicts {
    use super::*;

    async fn errors(plugins: Vec<Arc<dyn Plugin>>) -> Vec<String> {
        let logs = Logs::new();
        init(|options| {
            options.logger = Some(logs.logger());
            options.plugins = plugins;
        })
        .await;
        logs.errors()
    }

    #[tokio::test]
    async fn should_not_fail_when_plugins_have_different_endpoints() {
        let plugins = vec![
            serving("plugin-1", "/custom1", HttpMethod::Get),
            serving("plugin-2", "/custom2", HttpMethod::Get),
        ];
        init(|options| options.plugins = plugins).await;
    }

    #[tokio::test]
    async fn should_handle_plugins_with_same_path_but_different_methods() {
        let plugins = vec![
            serving("plugin-1", "/custom", HttpMethod::Get),
            serving("plugin-2", "/custom", HttpMethod::Post),
        ];
        assert_eq!(errors(plugins).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn should_handle_conflicting_endpoints_without_failing() {
        let plugins = vec![
            serving("plugin-1", "/same-path", HttpMethod::Get),
            serving("plugin-2", "/same-path", HttpMethod::Get),
        ];
        let errors = errors(plugins).await;
        assert!(
            errors.iter().any(|it| it.contains("/same-path")),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn should_handle_multiple_plugins_with_same_path_and_method() {
        let plugins = vec![
            serving("plugin-1", "/api-path", HttpMethod::Post),
            serving("plugin-2", "/api-path", HttpMethod::Post),
        ];
        let errors = errors(plugins).await;
        assert!(
            errors.iter().any(|it| it.contains("/api-path")),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn should_not_log_an_error_when_plugins_have_different_paths() {
        let plugins = vec![
            serving("plugin-1", "/path1", HttpMethod::Get),
            serving("plugin-2", "/path2", HttpMethod::Get),
        ];
        assert_eq!(errors(plugins).await, Vec::<String>::new());
    }
}

mod edge_cases {
    use super::*;

    #[tokio::test]
    async fn should_handle_an_undefined_base_url() {
        let context = try_init_in(&[], |_| {}).await.unwrap();
        assert_eq!(base_url_option(&context), "");
    }

    /// An init that returns nothing is one that returns the default.
    #[tokio::test]
    async fn should_handle_a_plugin_that_returns_nothing_from_init() {
        let plugin = TestPlugin::new("test-undefined").init(|_| Ok(PluginInit::default()));
        let context = init(|options| options.plugins = vec![plugin.build()]).await;
        assert!(context.has_plugin("test-undefined"));
    }

    #[tokio::test]
    async fn should_handle_a_plugin_that_returns_empty_values_from_init() {
        let init_empty = |_: &AuthContext| {
            Ok(PluginInit {
                context: Some(Box::new(|_: &mut AuthContext| {})),
                options: Some(PartialBetterAuthOptions::default()),
            })
        };
        let plugin = TestPlugin::new("test-empty").init(init_empty);
        let context = init(|options| options.plugins = vec![plugin.build()]).await;
        assert!(context.has_plugin("test-empty"));
    }

    #[tokio::test]
    async fn should_handle_mixed_sync_and_async_plugins_in_order() {
        let order = Calls::new();
        init(|options| {
            options.plugins = vec![
                quick("sync-1", &order),
                slow("async-1", &order, 10),
                quick("sync-2", &order),
            ];
        })
        .await;
        assert_eq!(
            order.all(),
            ["sync-1", "async-1-start", "async-1-end", "sync-2"]
        );
    }

    #[tokio::test]
    async fn should_handle_plugins_modifying_the_same_context_property() {
        let context = init(|options| {
            options.app_name = Some("Original".into());
            options.plugins = vec![
                patching("plugin-1", |it| it.app_name = "Modified by Plugin 1".into()),
                patching("plugin-2", |it| it.app_name = "Modified by Plugin 2".into()),
            ];
        })
        .await;
        assert_eq!(context.app_name, "Modified by Plugin 2");
    }

    #[tokio::test]
    async fn should_handle_rate_limiting_when_explicitly_enabled() {
        let context = init(|options| {
            options.rate_limit.enabled = Some(true);
            options.rate_limit.window = Some(30);
            options.rate_limit.max = Some(50);
        })
        .await;
        assert!(context.rate_limit.enabled);
        assert_eq!(
            (context.rate_limit.window, context.rate_limit.max),
            (30, 50)
        );
    }

    #[tokio::test]
    async fn should_respect_custom_storage_for_rate_limiting() {
        let context = init(|options| {
            options.rate_limit.storage = Some(RateLimitStorageKind::Database);
        });
        assert_eq!(
            context.await.rate_limit.storage,
            RateLimitStorageKind::Database
        );
    }
}

mod context_methods {
    use better_auth_core::types::{Session, SessionWithUser, User};
    use serde::de::DeserializeOwned;

    use super::*;

    fn from_json<T: DeserializeOwned>(json: Value) -> T {
        serde_json::from_value(json).unwrap()
    }

    /// The session of a request lives in the context of its endpoint.
    #[tokio::test]
    async fn should_have_a_way_to_set_the_new_session() {
        let ctx = AuthEndpointContext::new(init(|_| {}).await);
        ctx.set_new_session(None);
        assert_eq!(ctx.new_session(), None);
    }

    #[tokio::test]
    async fn should_set_the_new_session() {
        let ctx = AuthEndpointContext::new(init(|_| {}).await);
        let session: Session = from_json(json!({
            "id": "test-session",
            "userId": "user-1",
            "token": "token",
            "expiresAt": "2099-01-01T00:00:00.000Z",
        }));
        let user: User = from_json(json!({ "id": "user-1", "name": "", "email": "a@b.c" }));
        let session = SessionWithUser { session, user };
        ctx.set_new_session(Some(session.clone()));
        assert_eq!(ctx.new_session(), Some(session));
    }

    #[tokio::test]
    async fn should_have_run_migrations_that_fails_without_a_database() {
        let context = init(|_| {}).await;
        let result = context.run_migrations.as_ref().unwrap()(()).await;
        assert!(error_of(result).to_string().contains("igrat"));
    }

    #[tokio::test]
    async fn should_have_create_auth_cookie() {
        let context = init(|_| {}).await;
        let cookie = context.create_auth_cookie.as_ref().unwrap()("test", None);
        assert_eq!(cookie.name, "better-auth.test");
    }
}

#[tokio::test]
async fn should_set_both_adapter_and_internal_adapter() {
    let context = init(|_| {}).await;
    assert_eq!(context.adapter.id(), "memory");
    assert!(context.internal_adapter.is_some());
}

mod base_url_origin {
    use super::*;

    async fn origin(url: &str) -> String {
        let context = init(|options| options.base_url = Some(url.into())).await;
        base_url_option(&context).to_owned()
    }

    #[tokio::test]
    async fn should_extract_only_the_origin_from_a_base_url_with_path() {
        assert_eq!(origin("http://localhost:3000/some/path").await, URL);
    }

    #[tokio::test]
    async fn should_extract_the_origin_from_a_base_url_with_query_params() {
        assert_eq!(origin("http://localhost:3000/path?query=value").await, URL);
    }

    #[tokio::test]
    async fn should_handle_a_base_url_with_port() {
        assert_eq!(
            origin("http://localhost:8080/api/auth").await,
            "http://localhost:8080"
        );
    }

    #[tokio::test]
    async fn should_handle_https_urls() {
        assert_eq!(
            origin("https://example.com/path/to/auth").await,
            "https://example.com"
        );
    }
}

mod cookies_and_tables {
    use super::*;

    #[tokio::test]
    async fn should_configure_auth_cookies() {
        let context = init(|_| {}).await;
        assert_eq!(
            context.auth_cookies.session_token.name,
            "better-auth.session_token"
        );
    }

    #[tokio::test]
    async fn should_set_up_the_auth_tables() {
        let context = init(|_| {}).await;
        for table in ["user", "session", "account"] {
            assert!(context.tables.contains_key(table), "{table}");
        }
    }

    #[tokio::test]
    async fn should_allow_custom_cookie_configuration() {
        let context = init(|options| options.advanced.cookie_prefix = Some("custom_".into()));
        assert_eq!(
            context.await.auth_cookies.session_token.name,
            "custom_.session_token"
        );
    }
}

mod secret_validation {
    use super::*;

    const NO_SECRETS: [(&str, &str); 2] = [("BETTER_AUTH_SECRET", ""), ("AUTH_SECRET", "")];

    #[tokio::test]
    async fn should_allow_the_default_secret_in_test_environment() {
        let context = try_init_in(&NO_SECRETS, |options| {
            options.secret = Some(DEFAULT_SECRET.into());
        });
        assert_eq!(context.await.unwrap().secret.0, DEFAULT_SECRET);
    }

    #[tokio::test]
    async fn should_fail_with_the_default_secret_in_production() {
        let result = try_init_in(&[("NODE_ENV", "production")], |options| {
            options.base_url = Some(URL.into());
            options.secret = Some(DEFAULT_SECRET.into());
        });
        let expected = "You are using the default secret. Please set `BETTER_AUTH_SECRET` in your environment variables or pass `secret` in your auth config.";
        let error = error_of(result.await).to_string();
        assert!(error.contains(expected), "{error}");
    }

    /// Upstream only looks at the warning of the refresh cache here.
    #[tokio::test]
    async fn should_log_a_warning_when_the_secret_is_too_short() {
        let logs = Logs::new();
        let logger = logs.logger_at(Some(LogLevel::Warn));
        try_init_in(&[("NODE_ENV", "development")], |options| {
            options.base_url = Some(URL.into());
            options.logger = Some(logger);
            options.secret = Some("short".into());
        })
        .await
        .unwrap();
        assert!(logs.contains("should be at least 32 characters long"));
    }

    #[tokio::test]
    async fn should_fall_back_to_the_default_secret_when_it_is_empty() {
        let context = try_init_in(&NO_SECRETS, |options| options.secret = Some(String::new()));
        assert_eq!(context.await.unwrap().secret.0, DEFAULT_SECRET);
    }
}

mod plugin_order {
    use super::*;

    #[tokio::test]
    async fn should_initialize_plugins_in_sequence() {
        let order = Calls::new();
        init(|options| {
            options.plugins = vec![
                slow("first", &order, 10),
                slow("second", &order, 5),
                quick("third", &order),
            ];
        })
        .await;
        let expected = [
            "first-start",
            "first-end",
            "second-start",
            "second-end",
            "third",
        ];
        assert_eq!(order.all(), expected);
    }

    #[tokio::test]
    async fn should_allow_later_plugins_to_see_earlier_modifications() {
        let seen = Calls::new();
        let recorded = seen.clone();
        init(|options| {
            let observe = move |context: &AuthContext| {
                recorded.push(context.app_name.clone());
                Ok(PluginInit::default())
            };
            options.plugins = vec![
                patching("modifier", |it| it.app_name = "Modified by First".into()),
                TestPlugin::new("observer").init(observe).build(),
            ];
        })
        .await;
        assert_eq!(seen.all(), ["Modified by First"]);
    }

    #[tokio::test]
    async fn should_merge_plugin_options_as_defaults() {
        let context = init(|options| {
            options.email_and_password.enabled = Some(true);
            options.email_and_password.min_password_length = Some(10);
            let defaults = |options: &mut PartialBetterAuthOptions| {
                options.email_and_password.enabled = Some(false);
                options.email_and_password.max_password_length = Some(256);
            };
            options.plugins = vec![defaulting("plugin-tries-to-override", defaults)];
        })
        .await;
        let merged = &context.options.email_and_password;
        assert_eq!(merged.enabled, Some(true));
        assert_eq!(merged.min_password_length, Some(10));
        assert_eq!(merged.max_password_length, Some(256));
    }
}

#[tokio::test]
async fn should_have_the_internal_adapter_available_after_initialization() {
    let test = instance(|_| {}).await;
    let user = create_user(&test, "new@example.com").await;
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    let found = adapter
        .find_user_by_email("new@example.com", false)
        .await
        .unwrap();
    assert_eq!(found.unwrap().user.id, user);
}

mod additional_edge_cases {
    use super::*;

    #[tokio::test]
    async fn should_handle_no_plugins() {
        let context = init(|options| options.plugins = Vec::new()).await;
        assert!(context.options.plugins.is_empty());
    }

    #[tokio::test]
    async fn should_handle_plugins_without_init() {
        let plugin = TestPlugin::new("no-init-plugin").build();
        let context = init(|options| options.plugins = vec![plugin]).await;
        assert!(context.has_plugin("no-init-plugin"));
    }

    #[tokio::test]
    async fn should_handle_plugin_init_that_modifies_nothing() {
        let context = init(|options| options.plugins = vec![patching("no-op", |_| {})]).await;
        assert_eq!(context.app_name, "Better Auth");
    }

    #[tokio::test]
    async fn should_handle_multiple_social_providers() {
        let config = SocialProvidersConfig {
            github: Some(GitHubOptions::from(credentials()).into()),
            google: Some(GoogleOptions::from(credentials()).into()),
            discord: Some(DiscordOptions::from(credentials()).into()),
            ..Default::default()
        };
        let providers = create_social_providers(config).await.unwrap();
        let context = init(|options| options.social_providers = providers).await;
        assert_eq!(context.social_providers.len(), 3);
        for id in ["github", "google", "discord"] {
            assert!(provider(&context, id).is_some(), "{id}");
        }
    }

    #[tokio::test]
    async fn should_handle_secondary_storage_configuration() {
        let storage = TestStorage::new();
        let configured = storage.clone();
        let context = init(|options| {
            options.secondary_storage = Some(Arc::new(configured));
        })
        .await;
        let used = context.secondary_storage.as_ref().unwrap();
        used.set("key", "value", Some(60)).await.unwrap();
        assert_eq!(storage.value("key").as_deref(), Some("value"));
        assert_eq!(storage.ttls.all(), [("key".to_owned(), Some(60))]);
        assert!(Arc::ptr_eq(
            used,
            context.options.secondary_storage.as_ref().unwrap()
        ));
        assert_eq!(
            context.rate_limit.storage,
            RateLimitStorageKind::SecondaryStorage
        );
    }

    #[tokio::test]
    async fn should_have_no_session_initially() {
        let ctx = AuthEndpointContext::new(init(|_| {}).await);
        assert_eq!(ctx.session(), None);
        assert_eq!(ctx.new_session(), None);
        assert_eq!(ctx.headers, HeaderMap::new());
    }

    #[tokio::test]
    async fn should_handle_a_base_path_with_special_characters() {
        let context = init(|options| options.base_path = Some("/api/v1/auth-service".into()));
        assert_eq!(
            context.await.base_url,
            "http://localhost:3000/api/v1/auth-service"
        );
    }
}

mod stateless_mode {
    use super::*;

    #[tokio::test]
    async fn should_enable_stateless_mode_by_default() {
        let context = init(|_| {}).await;
        let cache = &context.options.session.cookie_cache;
        assert_eq!(cache.enabled, Some(true));
        assert_eq!(cache.strategy, Some(CookieCacheStrategy::Jwe));
        assert_eq!(cache.refresh_cache, Some(RefreshCacheOption::Enabled(true)));
        assert_eq!(cache.max_age, Some(60 * 60 * 24 * 7));
        assert_eq!(
            context.oauth_config.store_state_strategy,
            StoreStateStrategy::Cookie
        );
        assert!(context.options.database.is_none());
    }

    #[tokio::test]
    async fn should_match_the_cache_max_age_to_a_custom_session_lifetime() {
        let context = init(|options| options.session.expires_in = Some(60 * 60 * 2)).await;
        assert_eq!(
            context.options.session.cookie_cache.max_age,
            Some(60 * 60 * 2)
        );
    }

    #[tokio::test]
    async fn should_allow_overriding_stateless_mode() {
        let context = init(|options| {
            options.session.cookie_cache.enabled = Some(false);
            options.account.store_state_strategy = Some(StoreStateStrategy::Database);
        })
        .await;
        assert_eq!(context.options.session.cookie_cache.enabled, Some(false));
        assert_eq!(
            context.oauth_config.store_state_strategy,
            StoreStateStrategy::Database
        );
    }
}

mod has_plugin {
    use super::*;

    async fn with(ids: &[&str]) -> Arc<AuthContext> {
        let plugins = ids.iter().map(|id| TestPlugin::new(id).build()).collect();
        init(|options| options.plugins = plugins).await
    }

    #[tokio::test]
    async fn should_be_true_when_the_plugin_is_enabled() {
        assert!(with(&["test-plugin"]).await.has_plugin("test-plugin"));
    }

    #[tokio::test]
    async fn should_be_false_when_the_plugin_is_not_enabled() {
        assert!(!with(&["other-plugin"]).await.has_plugin("test-plugin"));
    }

    #[tokio::test]
    async fn should_be_false_when_no_plugins_are_configured() {
        assert!(!with(&[]).await.has_plugin("test-plugin"));
    }

    #[tokio::test]
    async fn should_work_with_multiple_plugins() {
        let context = with(&["plugin-1", "plugin-2", "plugin-3"]).await;
        assert!(context.has_plugin("plugin-1"));
        assert!(context.has_plugin("plugin-2"));
        assert!(context.has_plugin("plugin-3"));
        assert!(!context.has_plugin("plugin-4"));
    }
}
