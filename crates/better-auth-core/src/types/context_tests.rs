use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::super::{
    AdvancedOptions, DatabaseHooks, DatabaseOption, EmailAndPasswordOptions, OperationHooks,
    PartialBetterAuthOptions, PasswordOptions, PluginInit, UserOptions, VersionedSecret,
};
use super::*;
use crate::db::SecondaryStorageErrorMode;
use crate::db::schema::DBFieldAttribute;
use crate::env::LoggerOptions;
use crate::env::console::capture::Capture;
use crate::test_utils::{MemoryInternalAdapter, NullAdapter, NullStorage, session_of};
use crate::utils::redact::testing::{SENTINEL, assert_redacted};

fn context_with_env(options: BetterAuthOptions, env: &[(&str, &str)]) -> Result<AuthContext> {
    let env = Env::from_vars(env.iter().copied());
    AuthContext::new_with_env(Arc::new(options), Arc::new(NullAdapter), &env)
}

fn context(options: BetterAuthOptions) -> AuthContext {
    context_with_env(options, &[("NODE_ENV", "test")]).unwrap()
}

/// A logger that keeps the messages it receives.
fn recording_logger() -> (Arc<Mutex<Vec<String>>>, Logger) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let recorded = lines.clone();
    let logger = Logger::new(LoggerOptions {
        log: Some(Arc::new(move |_, message, _| {
            recorded.lock().unwrap().push(message.to_owned());
        })),
        ..Default::default()
    });
    (lines, logger)
}

#[test]
fn applies_defaults() {
    let context = context(BetterAuthOptions::default());
    assert_eq!(context.app_name, "Better Auth");
    assert_eq!(context.session_config.expires_in, 604_800);
    assert_eq!(context.session_config.update_age, 86_400);
    assert_eq!(context.rate_limit.window, 10);
    assert_eq!(context.rate_limit.max, 100);
    assert_eq!(context.password.min_password_length, 8);
    assert_eq!(context.password.max_password_length, 128);
    assert_eq!(
        context.oauth_config.store_state_strategy,
        StoreStateStrategy::Cookie
    );
    assert!(context.tables.contains_key("user"));
    assert!(context.check_schema.is_none());
}

#[test]
fn uses_the_first_versioned_secret() {
    let context = context(BetterAuthOptions {
        secret: Some("legacy".into()),
        secrets: Some(vec![
            VersionedSecret {
                version: 2,
                value: "new".into(),
            },
            VersionedSecret {
                version: 1,
                value: "old".into(),
            },
        ]),
        ..Default::default()
    });
    assert_eq!(context.secret.0, "new");
    let config = context.secret_config.unwrap();
    assert_eq!(config.current_version, 2);
    assert_eq!(config.legacy_secret.as_deref(), Some("legacy"));
}

#[test]
fn finds_plugins_by_id_and_type() {
    struct Named;
    impl Plugin for Named {
        fn id(&self) -> &str {
            "named"
        }
    }
    let context = context(BetterAuthOptions {
        plugins: vec![Arc::new(Named)],
        ..Default::default()
    });
    assert!(context.has_plugin("named"));
    assert!(!context.has_plugin("other"));
    assert!(context.get_plugin("named").is_some());
    assert!(context.get_plugin_as::<Named>().is_some());
}

#[tokio::test]
async fn hands_tasks_to_the_background_handler() {
    let handled = Arc::new(AtomicUsize::new(0));
    let counter = handled.clone();
    let mut options = BetterAuthOptions::default();
    options.advanced.background_tasks = Some(Callback(Arc::new(move |_task| {
        counter.fetch_add(1, Ordering::Relaxed);
    })));
    let context = context(options);
    context
        .run_in_background_or_await(async { panic!("the handler dropped this task") })
        .await;
    context.run_in_background(async { Ok(()) });
    assert_eq!(handled.load(Ordering::Relaxed), 2);
}

#[test]
fn reads_the_environment_it_is_given() {
    let strong = "Zq8vN2xK7mR4tW9yB3cF6hJ1pL5sD0gA";
    let env = [("NODE_ENV", "production"), ("BETTER_AUTH_SECRET", strong)];
    let context = context_with_env(BetterAuthOptions::default(), &env).unwrap();
    assert_eq!(context.secret.0, strong);
    assert_eq!(context.options.secret.as_deref(), Some(strong));
    assert!(context.rate_limit.enabled);
    assert_eq!(context.skip_origin_check, SkipOriginCheck::All(false));

    let error = context_with_env(BetterAuthOptions::default(), &env[..1]).unwrap_err();
    assert!(error.to_string().contains("default secret"), "{error}");

    let versioned = [("BETTER_AUTH_SECRETS", "2147483648:new,1:old")];
    let context = context_with_env(BetterAuthOptions::default(), &versioned).unwrap();
    assert_eq!(context.secret.0, "new");
    assert_eq!(
        context.secret_config.unwrap().current_version,
        2_147_483_648
    );
}

mod storage {
    use super::*;

    /// Fails every operation with an error that shows its arguments.
    struct Failing;

    fn failure<T>(command: &str, args: &[&str]) -> Result<T> {
        Err(Error::msg(format!("{command} {} failed", args.join(" "))))
    }

    #[async_trait]
    impl SecondaryStorage for Failing {
        async fn get(&self, key: &str) -> Result<Option<String>> {
            failure("get", &[key])
        }

        async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
            failure("getdel", &[key])
        }

        async fn increment(&self, key: &str, _ttl: u64) -> Result<u64> {
            failure("incr", &[key])
        }

        async fn set(&self, key: &str, value: &str, _ttl: Option<u64>) -> Result<()> {
            failure("set", &[key, value])
        }

        async fn delete(&self, key: &str) -> Result<()> {
            failure("del", &[key])
        }
    }

    /// Provides a storage through the options or the context.
    struct Provides {
        through_options: bool,
    }

    #[async_trait]
    impl Plugin for Provides {
        fn id(&self) -> &str {
            "provides"
        }

        async fn init(&self, _context: &AuthContext) -> Result<PluginInit> {
            Ok(if self.through_options {
                PluginInit {
                    options: Some(PartialBetterAuthOptions {
                        secondary_storage: Some(Arc::new(Failing)),
                        ..Default::default()
                    }),
                    ..Default::default()
                }
            } else {
                PluginInit {
                    context: Some(Box::new(|context| {
                        context.secondary_storage = Some(Arc::new(Failing));
                    })),
                    ..Default::default()
                }
            })
        }
    }

    /// Uses a storage with both error modes, and checks what the errors show.
    async fn assert_hides_arguments(storage: &Arc<dyn SecondaryStorage>) {
        const VALUE: &str = "SENTINEL-credential-value";
        let results = [
            storage.get(SENTINEL).await.map(|_| ()),
            storage.get_and_delete(SENTINEL).await.map(|_| ()),
            storage.increment(SENTINEL, 10).await.map(|_| ()),
            storage.set(SENTINEL, VALUE, None).await,
            storage.delete(SENTINEL).await,
        ];
        for result in results {
            let console = Capture::start();
            let handle = |mode: SecondaryStorageErrorMode| mode.handle("Failed", result.clone());
            let error = handle(SecondaryStorageErrorMode::Throw).unwrap_err();
            assert!(error.to_string().contains("[redacted]"), "{error}");
            assert_redacted(&error);
            assert!(!error.to_string().contains(SENTINEL), "{error}");
            assert!(console.lines().is_empty());

            handle(SecondaryStorageErrorMode::Log).unwrap();
            let lines = console.lines();
            assert_eq!(lines.len(), 1);
            assert!(lines[0].1.contains("[redacted]"), "{}", lines[0].1);
            assert!(!lines[0].1.contains(SENTINEL), "{}", lines[0].1);
        }
    }

    #[tokio::test]
    async fn redacts_errors_through_the_context_and_the_options() {
        let context = context(BetterAuthOptions {
            secondary_storage: Some(Arc::new(Failing)),
            ..Default::default()
        });
        let from_context = context.secondary_storage.as_ref().unwrap();
        let from_options = context.options.secondary_storage.as_ref().unwrap();
        assert!(Arc::ptr_eq(from_context, from_options));
        assert_hides_arguments(from_context).await;
        assert_hides_arguments(from_options).await;
    }

    #[tokio::test]
    async fn redacts_errors_of_a_storage_that_a_plugin_provides() {
        for through_options in [true, false] {
            let mut context = context(BetterAuthOptions {
                plugins: vec![Arc::new(Provides { through_options })],
                ..Default::default()
            });
            assert!(context.session_config.cookie_refresh_update_age.is_some());
            context.init_plugins().await.unwrap();
            let from_context = context.secondary_storage.as_ref().unwrap();
            assert_hides_arguments(from_context).await;
            assert_eq!(context.options.secondary_storage.is_some(), through_options);
            if let Some(from_options) = &context.options.secondary_storage {
                assert!(Arc::ptr_eq(from_context, from_options));
            }
            assert_eq!(context.session_config.cookie_refresh_update_age, None);
        }
    }

    #[test]
    fn wraps_a_storage_only_once() {
        let mut context = context(BetterAuthOptions {
            secondary_storage: Some(Arc::new(NullStorage)),
            ..Default::default()
        });
        let wrapped = context.secondary_storage.clone().unwrap();
        context.normalize_storage();
        let options = context.options.secondary_storage.as_ref().unwrap();
        assert!(Arc::ptr_eq(&wrapped, options));
        assert!(Arc::ptr_eq(&wrapped, &context.secondary_storage.unwrap()));
    }
}

mod cookie_cache {
    //! Ported from `packages/better-auth/src/context/create-context.test.ts`.

    use super::*;

    const WARNING: &str = "`session.cookieCache.refreshCache` is enabled while";

    fn options(database: bool, secondary_storage: bool) -> BetterAuthOptions {
        BetterAuthOptions {
            database: database.then(|| DatabaseOption::Adapter(Arc::new(NullAdapter))),
            secondary_storage: secondary_storage.then(|| Arc::new(NullStorage) as _),
            ..Default::default()
        }
    }

    #[test]
    fn never_refreshes_itself_when_the_server_stores_sessions() {
        for (database, secondary_storage) in [(true, false), (false, true), (true, true)] {
            for refresh_cache in [
                None,
                Some(RefreshCacheOption::Enabled(false)),
                Some(RefreshCacheOption::Enabled(true)),
                Some(RefreshCacheOption::UpdateAge(None)),
                Some(RefreshCacheOption::UpdateAge(Some(10))),
            ] {
                let (lines, logger) = recording_logger();
                let mut options = options(database, secondary_storage);
                options.logger = Some(logger);
                options.session.cookie_cache.refresh_cache = refresh_cache;
                let context = context(options);
                assert_eq!(context.session_config.cookie_refresh_update_age, None);

                let requested =
                    refresh_cache.is_some_and(|it| it != RefreshCacheOption::Enabled(false));
                let lines = lines.lock().unwrap();
                assert_eq!(lines.len(), usize::from(requested), "{refresh_cache:?}");
                assert!(lines.iter().all(|line| line.contains(WARNING)));

                let cache = &context.options.session.cookie_cache;
                assert_eq!(cache.enabled, None);
                assert_eq!(cache.strategy, None);
                assert_eq!(cache.max_age, None);
                assert_eq!(
                    context.options.account.store_account_cookie,
                    (!database).then_some(true)
                );
                assert_eq!(
                    context.oauth_config.store_state_strategy,
                    StoreStateStrategy::Database
                );
            }
        }
    }

    #[test]
    fn holds_the_session_without_any_storage() {
        let (lines, logger) = recording_logger();
        let context = context(BetterAuthOptions {
            logger: Some(logger),
            ..options(false, false)
        });
        let cache = &context.options.session.cookie_cache;
        assert_eq!(cache.enabled, Some(true));
        assert_eq!(cache.strategy, Some(CookieCacheStrategy::Jwe));
        assert_eq!(cache.refresh_cache, Some(RefreshCacheOption::Enabled(true)));
        assert_eq!(cache.max_age, Some(7 * DAY));
        assert_eq!(context.options.account.store_account_cookie, Some(true));
        assert_eq!(
            context.session_config.cookie_refresh_update_age,
            Some(7 * DAY / 5)
        );
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn keeps_what_the_user_set() {
        let mut options = options(false, false);
        options.session.expires_in = Some(3600);
        options.account.store_account_cookie = Some(false);
        let cache = &mut options.session.cookie_cache;
        cache.strategy = Some(CookieCacheStrategy::Jwt);
        cache.refresh_cache = Some(RefreshCacheOption::UpdateAge(Some(10)));
        let context = context(options);
        let cache = &context.options.session.cookie_cache;
        assert_eq!(cache.enabled, Some(true));
        assert_eq!(cache.strategy, Some(CookieCacheStrategy::Jwt));
        assert_eq!(cache.max_age, Some(3600));
        assert_eq!(context.options.account.store_account_cookie, Some(false));
        assert_eq!(context.session_config.cookie_refresh_update_age, Some(10));
    }

    #[test]
    fn treats_zero_as_unset() {
        let mut options = options(false, false);
        options.session.expires_in = Some(0);
        options.session.cookie_cache.max_age = Some(0);
        let context = context(options);
        assert_eq!(context.session_config.expires_in, 7 * DAY);
        assert_eq!(context.session_config.cookie_refresh_update_age, Some(60));
    }

    #[test]
    fn can_be_told_not_to_refresh() {
        let mut options = options(false, false);
        options.session.cookie_cache.refresh_cache = Some(RefreshCacheOption::Enabled(false));
        let context = context(options);
        assert_eq!(context.session_config.cookie_refresh_update_age, None);
    }
}

mod trusted_origins {
    use super::*;

    fn trusting(origins: &[&str]) -> AuthContext {
        context(BetterAuthOptions {
            base_url: Some("https://app.example.com/api/auth".into()),
            trusted_origins: Some(TrustedOrigins::Static(
                origins.iter().copied().map(str::to_owned).collect(),
            )),
            ..Default::default()
        })
    }

    #[test]
    fn compares_origins_rather_than_whole_urls() {
        let context = trusting(&["https://trusted.com"]);
        for url in [
            "https://app.example.com",
            "https://app.example.com/dashboard?next=1#top",
            "https://trusted.com",
            "https://trusted.com/callback",
            "https://trusted.com:443/callback",
        ] {
            assert!(context.is_trusted_origin(url, false), "{url}");
        }
        for url in [
            "http://app.example.com",
            "https://app.example.com.evil.com",
            "https://app.example.com@evil.com",
            "https://evil.com/https://trusted.com",
            "https://sub.trusted.com",
            "https://trusted.com:8443",
        ] {
            assert!(!context.is_trusted_origin(url, true), "{url}");
        }
    }

    #[test]
    fn supports_wildcards() {
        let context = trusting(&["*.example.org", "https://*.secure.org", "myapp://*"]);
        for url in [
            "https://a.example.org/x",
            "http://a.example.org",
            "https://a.secure.org",
            "myapp://callback",
        ] {
            assert!(context.is_trusted_origin(url, false), "{url}");
        }
        for url in [
            "https://example.org.evil.com",
            "https://evil.com?.example.org",
            "http://a.secure.org",
            "other://callback",
        ] {
            assert!(!context.is_trusted_origin(url, false), "{url}");
        }
    }

    #[test]
    fn accepts_relative_paths_only_when_allowed_and_safe() {
        let context = trusting(&[]);
        for path in ["/", "/dashboard", "/dashboard?tab=1", "/a/b-c_d"] {
            assert!(context.is_trusted_origin(path, true), "{path}");
            assert!(!context.is_trusted_origin(path, false), "{path}");
        }
        for path in [
            "//evil.com",
            "/\\evil.com",
            "\\/evil.com",
            "/%5Cevil.com",
            "/\t/evil.com",
            "javascript:alert(1)",
            "data:text/html,x",
            "dashboard",
            "",
        ] {
            assert!(!context.is_trusted_origin(path, true), "{path}");
        }
    }

    #[test]
    fn ignores_malformed_origins() {
        let context = trusting(&["", "not a url", "https://", "://", "*"]);
        for url in ["not a url", "https://", "://", "", "null", "http:///"] {
            assert!(!context.is_trusted_origin(url, false), "{url:?}");
        }
        let context = AuthContext {
            base_url: String::new(),
            ..trusting(&[])
        };
        assert!(!context.is_trusted_origin("null", false));
        assert!(!context.is_trusted_origin("https://evil.com", false));
    }

    #[test]
    fn prefers_a_custom_matcher() {
        let context = AuthContext {
            trusted_origin_matcher: Some(Callback(Arc::new(|url, relative| {
                url == "custom" && relative
            }))),
            ..trusting(&[])
        };
        assert!(context.is_trusted_origin("custom", true));
        assert!(!context.is_trusted_origin("custom", false));
        assert!(!context.is_trusted_origin("https://app.example.com", true));
    }
}

mod password {
    use super::*;
    use crate::db::schema::Account;

    /// Counts the calls of the password functions.
    #[derive(Default)]
    struct Calls {
        hash: AtomicUsize,
        verify: AtomicUsize,
    }

    /// The context of a call with a body. Hashes are passwords in reverse.
    fn endpoint(body: Value) -> (AuthEndpointContext, Arc<Calls>) {
        let calls = Arc::new(Calls::default());
        let (hash_calls, verify_calls) = (calls.clone(), calls.clone());
        let reverse = |text: &str| text.chars().rev().collect::<String>();
        let options = BetterAuthOptions {
            email_and_password: EmailAndPasswordOptions {
                password: PasswordOptions {
                    hash: Some(AsyncCallback::from_async(move |password: String| {
                        hash_calls.hash.fetch_add(1, Ordering::Relaxed);
                        async move { Ok(reverse(&password)) }
                    })),
                    verify: Some(AsyncCallback::from_async(
                        move |input: PasswordVerification| {
                            verify_calls.verify.fetch_add(1, Ordering::Relaxed);
                            async move { Ok(reverse(&input.password) == input.hash) }
                        },
                    )),
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let account = |user_id: &str, password: Option<&str>| -> Account {
            serde_json::from_value(json!({
                "id": user_id, "userId": user_id, "accountId": user_id,
                "providerId": "credential", "password": password,
            }))
            .unwrap()
        };
        let adapter = MemoryInternalAdapter::default();
        adapter
            .accounts
            .lock()
            .unwrap()
            .extend([account("ada", Some("terces")), account("bob", None)]);
        let context = AuthContext {
            internal_adapter: Some(Arc::new(adapter)),
            ..context(options)
        };
        let mut endpoint = AuthEndpointContext::new(Arc::new(context));
        endpoint.body = body;
        (endpoint, calls)
    }

    async fn check(endpoint: &AuthEndpointContext, user_id: &str) -> Result<()> {
        let password = &endpoint.context.password;
        password.check_password(user_id, endpoint).await
    }

    #[track_caller]
    fn assert_code(result: Result<()>, code: &str) {
        let error = result.unwrap_err();
        let error = error.as_api_error().unwrap();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.code(), Some(code));
    }

    #[tokio::test]
    async fn accepts_the_right_password() {
        let (endpoint, calls) = endpoint(json!({ "password": "secret" }));
        check(&endpoint, "ada").await.unwrap();
        assert_eq!(calls.verify.load(Ordering::Relaxed), 1);
        assert_eq!(calls.hash.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn rejects_a_wrong_password() {
        let (endpoint, _) = endpoint(json!({ "password": "wrong" }));
        assert_code(check(&endpoint, "ada").await, "INVALID_PASSWORD");
    }

    #[tokio::test]
    async fn does_equal_work_for_a_user_without_a_password() {
        for user_id in ["bob", "nobody"] {
            let (endpoint, calls) = endpoint(json!({ "password": "secret" }));
            assert_code(check(&endpoint, user_id).await, "INVALID_PASSWORD");
            assert_eq!(calls.hash.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn rejects_a_missing_password() {
        for body in [
            Value::Null,
            json!({}),
            json!({ "password": "" }),
            json!({ "password": 1 }),
        ] {
            let (endpoint, calls) = endpoint(body);
            assert_code(check(&endpoint, "ada").await, "INVALID_PASSWORD");
            assert_eq!(calls.verify.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn limits_the_length_in_utf_16_units() {
        let (endpoint, calls) = endpoint(json!({ "password": "😀".repeat(65) }));
        assert_code(check(&endpoint, "ada").await, "PASSWORD_TOO_LONG");
        assert_eq!(calls.verify.load(Ordering::Relaxed), 0);
        let (endpoint, _) = self::endpoint(json!({ "password": "😀".repeat(64) }));
        assert_code(check(&endpoint, "ada").await, "INVALID_PASSWORD");
    }

    #[tokio::test]
    async fn fails_without_an_internal_adapter() {
        let endpoint = AuthEndpointContext::new(Arc::new(context(BetterAuthOptions::default())));
        let error = check(&endpoint, "ada").await.unwrap_err();
        assert!(error.to_string().contains("internal adapter"), "{error}");
    }
}

mod plugin_init {
    use super::*;

    struct Greeter(&'static str);

    type Init = dyn Fn(&AuthContext) -> PluginInit + Send + Sync;

    struct Initialized(&'static str, Box<Init>);

    #[async_trait]
    impl Plugin for Initialized {
        fn id(&self) -> &str {
            self.0
        }

        async fn init(&self, context: &AuthContext) -> Result<PluginInit> {
            Ok((self.1)(context))
        }
    }

    fn plugin(
        id: &'static str,
        init: impl Fn(&AuthContext) -> PluginInit + Send + Sync + 'static,
    ) -> Arc<dyn Plugin> {
        Arc::new(Initialized(id, Box::new(init)))
    }

    /// A plugin that only provides options.
    fn provides(id: &'static str, options: PartialBetterAuthOptions) -> Arc<dyn Plugin> {
        plugin(id, move |_| PluginInit {
            options: Some(options.clone()),
            ..Default::default()
        })
    }

    fn origins(origins: &[&str]) -> Option<TrustedOrigins> {
        let origins = origins.iter().copied().map(str::to_owned).collect();
        Some(TrustedOrigins::Static(origins))
    }

    #[tokio::test]
    async fn shares_extensions_with_later_plugins_and_requests() {
        let mut context = context(BetterAuthOptions {
            plugins: vec![
                plugin("first", |_| PluginInit {
                    context: Some(Box::new(|context| {
                        context.extensions.insert(Greeter("hello"));
                    })),
                    ..Default::default()
                }),
                plugin("second", |context| {
                    assert_eq!(context.extensions.get::<Greeter>().unwrap().0, "hello");
                    PluginInit::default()
                }),
            ],
            ..Default::default()
        });
        context.init_plugins().await.unwrap();
        let endpoint = AuthEndpointContext::new(Arc::new(context));
        let greeter = endpoint.context.extensions.get::<Greeter>().unwrap();
        assert_eq!(greeter.0, "hello");
    }

    #[tokio::test]
    async fn fills_in_options_the_user_did_not_set() {
        let field = DBFieldAttribute::default;
        let mut user = UserOptions::default();
        user.model.additional_fields = IndexMap::from([("role".into(), field())]);
        let mut defaults = PartialBetterAuthOptions {
            app_name: Some("Plugin".into()),
            email_and_password: EmailAndPasswordOptions {
                enabled: Some(true),
                min_password_length: Some(12),
                ..Default::default()
            },
            disabled_paths: vec!["/plugin".into()],
            advanced: AdvancedOptions {
                cookie_prefix: Some("plugin".into()),
                default_cookie_attributes: Some(CookieOptions {
                    secure: Some(true),
                    path: Some("/plugin".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        defaults.user.model.additional_fields =
            IndexMap::from([("role".into(), field()), ("tier".into(), field())]);
        let later = PartialBetterAuthOptions {
            app_name: Some("Later".into()),
            telemetry: super::super::super::TelemetryOptions {
                debug: Some(true),
                enabled: None,
            },
            ..Default::default()
        };
        let mut context = context(BetterAuthOptions {
            plugins: vec![provides("defaults", defaults), provides("later", later)],
            email_and_password: EmailAndPasswordOptions {
                enabled: Some(false),
                ..Default::default()
            },
            user,
            disabled_paths: vec!["/user".into()],
            advanced: AdvancedOptions {
                default_cookie_attributes: Some(CookieOptions {
                    path: Some("/user".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        });
        context.init_plugins().await.unwrap();
        let options = &context.options;
        assert_eq!(options.app_name.as_deref(), Some("Plugin"));
        // An explicit `false` is not the same as an unset option.
        assert_eq!(options.email_and_password.enabled, Some(false));
        assert_eq!(options.email_and_password.min_password_length, Some(12));
        assert_eq!(options.disabled_paths, ["/user", "/plugin"]);
        assert_eq!(options.advanced.cookie_prefix.as_deref(), Some("plugin"));
        let attributes = options.advanced.default_cookie_attributes.as_ref().unwrap();
        assert_eq!(attributes.path.as_deref(), Some("/user"));
        assert_eq!(attributes.secure, Some(true));
        let fields: Vec<_> = options.user.model.additional_fields.keys().collect();
        assert_eq!(fields, ["role", "tier"]);
        assert_eq!(options.telemetry.debug, Some(true));
    }

    #[tokio::test]
    async fn plugins_see_the_options_of_the_user() {
        let options = PartialBetterAuthOptions {
            app_name: Some("Plugin".into()),
            ..Default::default()
        };
        let mut context = context(BetterAuthOptions {
            plugins: vec![
                provides("first", options),
                plugin("second", |context| {
                    assert_eq!(context.options.app_name, None);
                    PluginInit {
                        context: Some(Box::new(|context| context.options = Arc::default())),
                        ..Default::default()
                    }
                }),
            ],
            ..Default::default()
        });
        context.init_plugins().await.unwrap();
        assert_eq!(context.options.app_name.as_deref(), Some("Plugin"));
        assert_eq!(context.options.plugins.len(), 2);
    }

    #[tokio::test]
    async fn runs_the_hooks_of_the_user_last() {
        let hooks = || {
            let before = AsyncCallback::from_async(|_| async { Ok(Default::default()) });
            let mut hooks = DatabaseHooks::default();
            hooks.user.create = OperationHooks {
                before: Some(before),
                after: None,
            };
            hooks
        };
        let options = PartialBetterAuthOptions {
            database_hooks: Some(hooks()),
            ..Default::default()
        };
        let mut context = context(BetterAuthOptions {
            plugins: vec![
                provides("none", PartialBetterAuthOptions::default()),
                provides("hooked", options),
            ],
            ..Default::default()
        });
        let hooks = context.init_plugins().await.unwrap();
        let sources: Vec<_> = hooks.iter().map(|hooks| &*hooks.source).collect();
        assert_eq!(sources, ["plugin:hooked", "user"]);
        assert!(hooks[0].hooks.user.create.before.is_some());
        // They are not mistaken for hooks of the user.
        assert!(hooks[1].hooks.user.create.before.is_none());
        let user = &context.options.database_hooks.user;
        assert!(user.create.before.is_none());
    }

    #[tokio::test]
    async fn trusts_the_origins_of_plugins_too() {
        let fixed = PartialBetterAuthOptions {
            trusted_origins: origins(&["https://plugin.test"]),
            ..Default::default()
        };
        let mut context = context(BetterAuthOptions {
            trusted_origins: origins(&["https://user.test"]),
            plugins: vec![provides("fixed", fixed.clone())],
            ..Default::default()
        });
        context.init_plugins().await.unwrap();
        let Some(TrustedOrigins::Static(combined)) = &context.options.trusted_origins else {
            panic!("the origins are fixed");
        };
        assert_eq!(*combined, ["https://user.test", "https://plugin.test"]);

        let dynamic = PartialBetterAuthOptions {
            trusted_origins: Some(TrustedOrigins::Dynamic(AsyncCallback::from_async(
                |request: Option<Arc<AuthRequest>>| async move {
                    let path = request.map(|request| request.uri().path().to_owned());
                    Ok(vec![path.unwrap_or_default()])
                },
            ))),
            ..Default::default()
        };
        let mut context = self::context(BetterAuthOptions {
            trusted_origins: origins(&["https://user.test"]),
            plugins: vec![provides("dynamic", dynamic), provides("fixed", fixed)],
            ..Default::default()
        });
        context.init_plugins().await.unwrap();
        let Some(TrustedOrigins::Dynamic(resolve)) = &context.options.trusted_origins else {
            panic!("the origins depend on the request");
        };
        let mut request = AuthRequest::default();
        *request.uri_mut() = "/path".parse().unwrap();
        assert_eq!(
            resolve(Some(Arc::new(request))).await.unwrap(),
            ["https://user.test", "https://plugin.test", "/path"]
        );
        assert_eq!(
            resolve(None).await.unwrap(),
            ["https://user.test", "https://plugin.test"]
        );
    }
}

#[test]
fn hides_credentials_in_debug_output() {
    let secret = |version| VersionedSecret {
        version,
        value: format!("{SENTINEL}-{version}"),
    };
    let options = BetterAuthOptions {
        secret: Some(SENTINEL.into()),
        secrets: Some(vec![secret(2), secret(1)]),
        ..Default::default()
    };
    let debug = assert_redacted(&options);
    assert!(debug.contains("secret: Some([redacted])"), "{debug}");
    let mut context = context(options);
    context.extensions.insert(SENTINEL.to_owned());
    let debug = assert_redacted(&context);
    assert!(debug.contains("app_name: \"Better Auth\""), "{debug}");

    let mut session = session_of("ada");
    session.session.token = SENTINEL.into();
    assert_redacted(&session);
    assert_redacted(&VerifiedCookieCache {
        payload: CookieCachePayload {
            session: session.session,
            user: session.user,
            updated_at: 0,
            version: None,
        },
        expires_at: 0,
    });
}
