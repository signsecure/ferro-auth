//! Options that plugins contribute.
//!
//! Upstream merges them with `defu`: what the user set wins, nested objects
//! are merged field by field, and lists are joined.

use std::collections::HashSet;
use std::sync::Arc;

use indexmap::IndexMap;

use super::*;
use crate::db::SecondaryStorage;
use crate::db::schema::DBFieldAttribute;
use crate::env::Logger;

/// The options [`Plugin::init`] can provide.
///
/// Except for [`database_hooks`](Self::database_hooks) and
/// [`trusted_origins`](Self::trusted_origins), they are defaults for what the
/// user did not set. Lists are appended to those of the user, and maps gain the
/// missing keys.
///
/// The secret, database, base URL, base path, and plugins are missing, because
/// they are resolved before plugins run.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct PartialBetterAuthOptions {
    pub app_name: Option<String>,
    pub secondary_storage: Option<Arc<dyn SecondaryStorage>>,
    pub email_verification: EmailVerificationOptions,
    pub email_and_password: EmailAndPasswordOptions,
    pub social_providers: Vec<Arc<dyn SocialProvider>>,
    pub user: UserOptions,
    pub session: SessionOptions,
    pub account: AccountOptions,
    pub verification: VerificationOptions,
    /// Trusted next to the origins of the user.
    pub trusted_origins: Option<TrustedOrigins>,
    pub rate_limit: RateLimitOptions,
    pub advanced: AdvancedOptions,
    pub logger: Option<Logger>,
    /// Run before the hooks of the user.
    pub database_hooks: Option<DatabaseHooks>,
    pub on_api_error: OnApiErrorOptions,
    pub hooks: GlobalHooks,
    pub disabled_paths: Vec<String>,
    pub telemetry: TelemetryOptions,
    pub experimental: ExperimentalOptions,
}

/// Database hooks and where they come from.
#[derive(Debug, Clone)]
pub struct SourcedDatabaseHooks {
    /// `user`, or `plugin:` followed by the plugin id.
    pub source: String,
    /// The hooks.
    pub hooks: DatabaseHooks,
}

impl BetterAuthOptions {
    /// Fills in the options of a plugin, except for the parts that are combined
    /// rather than used as defaults: its trusted origins and database hooks.
    pub(super) fn fill_from_plugin(
        &mut self,
        defaults: PartialBetterAuthOptions,
    ) -> (Option<TrustedOrigins>, Option<DatabaseHooks>) {
        let PartialBetterAuthOptions {
            app_name,
            secondary_storage,
            email_verification,
            email_and_password,
            social_providers,
            user,
            session,
            account,
            verification,
            trusted_origins,
            rate_limit,
            advanced,
            logger,
            database_hooks,
            on_api_error,
            hooks,
            disabled_paths,
            telemetry,
            experimental,
        } = defaults;
        self.app_name.fill(app_name);
        self.secondary_storage.fill(secondary_storage);
        self.email_verification.fill(email_verification);
        self.email_and_password.fill(email_and_password);
        let configured: HashSet<String> = self
            .social_providers
            .iter()
            .map(|provider| provider.id().to_owned())
            .collect();
        self.social_providers.extend(
            social_providers
                .into_iter()
                .filter(|provider| !configured.contains(provider.id())),
        );
        self.user.fill(user);
        self.session.fill(session);
        self.account.fill(account);
        self.verification.fill(verification);
        self.rate_limit.fill(rate_limit);
        self.advanced.fill(advanced);
        self.logger.fill(logger);
        self.on_api_error.fill(on_api_error);
        self.hooks.fill(hooks);
        self.disabled_paths.fill(disabled_paths);
        self.telemetry.fill(telemetry);
        self.experimental.fill(experimental);
        (trusted_origins, database_hooks)
    }
}

/// Completes a value with defaults.
trait Fill {
    /// Takes over what is missing. A value that is set stays.
    fn fill(&mut self, defaults: Self);
}

impl<T: Fill> Fill for Option<T> {
    fn fill(&mut self, defaults: Self) {
        match (self, defaults) {
            (Some(value), Some(defaults)) => value.fill(defaults),
            (value @ None, defaults) => *value = defaults,
            (Some(_), None) => {}
        }
    }
}

impl<V: Fill> Fill for IndexMap<String, V> {
    fn fill(&mut self, defaults: Self) {
        for (key, default) in defaults {
            match self.get_mut(&key) {
                Some(value) => value.fill(default),
                None => {
                    self.insert(key, default);
                }
            }
        }
    }
}

impl Fill for Vec<String> {
    fn fill(&mut self, defaults: Self) {
        self.extend(defaults);
    }
}

impl Fill for TrustedProviders {
    fn fill(&mut self, defaults: Self) {
        if let (Self::Static(providers), Self::Static(defaults)) = (self, defaults) {
            providers.fill(defaults);
        }
    }
}

impl<T: ?Sized> Fill for Arc<T> {
    fn fill(&mut self, _defaults: Self) {}
}

impl<F: ?Sized> Fill for Callback<F> {
    fn fill(&mut self, _defaults: Self) {}
}

/// Values without parts, which are kept or replaced as a whole.
macro_rules! whole_values {
    ($($type:ty),* $(,)?) => {
        $(impl Fill for $type {
            fn fill(&mut self, _defaults: Self) {}
        })*
    };
}

whole_values!(
    bool,
    i32,
    i64,
    u64,
    usize,
    String,
    chrono::DateTime<chrono::Utc>,
    Logger,
    DBFieldAttribute,
    CookieCacheStrategy,
    CookieCacheVersion,
    CookiePrefix,
    CustomRateLimitRule,
    GenerateId,
    RateLimitStorageKind,
    RefreshCacheOption,
    SameSite,
    StoreIdentifierConfig,
    StoreStateStrategy,
);

/// Structs that are completed field by field. Every field has to be listed.
macro_rules! nested_values {
    ($($type:ident { $($field:ident),* $(,)? })*) => {
        $(impl Fill for $type {
            fn fill(&mut self, defaults: Self) {
                let Self { $($field),* } = defaults;
                $(self.$field.fill($field);)*
            }
        })*
    };
}

nested_values! {
    EmailVerificationOptions {
        send_verification_email,
        send_on_sign_up,
        send_on_sign_in,
        auto_sign_in_after_verification,
        expires_in,
        before_email_verification,
        after_email_verification,
    }
    EmailAndPasswordOptions {
        enabled,
        disable_sign_up,
        require_email_verification,
        max_password_length,
        min_password_length,
        send_reset_password,
        reset_password_token_expires_in,
        on_password_reset,
        password,
        auto_sign_in,
        revoke_sessions_on_password_reset,
        on_existing_user_sign_up,
        custom_synthetic_user,
    }
    PasswordOptions { hash, verify }
    ModelOptions { model_name, fields, additional_fields }
    UserOptions { model, validate_user_info, change_email, delete_user }
    ChangeEmailOptions {
        enabled,
        send_change_email_confirmation,
        update_email_without_verification,
    }
    DeleteUserOptions {
        enabled,
        send_delete_account_verification,
        before_delete,
        after_delete,
        delete_token_expires_in,
    }
    SessionOptions {
        model,
        expires_in,
        update_age,
        disable_session_refresh,
        defer_session_refresh,
        store_session_in_database,
        preserve_session_in_database,
        cookie_cache,
        fresh_age,
    }
    CookieCacheOptions { max_age, enabled, strategy, refresh_cache, version }
    AccountOptions {
        model,
        update_account_on_sign_in,
        account_linking,
        encrypt_oauth_tokens,
        skip_state_cookie_check,
        store_state_strategy,
        store_account_cookie,
    }
    AccountLinkingOptions {
        enabled,
        disable_implicit_linking,
        require_local_email_verified,
        trusted_providers,
        allow_different_emails,
        allow_unlinking_all,
        update_user_info_on_link,
    }
    VerificationOptions { model, disable_cleanup, store_identifier, store_in_database }
    RateLimitOptions {
        enabled,
        window,
        max,
        custom_rules,
        storage,
        custom_storage,
        model_name,
        fields,
    }
    AdvancedOptions {
        ip_address,
        use_secure_cookies,
        disable_csrf_check,
        disable_origin_check,
        cross_sub_domain_cookies,
        cookies,
        default_cookie_attributes,
        cookie_prefix,
        database,
        trusted_proxy_headers,
        background_tasks,
        skip_trailing_slashes,
    }
    IpAddressOptions { ip_address_headers, disable_ip_tracking, ipv6_subnet, trusted_proxies }
    CrossSubDomainCookies { enabled, additional_cookies, domain }
    CookieOverride { name, attributes }
    CookieOptions {
        domain,
        expires,
        http_only,
        max_age,
        path,
        secure,
        same_site,
        partitioned,
        prefix,
    }
    DatabaseSettings { default_find_many_limit, generate_id, joins, validate_schema }
    OnApiErrorOptions { throw, on_error, error_url, customize_default_error_page }
    ErrorPageOptions {
        colors,
        size,
        font,
        disable_title_border,
        disable_corner_decorations,
        disable_background_grid,
    }
    ErrorPageColors {
        background,
        foreground,
        primary,
        primary_foreground,
        muted_foreground,
        border,
        destructive,
        title_border,
        title_color,
        grid_color,
        card_background,
        corner_border,
    }
    ErrorPageSize { radius_sm, radius_md, radius_lg, text_sm, text_2xl, text_4xl, text_6xl }
    ErrorPageFont { default_family, mono_family }
    GlobalHooks { before, after }
    TelemetryOptions { enabled, debug }
    ExperimentalOptions { instrumentation }
    InstrumentationOptions { enabled }
}
