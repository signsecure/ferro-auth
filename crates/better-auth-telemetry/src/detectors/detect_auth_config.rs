//! Sanitized Better Auth configuration detector.
//!
//! Ported from `packages/telemetry/src/detectors/detect-auth-config.ts`.
//!
//! Never includes secrets, `baseURL`, `appName`, raw cookie prefixes, raw
//! domains, OAuth credentials, trusted origin URLs, connection strings, error
//! URLs, or arbitrary user schema/enum strings.

use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::types::{
    BetterAuthOptions, GenerateId, RateLimitStorageKind, TrustedOrigins, TrustedProviders,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::types::TelemetryContext;

/// Restricts `context.database` to known safe database engine/ORM identifiers,
/// rejecting connection strings, URLs, paths, credentials, and arbitrary strings.
fn sanitize_known_database(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Some("postgresql"),
        "mysql" | "mysql2" => Some("mysql"),
        "mariadb" => Some("mariadb"),
        "sqlite" | "sqlite3" | "better-sqlite3" => Some("sqlite"),
        "mongodb" | "mongo" | "mongoose" => Some("mongodb"),
        "mssql" | "sqlserver" => Some("mssql"),
        "cockroachdb" => Some("cockroachdb"),
        "libsql" | "turso" => Some("libsql"),
        "d1" => Some("d1"),
        "prisma" => Some("prisma"),
        "drizzle" | "drizzle-orm" => Some("drizzle"),
        "kysely" => Some("kysely"),
        "memory" | "in-memory" => Some("memory"),
        _ => None,
    }
}

/// Restricts `context.adapter` to known safe adapter identifiers, rejecting
/// URLs, paths, credentials, and arbitrary user strings.
fn sanitize_known_adapter(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "prisma" => Some("prisma"),
        "drizzle" => Some("drizzle"),
        "mongodb" | "mongo" => Some("mongodb"),
        "kysely" => Some("kysely"),
        "memory" | "in-memory" => Some("memory"),
        "sqlite" => Some("sqlite"),
        "postgres" | "postgresql" => Some("postgresql"),
        "mysql" => Some("mysql"),
        "mariadb" => Some("mariadb"),
        "mssql" => Some("mssql"),
        "libsql" => Some("libsql"),
        "d1" => Some("d1"),
        "custom" => Some("custom"),
        _ => None,
    }
}

fn opt_field_map_count(map: &IndexMap<String, String>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        json!(map.len())
    }
}

/// Emits structural count/boolean metadata for custom `additionalFields`
/// without copying arbitrary field names or enum values.
fn opt_additional_fields_metadata(fields: &IndexMap<String, DBFieldAttribute>) -> Value {
    if fields.is_empty() {
        return Value::Null;
    }
    json!({
        "count": fields.len(),
        "hasRequired": fields.values().any(|attr| attr.required == Some(true)),
        "hasReturned": fields.values().any(|attr| attr.returned == Some(true)),
        "hasInput": fields.values().any(|attr| attr.input == Some(true)),
        "hasUnique": fields.values().any(|attr| attr.unique == Some(true)),
        "hasIndex": fields.values().any(|attr| attr.index == Some(true)),
    })
}

fn generate_id_label(gen_id: Option<&GenerateId>) -> Value {
    match gen_id {
        None => Value::Null,
        Some(GenerateId::Disabled) => json!(false),
        Some(GenerateId::Serial) => json!("serial"),
        Some(GenerateId::Uuid) => json!("uuid"),
        Some(GenerateId::Custom(_)) => json!("custom"),
    }
}

fn rate_limit_storage_label(storage: Option<RateLimitStorageKind>) -> Value {
    match storage {
        None => Value::Null,
        Some(RateLimitStorageKind::Memory) => json!("memory"),
        Some(RateLimitStorageKind::Database) => json!("database"),
        Some(RateLimitStorageKind::SecondaryStorage) => json!("secondary-storage"),
    }
}

/// Extracts a sanitized, secret-free JSON summary of [`BetterAuthOptions`] for
/// telemetry `init` events.
///
/// Mirrors `getTelemetryAuthConfig(options, context)` in
/// `packages/telemetry/src/detectors/detect-auth-config.ts`.
pub async fn get_telemetry_auth_config(
    options: &BetterAuthOptions,
    context: Option<&TelemetryContext>,
) -> Value {
    let social_providers: Vec<Value> = options
        .social_providers
        .iter()
        .map(|provider| {
            json!({
                "id": provider.id(),
                "disableIdTokenSignIn": !provider.supports_id_token_sign_in(),
                "disableImplicitSignUp": provider.disable_implicit_sign_up(),
                "disableSignUp": provider.disable_sign_up(),
                "overrideUserInfoOnSignIn": provider.override_user_info_on_sign_in(),
                "refreshAccessToken": provider.supports_token_refresh(),
            })
        })
        .collect();

    let plugins: Value = if options.plugins.is_empty() {
        Value::Null
    } else {
        json!(
            options
                .plugins
                .iter()
                .map(|p| p.id().to_owned())
                .collect::<Vec<_>>()
        )
    };

    let trusted_providers: Value = match &options.account.account_linking.trusted_providers {
        Some(TrustedProviders::Static(providers)) => json!(providers.len()),
        Some(TrustedProviders::Dynamic(_)) | None => Value::Null,
    };

    let trusted_origins: Value = match &options.trusted_origins {
        Some(TrustedOrigins::Static(origins)) => json!(origins.len()),
        Some(TrustedOrigins::Dynamic(_)) | None => Value::Null,
    };

    let cross_sub_domain = options.advanced.cross_sub_domain_cookies.as_ref();
    let cross_sub_domain_additional: Value = cross_sub_domain
        .filter(|c| !c.additional_cookies.is_empty())
        .map(|c| json!(c.additional_cookies.len()))
        .unwrap_or(Value::Null);

    let default_cookie_attrs = options.advanced.default_cookie_attributes.as_ref();

    let database = context
        .and_then(|c| c.database.as_deref())
        .and_then(sanitize_known_database);
    let adapter = context
        .and_then(|c| c.adapter.as_deref())
        .and_then(sanitize_known_adapter);

    json!({
        "database": database,
        "adapter": adapter,
        "emailVerification": {
            "sendVerificationEmail": options.email_verification.send_verification_email.is_some(),
            "sendOnSignUp": options.email_verification.send_on_sign_up.unwrap_or(false),
            "sendOnSignIn": options.email_verification.send_on_sign_in.unwrap_or(false),
            "autoSignInAfterVerification": options.email_verification.auto_sign_in_after_verification.unwrap_or(false),
            "expiresIn": options.email_verification.expires_in,
            "beforeEmailVerification": options.email_verification.before_email_verification.is_some(),
            "afterEmailVerification": options.email_verification.after_email_verification.is_some(),
        },
        "emailAndPassword": {
            "enabled": options.email_and_password.enabled.unwrap_or(false),
            "disableSignUp": options.email_and_password.disable_sign_up.unwrap_or(false),
            "requireEmailVerification": options.email_and_password.require_email_verification.unwrap_or(false),
            "maxPasswordLength": options.email_and_password.max_password_length,
            "minPasswordLength": options.email_and_password.min_password_length,
            "sendResetPassword": options.email_and_password.send_reset_password.is_some(),
            "resetPasswordTokenExpiresIn": options.email_and_password.reset_password_token_expires_in,
            "onPasswordReset": options.email_and_password.on_password_reset.is_some(),
            "password": {
                "hash": options.email_and_password.password.hash.is_some(),
                "verify": options.email_and_password.password.verify.is_some(),
            },
            "autoSignIn": options.email_and_password.auto_sign_in.unwrap_or(false),
            "revokeSessionsOnPasswordReset": options.email_and_password.revoke_sessions_on_password_reset.unwrap_or(false),
        },
        "socialProviders": social_providers,
        "plugins": plugins,
        "user": {
            "modelName": options.user.model.model_name.is_some(),
            "fields": opt_field_map_count(&options.user.model.fields),
            "additionalFields": opt_additional_fields_metadata(&options.user.model.additional_fields),
            "changeEmail": {
                "enabled": options.user.change_email.enabled,
                "sendChangeEmailConfirmation": options.user.change_email.send_change_email_confirmation.is_some(),
            },
        },
        "verification": {
            "modelName": options.verification.model.model_name.is_some(),
            "disableCleanup": options.verification.disable_cleanup,
            "fields": opt_field_map_count(&options.verification.model.fields),
        },
        "session": {
            "modelName": options.session.model.model_name.is_some(),
            "additionalFields": opt_additional_fields_metadata(&options.session.model.additional_fields),
            "cookieCache": {
                "enabled": options.session.cookie_cache.enabled,
                "maxAge": options.session.cookie_cache.max_age,
                "strategy": options.session.cookie_cache.strategy,
            },
            "disableSessionRefresh": options.session.disable_session_refresh,
            "expiresIn": options.session.expires_in,
            "fields": opt_field_map_count(&options.session.model.fields),
            "freshAge": options.session.fresh_age,
            "preserveSessionInDatabase": options.session.preserve_session_in_database,
            "storeSessionInDatabase": options.session.store_session_in_database,
            "updateAge": options.session.update_age,
        },
        "account": {
            "modelName": options.account.model.model_name.is_some(),
            "fields": opt_field_map_count(&options.account.model.fields),
            "encryptOAuthTokens": options.account.encrypt_oauth_tokens,
            "updateAccountOnSignIn": options.account.update_account_on_sign_in,
            "accountLinking": {
                "enabled": options.account.account_linking.enabled,
                "trustedProviders": trusted_providers,
                "updateUserInfoOnLink": options.account.account_linking.update_user_info_on_link,
                "allowUnlinkingAll": options.account.account_linking.allow_unlinking_all,
            },
        },
        "hooks": {
            "after": options.hooks.after.is_some(),
            "before": options.hooks.before.is_some(),
        },
        "secondaryStorage": options.secondary_storage.is_some(),
        "advanced": {
            // Only presence boolean; never leaks the actual cookie prefix value.
            "cookiePrefix": options.advanced.cookie_prefix.is_some(),
            "cookies": !options.advanced.cookies.is_empty(),
            "crossSubDomainCookies": {
                // Only presence boolean; never leaks the actual domain value.
                "domain": cross_sub_domain.and_then(|c| c.domain.as_ref()).is_some(),
                "enabled": cross_sub_domain.map(|c| c.enabled),
                "additionalCookies": cross_sub_domain_additional,
            },
            "database": {
                "generateId": generate_id_label(options.advanced.database.generate_id.as_ref()),
                "defaultFindManyLimit": options.advanced.database.default_find_many_limit,
            },
            "useSecureCookies": options.advanced.use_secure_cookies,
            "ipAddress": {
                "disableIpTracking": options.advanced.ip_address.disable_ip_tracking,
                "ipAddressHeaders": options.advanced.ip_address.ip_address_headers.as_ref().map(Vec::len),
            },
            "disableCSRFCheck": options.advanced.disable_csrf_check,
            "cookieAttributes": {
                "expires": default_cookie_attrs.and_then(|c| c.expires),
                "secure": default_cookie_attrs.and_then(|c| c.secure),
                "sameSite": default_cookie_attrs.and_then(|c| c.same_site),
                // Only presence boolean; never leaks the actual domain or path value.
                "domain": default_cookie_attrs.and_then(|c| c.domain.as_ref()).is_some(),
                "path": default_cookie_attrs.and_then(|c| c.path.as_ref()).is_some(),
                "httpOnly": default_cookie_attrs.and_then(|c| c.http_only),
            },
        },
        "trustedOrigins": trusted_origins,
        "rateLimit": {
            "storage": rate_limit_storage_label(options.rate_limit.storage),
            "modelName": options.rate_limit.model_name.is_some(),
            "window": options.rate_limit.window,
            "customStorage": options.rate_limit.custom_storage.is_some(),
            "enabled": options.rate_limit.enabled,
            "max": options.rate_limit.max,
        },
        "onAPIError": {
            // Only presence boolean; never leaks the actual error URL.
            "errorURL": options.on_api_error.error_url.as_ref().is_some_and(|s| !s.is_empty()),
            "onError": options.on_api_error.on_error.is_some(),
            "throw": options.on_api_error.throw,
        },
        "logger": {
            "disabled": Value::Null,
            "level": options.logger.as_ref().map(|l| l.level().as_str()),
            "log": false,
        },
        "databaseHooks": {
            "user": {
                "create": {
                    "after": options.database_hooks.user.create.after.is_some(),
                    "before": options.database_hooks.user.create.before.is_some(),
                },
                "update": {
                    "after": options.database_hooks.user.update.after.is_some(),
                    "before": options.database_hooks.user.update.before.is_some(),
                },
            },
            "session": {
                "create": {
                    "after": options.database_hooks.session.create.after.is_some(),
                    "before": options.database_hooks.session.create.before.is_some(),
                },
                "update": {
                    "after": options.database_hooks.session.update.after.is_some(),
                    "before": options.database_hooks.session.update.before.is_some(),
                },
            },
            "account": {
                "create": {
                    "after": options.database_hooks.account.create.after.is_some(),
                    "before": options.database_hooks.account.create.before.is_some(),
                },
                "update": {
                    "after": options.database_hooks.account.update.after.is_some(),
                    "before": options.database_hooks.account.update.before.is_some(),
                },
            },
            "verification": {
                "create": {
                    "after": options.database_hooks.verification.create.after.is_some(),
                    "before": options.database_hooks.verification.create.before.is_some(),
                },
                "update": {
                    "after": options.database_hooks.verification.update.after.is_some(),
                    "before": options.database_hooks.verification.update.before.is_some(),
                },
            },
        },
    })
}

/// Alias for [`get_telemetry_auth_config`].
pub async fn detect_auth_config(
    options: &BetterAuthOptions,
    context: Option<&TelemetryContext>,
) -> Value {
    get_telemetry_auth_config(options, context).await
}
