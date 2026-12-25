//! Constructs a fully migrated SQLite [`BetterAuth`] instance with all built-in
//! and standalone ecosystem plugins wired together, alongside its in-process MCP
//! protected resource handler.

use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::Bytes;
use better_auth::{BetterAuth, BetterAuthBuilder, BetterAuthOptions};
use better_auth_adapters::SqliteAdapter;
use better_auth_api_key::{
    ApiKeyConfigurationOptions, ApiKeyOptions, ApiKeyReferenceType, try_api_key_configs,
};
use better_auth_cimd::{CimdOptions, cimd};
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, AuthRequest, AuthResponse, BaseUrlConfig, CookieCacheOptions,
    CookieCacheStrategy, EmailAndPasswordOptions, EmailLink, EmailVerificationOptions, Plugin,
    RateLimitOptions, SessionOptions, TrustedOrigins, User,
};
use better_auth_i18n::{I18nOptions, LocaleDetectionStrategy, i18n, locales};
use better_auth_mcp::{
    McpOptions, ProtectedRequestHandler, RequireMcpAuthOptions, mcp, require_mcp_auth,
};
use better_auth_oauth_provider::types::{Claims, OAuthOptions};
use better_auth_passkey::{PasskeyOptions, try_passkey};
use better_auth_plugins_auth::{
    BearerPlugin, Delivery, EmailOtpPlugin, JwtPlugin, MagicLinkPlugin, MultiSessionPlugin,
    OneTimeTokenPlugin, PhoneNumberPlugin, TwoFactorPlugin, UsernamePlugin,
};
use better_auth_plugins_org::admin::{AdminOptions, admin};
use better_auth_plugins_org::organization::{
    DynamicAccessControlOptions, InvitationEmail, OrganizationOptions, TeamOptions, default_ac,
    organization,
};
use better_auth_plugins_web::{
    AnonymousOptions, DeviceAuthorizationOptions, LastLoginMethodOptions, OpenAPIOptions,
    SiwePluginOptions, anonymous, device_authorization, last_login_method, open_api, siwe,
};
use better_auth_scim::{ScimOptions, scim};
use better_auth_sso::{SsoOptions, sso};
use better_auth_stripe::{
    FreeTrialOptions, InMemoryStripeClient, OrganizationStripeOptions, PlansSource,
    ReqwestStripeClient, StripeClient, StripeOptions, StripePlan, StripePrice, StripeRecurring,
    SubscriptionOptions, stripe,
};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use serde_json::{Value, json};
use url::Url;

use crate::config::ServerConfig;
use crate::outbox::{Outbox, OutboxMessage};

/// A live server instance pairing an initialized, SQLite-migrated [`BetterAuth`]
/// engine with its in-process MCP protected resource handler and plugin list.
pub struct RuntimeInstance {
    /// The core Better Auth engine.
    pub auth: Arc<BetterAuth>,
    /// In-process MCP protected request handler for `/mcp`.
    pub mcp_handler: ProtectedRequestHandler,
    /// Optional handle to the in-memory Stripe client (present in test mode or when no API key is set).
    pub in_memory_stripe: Option<Arc<InMemoryStripeClient>>,
    /// Ordered IDs of all mounted plugins.
    pub plugin_ids: Vec<String>,
}

/// Extracts an RFC 3986 authority string (host + optional port) from `base_url` for SIWE.
fn extract_siwe_domain(base_url: &str) -> String {
    if let Ok(parsed) = Url::parse(base_url)
        && let Some(host) = parsed.host_str()
    {
        return match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
    }
    "localhost".to_owned()
}

/// Opens a SQLite adapter for `db_path` (either `:memory:` or a filesystem path).
fn open_sqlite(db_path: &str, force_in_memory: bool) -> Result<SqliteAdapter> {
    if force_in_memory || db_path == ":memory:" {
        SqliteAdapter::in_memory().context("failed to open in-memory SQLite database")
    } else {
        SqliteAdapter::open(db_path)
            .with_context(|| format!("failed to open SQLite database at {db_path}"))
    }
}

/// Plugins built for an auth instance plus any in-memory Stripe test handle.
struct BuiltPlugins {
    plugins: Vec<Arc<dyn Plugin>>,
    in_memory_stripe: Option<Arc<InMemoryStripeClient>>,
}

/// Builds the full list of Better Auth plugins wired to `outbox`, `config`, and `base_url`.
fn build_plugins(config: &ServerConfig, base_url: &str, outbox: &Outbox) -> Result<BuiltPlugins> {
    // 1. Two-Factor Authentication
    let tf_outbox = outbox.clone();
    let two_factor_plugin = Arc::new(TwoFactorPlugin {
        issuer: Some("BetterAuthRust".to_owned()),
        send_otp: Some(AsyncCallback::from_async(
            move |(user, delivery): (User, Delivery)| {
                let outbox = tf_outbox.clone();
                async move {
                    outbox.push(
                        OutboxMessage::new("two-factor-otp", user.email)
                            .with_otp(Some(delivery.code)),
                    );
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    // 2. JWT & JWKS (/api/auth/jwks, /api/auth/token)
    let jwt_plugin = Arc::new(JwtPlugin::default());

    // 3. Bearer token auth
    let bearer_plugin = Arc::new(BearerPlugin::default());

    // 4. Multi-session
    let multi_session_plugin = Arc::new(MultiSessionPlugin::default());

    // 5. Email OTP
    let email_otp_outbox = outbox.clone();
    let email_otp_plugin = Arc::new(EmailOtpPlugin::new(AsyncCallback::from_async(
        move |delivery: Delivery| {
            let outbox = email_otp_outbox.clone();
            async move {
                outbox.push(
                    OutboxMessage::new("email-otp", delivery.destination)
                        .with_otp(Some(delivery.code))
                        .with_extra(json!({ "type": delivery.purpose })),
                );
                Ok(())
            }
        },
    )));

    // 6. Magic Link
    let magic_link_outbox = outbox.clone();
    let magic_link_plugin = Arc::new(MagicLinkPlugin::new(AsyncCallback::from_async(
        move |delivery: Delivery| {
            let outbox = magic_link_outbox.clone();
            async move {
                outbox.push(
                    OutboxMessage::new("magic-link", delivery.destination)
                        .with_url(delivery.url)
                        .with_token(Some(delivery.code)),
                );
                Ok(())
            }
        },
    )));

    // 7. One-Time Token
    let one_time_token_plugin = Arc::new(OneTimeTokenPlugin::default());

    // 8. Username
    let username_plugin = Arc::new(UsernamePlugin::default());

    // 9. Phone Number
    let phone_otp_outbox = outbox.clone();
    let phone_reset_outbox = outbox.clone();
    let phone_number_plugin = Arc::new(PhoneNumberPlugin {
        send_otp: Some(AsyncCallback::from_async(move |delivery: Delivery| {
            let outbox = phone_otp_outbox.clone();
            async move {
                outbox.push(
                    OutboxMessage::new("phone-otp", delivery.destination)
                        .with_otp(Some(delivery.code)),
                );
                Ok(())
            }
        })),
        send_password_reset_otp: Some(AsyncCallback::from_async(move |delivery: Delivery| {
            let outbox = phone_reset_outbox.clone();
            async move {
                outbox.push(
                    OutboxMessage::new("phone-reset-otp", delivery.destination)
                        .with_otp(Some(delivery.code)),
                );
                Ok(())
            }
        })),
        ..Default::default()
    });

    // 10. Organization (teams + dynamic access control + invitations)
    let org_outbox = outbox.clone();
    let organization_plugin = organization(OrganizationOptions {
        ac: Some(default_ac()),
        dynamic_access_control: DynamicAccessControlOptions {
            enabled: true,
            ..Default::default()
        },
        teams: TeamOptions {
            enabled: true,
            ..Default::default()
        },
        send_invitation_email: Some(AsyncCallback::from_async(move |inv: InvitationEmail| {
            let outbox = org_outbox.clone();
            async move {
                outbox.push(
                    OutboxMessage::new("org-invitation", inv.email)
                        .with_token(Some(inv.id))
                        .with_extra(json!({
                            "organizationId": inv.organization.id(),
                            "role": inv.role,
                        })),
                );
                Ok(())
            }
        })),
        ..Default::default()
    });

    // 11. Admin
    let admin_plugin = admin(AdminOptions::default()).context("failed to build admin plugin")?;

    // 12. Anonymous
    let anonymous_plugin = Arc::new(anonymous(AnonymousOptions::default()));

    // 13. Device Authorization (RFC 8628)
    let device_auth_plugin = Arc::new(device_authorization(DeviceAuthorizationOptions::default()));

    // 14. Last Login Method
    let last_login_method_plugin = Arc::new(last_login_method(LastLoginMethodOptions {
        store_in_database: true,
        ..Default::default()
    }));

    // 15. OpenAPI 3.1 + Scalar Reference
    let open_api_plugin = Arc::new(open_api(OpenAPIOptions::default()));

    // 16. SIWE (Sign-In With Ethereum using pure-Rust secp256k1 ecrecover)
    let siwe_domain = extract_siwe_domain(base_url);
    let siwe_plugin = Arc::new(siwe(SiwePluginOptions::new(siwe_domain)));

    // 17. i18n (all 23 built-in locale packs)
    let i18n_plugin = Arc::new(
        i18n(I18nOptions {
            translations: locales::all_locales(),
            default_locale: Some("en".to_owned()),
            detection: Some(vec![
                LocaleDetectionStrategy::Header,
                LocaleDetectionStrategy::Cookie,
                LocaleDetectionStrategy::Session,
            ]),
            ..Default::default()
        })
        .context("failed to build i18n plugin")?,
    );

    // 18. CIMD (OAuth Client ID Metadata Documents — auto-discovered by OAuth Provider)
    let cimd_plugin =
        Arc::new(cimd(CimdOptions::default()).context("failed to build cimd plugin")?);

    // 19. API Key (user keys with session emulation + organization keys)
    let api_key_plugin = try_api_key_configs(
        vec![
            ApiKeyConfigurationOptions {
                config_id: Some("default".to_owned()),
                enable_session_for_api_keys: Some(true),
                enable_metadata: Some(true),
                references: Some(ApiKeyReferenceType::User),
                ..Default::default()
            },
            ApiKeyConfigurationOptions {
                config_id: Some("organization".to_owned()),
                enable_metadata: Some(true),
                references: Some(ApiKeyReferenceType::Organization),
                ..Default::default()
            },
        ],
        ApiKeyOptions::default(),
    )
    .context("failed to build api-key plugin")?;

    // 20. Passkey (WebAuthn)
    let passkey_plugin =
        try_passkey(PasskeyOptions::default()).context("failed to build passkey plugin")?;

    // 21. OAuth 2.1 / OIDC Provider + MCP protected resource metadata (single shared provider)
    let mcp_resource = format!("{}/mcp", base_url.trim_end_matches('/'));
    let oauth_options = OAuthOptions {
        login_page: "/login".to_owned(),
        consent_page: "/consent".to_owned(),
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: config.test_mode,
        ..Default::default()
    };
    let oauth_mcp_plugin = Arc::new(
        mcp(McpOptions {
            resource: mcp_resource,
            oauth: oauth_options,
        })
        .context("failed to build oauth-provider / mcp plugin")?,
    );

    // 22. Enterprise SSO (OIDC + SAML)
    let sso_plugin = sso(SsoOptions::default());

    // 23. SCIM 2.0 Directory Provisioning (domain-separated >=32-char managed secret)
    let scim_managed_secret = better_auth_crypto::sign_hmac_base64url_nopad(
        "better-auth-scim-managed-secret",
        config.secret.as_bytes(),
    );
    let scim_plugin = scim(ScimOptions {
        managed_secret: Some(scim_managed_secret),
        ..Default::default()
    })
    .context("failed to build scim plugin")?;

    // 24. Stripe Subscriptions & Billing
    let (stripe_client, in_memory_stripe): (
        Arc<dyn StripeClient>,
        Option<Arc<InMemoryStripeClient>>,
    ) = if config.test_mode || config.stripe_secret_key.is_none() {
        let mock = InMemoryStripeClient::new();
        mock.seed_price(StripePrice {
            id: "price_starter".to_owned(),
            lookup_key: Some("starter".to_owned()),
            recurring: Some(StripeRecurring {
                interval: Some("month".to_owned()),
                usage_type: Some("licensed".to_owned()),
            }),
        });
        mock.seed_price(StripePrice {
            id: "price_pro".to_owned(),
            lookup_key: Some("pro".to_owned()),
            recurring: Some(StripeRecurring {
                interval: Some("month".to_owned()),
                usage_type: Some("licensed".to_owned()),
            }),
        });
        (mock.clone(), Some(mock))
    } else {
        let api_key = config.stripe_secret_key.as_deref().unwrap_or_default();
        let live = ReqwestStripeClient::new(api_key)
            .context("failed to initialize ReqwestStripeClient")?;
        (Arc::new(live), None)
    };

    let mut stripe_options =
        StripeOptions::new(stripe_client, config.stripe_webhook_secret.clone());
    stripe_options.create_customer_on_sign_up = true;
    stripe_options.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    stripe_options.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "starter".to_owned(),
                price_id: Some("price_starter".to_owned()),
                ..Default::default()
            },
            StripePlan {
                name: "pro".to_owned(),
                price_id: Some("price_pro".to_owned()),
                free_trial: Some(FreeTrialOptions {
                    days: 14,
                    on_trial_start: None,
                    on_trial_end: None,
                    on_trial_expired: None,
                }),
                ..Default::default()
            },
        ]),
        ..Default::default()
    });
    let stripe_plugin = stripe(stripe_options);

    let plugins: Vec<Arc<dyn Plugin>> = vec![
        two_factor_plugin,
        jwt_plugin,
        bearer_plugin,
        multi_session_plugin,
        email_otp_plugin,
        magic_link_plugin,
        one_time_token_plugin,
        username_plugin,
        phone_number_plugin,
        organization_plugin,
        admin_plugin,
        anonymous_plugin,
        device_auth_plugin,
        last_login_method_plugin,
        open_api_plugin,
        siwe_plugin,
        i18n_plugin,
        cimd_plugin,
        api_key_plugin,
        passkey_plugin,
        oauth_mcp_plugin,
        sso_plugin,
        scim_plugin,
        stripe_plugin,
    ];

    Ok(BuiltPlugins {
        plugins,
        in_memory_stripe,
    })
}

/// Constructs [`BetterAuthOptions`] with all core features and plugins configured.
pub fn build_options(
    config: &ServerConfig,
    base_url: &str,
    outbox: &Outbox,
) -> Result<(BetterAuthOptions, Option<Arc<InMemoryStripeClient>>)> {
    let BuiltPlugins {
        plugins,
        in_memory_stripe,
    } = build_plugins(config, base_url, outbox)?;

    let reset_outbox = outbox.clone();
    let verify_outbox = outbox.clone();

    let trusted_origins = config.all_trusted_origins(base_url);
    let use_secure_cookies = base_url.starts_with("https://");

    let options = BetterAuthOptions {
        app_name: Some("Better Auth Rust".to_owned()),
        base_url: Some(BaseUrlConfig::Static(
            base_url.trim_end_matches('/').to_owned(),
        )),
        base_path: Some("/api/auth".to_owned()),
        secret: Some(config.secret.clone()),
        email_and_password: EmailAndPasswordOptions {
            enabled: Some(true),
            require_email_verification: Some(false),
            send_reset_password: Some(AsyncCallback::from_async(move |link: EmailLink| {
                let outbox = reset_outbox.clone();
                async move {
                    outbox.push(
                        OutboxMessage::new("reset-password", link.user.email)
                            .with_url(Some(link.url))
                            .with_token(Some(link.token)),
                    );
                    Ok(())
                }
            })),
            ..Default::default()
        },
        email_verification: EmailVerificationOptions {
            send_verification_email: Some(AsyncCallback::from_async(move |link: EmailLink| {
                let outbox = verify_outbox.clone();
                async move {
                    outbox.push(
                        OutboxMessage::new("verification", link.user.email)
                            .with_url(Some(link.url))
                            .with_token(Some(link.token)),
                    );
                    Ok(())
                }
            })),
            send_on_sign_up: Some(false),
            auto_sign_in_after_verification: Some(true),
            ..Default::default()
        },
        session: SessionOptions {
            cookie_cache: CookieCacheOptions {
                enabled: Some(config.cookie_cache_enabled),
                strategy: Some(CookieCacheStrategy::Compact),
                ..Default::default()
            },
            ..Default::default()
        },
        trusted_origins: Some(TrustedOrigins::Static(trusted_origins)),
        rate_limit: RateLimitOptions {
            enabled: Some(config.rate_limit_enabled),
            ..Default::default()
        },
        advanced: AdvancedOptions {
            cookie_prefix: Some(config.cookie_prefix.clone()),
            use_secure_cookies: Some(use_secure_cookies),
            disable_origin_check: Some(false),
            ..Default::default()
        },
        plugins,
        ..Default::default()
    };

    Ok((options, in_memory_stripe))
}

/// Builds a fresh, fully migrated [`RuntimeInstance`].
///
/// Migrations are executed on the SQLite database before [`BetterAuth::context`]
/// initializes plugin startup hooks (such as OAuth resource seeding).
pub async fn build_runtime_instance(
    config: &ServerConfig,
    base_url: &str,
    outbox: &Outbox,
    force_in_memory: bool,
) -> Result<RuntimeInstance> {
    let (options, in_memory_stripe) = build_options(config, base_url, outbox)?;
    let plugin_ids: Vec<String> = options.plugins.iter().map(|p| p.id().to_owned()).collect();

    let db = open_sqlite(&config.db_path, force_in_memory)?;
    Box::pin(db.migrate(&options))
        .await
        .context("failed to run SQLite migrations for better-auth-server")?;

    let auth = BetterAuthBuilder::new(options).sqlite(db).build();

    // Eagerly initialize the shared AuthContext so plugin init hooks run before READY is printed.
    let _ctx = Box::pin(auth.context())
        .await
        .context("failed to initialize BetterAuth context")?;

    let mcp_resource = format!("{}/mcp", base_url.trim_end_matches('/'));
    let mcp_handler = require_mcp_auth(
        auth.clone(),
        |_req: AuthRequest, claims: Claims| async move {
            let body = json!({
                "ok": true,
                "subject": claims.get("sub").cloned().unwrap_or(Value::Null),
                "clientId": claims.get("azp").cloned().unwrap_or(Value::Null),
                "scope": claims.get("scope").cloned().unwrap_or(Value::Null),
            });
            let mut resp = AuthResponse::new(Bytes::from(body.to_string()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(resp)
        },
        RequireMcpAuthOptions {
            resource: Some(mcp_resource),
            ..Default::default()
        },
    )
    .context("failed to build MCP protected request handler")?;

    Ok(RuntimeInstance {
        auth: Arc::new(auth),
        mcp_handler,
        in_memory_stripe,
        plugin_ids,
    })
}
