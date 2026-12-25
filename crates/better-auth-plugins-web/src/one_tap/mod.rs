//! Google One Tap sign-in plugin.
//!
//! Ported from `packages/better-auth/src/plugins/one-tap/`.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth::cookies::set_session_cookie;
use better_auth::db::parse_user_output;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::db::schema::AccountKey;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error};
use better_auth_core::types::{
    EndpointDef, EndpointMetadata, GetUserInfoInput, HttpMethod, OAuth2Tokens, Plugin,
    ProviderInfo, UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_oauth2::{
    ClientIdConfig, JwksResolver, OAuth2UserInfo, OAuthIdTokenConfig, parse_string_boolean,
    verify_id_token,
};
use better_auth_social_providers::oauth2::{
    HandleOAuthUserInfo, OAuthAccountData, handle_oauth_user_info,
    oauth_callback_error_codes as cb_codes,
};
use better_auth_social_providers::providers::{
    VerifyGoogleIdTokenOptions, is_google_hosted_domain_allowed, verify_google_id_token,
};
use better_auth_social_providers::{ProviderBridge, SocialUser, get_social_user_info};
use chrono::{Duration, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::common::{body_str, fail};

const ONE_TAP_NONCE_PREFIX: &str = "one-tap-nonce:";
const DEFAULT_ONE_TAP_NONCE_TTL_SECS: i64 = 300;

/// Options for the [`one_tap`] plugin.
#[derive(Debug, Clone, Default)]
pub struct OneTapOptions {
    /// Disables sign-up for new users. Defaults to `false`.
    pub disable_sign_up: bool,
    /// Deprecated alias for `disable_sign_up`.
    pub disable_signup: bool,
    /// Google OAuth Client ID (falls back to `social_providers` Google provider `client_id`).
    pub client_id: Option<String>,
    /// Optional Google Workspace hosted domain (`hd`) restriction when no Google social provider is configured.
    pub hd: Option<String>,
    /// Optional JWKS URL override (defaults to Google's certs endpoint; useful for offline testing).
    pub jwks_url: Option<String>,
    /// Opt-in server-issued single-use nonce challenge mode.
    ///
    /// When `true`, callers must first obtain a nonce from `POST /one-tap/nonce`, include it
    /// in the Google One Tap ID token `nonce` claim AND in the `POST /one-tap/callback` body;
    /// the nonce is atomically consumed on first verification. Defaults to `false`.
    pub require_server_nonce: bool,
    /// Lifetime in seconds of server-issued nonces when `require_server_nonce` is enabled.
    /// Defaults to `300` (5 minutes).
    pub nonce_ttl_seconds: Option<i64>,
}

/// The Google One Tap plugin.
#[derive(Debug, Clone)]
pub struct OneTapPlugin {
    options: Arc<OneTapOptions>,
}

/// Creates a new [`OneTapPlugin`].
pub fn one_tap(options: OneTapOptions) -> OneTapPlugin {
    OneTapPlugin {
        options: Arc::new(options),
    }
}

fn extract_audience(options: &OneTapOptions, bridge: Option<&ProviderBridge>) -> Vec<String> {
    if let Some(ref cid) = options.client_id
        && !cid.is_empty()
    {
        return vec![cid.clone()];
    }
    if let Some(bridge) = bridge
        && let Some(prov_opts) = bridge.options()
        && let Some(ref cid) = prov_opts.client_id
    {
        match cid {
            ClientIdConfig::Single(s) if !s.is_empty() => return vec![s.clone()],
            ClientIdConfig::Multiple(list) => {
                let valid: Vec<String> = list.iter().filter(|s| !s.is_empty()).cloned().collect();
                if !valid.is_empty() {
                    return valid;
                }
            }
            _ => {}
        }
    }
    Vec::new()
}

#[async_trait]
impl Plugin for OneTapPlugin {
    fn id(&self) -> &str {
        "one-tap"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();
        let opts = self.options.clone();

        let opts_nonce = self.options.clone();
        let nonce_ep = create_auth_endpoint(
            "/one-tap/nonce",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("oneTapNonce".to_owned()),
                metadata: EndpointMetadata {
                    no_store: true,
                    openapi: Some(json!({
                        "summary": "Issue a single-use One Tap nonce challenge",
                        "description": "Generates and stores a single-use nonce for Google One Tap verification",
                        "responses": {
                            "200": {
                                "description": "Issued nonce",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "nonce": { "type": "string" }
                                            },
                                            "required": ["nonce"]
                                        }
                                    }
                                }
                            }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            move |ctx| {
                let opts = opts_nonce.clone();
                Box::pin(async move {
                    let ttl_secs = opts
                        .nonce_ttl_seconds
                        .unwrap_or(DEFAULT_ONE_TAP_NONCE_TTL_SECS)
                        .max(1);
                    let nonce =
                        generate_random_string(32, Alphabet::Alphanumeric).map_err(Error::other)?;
                    let internal = ctx.context.require_internal_adapter()?;
                    let mut record = DbRecord::new();
                    record.insert(
                        "identifier".to_owned(),
                        DbValue::String(format!("{ONE_TAP_NONCE_PREFIX}{nonce}")),
                    );
                    record.insert("value".to_owned(), DbValue::String(nonce.clone()));
                    record.insert(
                        "expiresAt".to_owned(),
                        DbValue::Date(Utc::now() + Duration::seconds(ttl_secs)),
                    );
                    let created = internal.create_verification_value(record).await?;
                    if created.is_none() {
                        return Err(fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION,
                        ));
                    }
                    Ok(json!({ "nonce": nonce }))
                })
            },
        );
        endpoints.insert("oneTapNonce".to_owned(), nonce_ep);

        let callback = create_auth_endpoint(
            "/one-tap/callback",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("oneTapCallback".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "summary": "One tap callback",
                        "description": "Use this endpoint to authenticate with Google One Tap",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "idToken": { "type": "string" },
                                            "nonce": { "type": "string" },
                                            "callbackURL": { "type": "string" }
                                        },
                                        "required": ["idToken"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "Successful response",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "token": { "type": "string" },
                                                "user": { "$ref": "#/components/schemas/User" }
                                            }
                                        }
                                    }
                                }
                            },
                            "400": { "description": "Invalid token" }
                        }
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    let Some(id_token) = body_str(&ctx, "idToken").map(str::to_owned) else {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "idToken is required",
                        )
                        .into());
                    };
                    let nonce = body_str(&ctx, "nonce").map(str::to_owned);

                    if opts.require_server_nonce {
                        let Some(ref supplied_nonce) = nonce else {
                            return Err(ApiError::with_message(
                                StatusCode::BAD_REQUEST,
                                "nonce is required",
                            )
                            .into());
                        };
                        let internal = ctx.context.require_internal_adapter()?;
                        let consumed = internal
                            .consume_verification_value(&format!(
                                "{ONE_TAP_NONCE_PREFIX}{supplied_nonce}"
                            ))
                            .await?;
                        if consumed.is_none() {
                            return Err(ApiError::with_message(
                                StatusCode::BAD_REQUEST,
                                "invalid or expired nonce",
                            )
                            .into());
                        }
                    }

                    let google_provider = ctx
                        .context
                        .social_providers
                        .iter()
                        .find(|p| p.id() == "google")
                        .cloned();
                    let bridge = google_provider.as_deref().and_then(ProviderBridge::of);

                    let audience = extract_audience(&opts, bridge);
                    if audience.is_empty() {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "Google client ID is required for One Tap. Set it on the oneTap plugin (clientId) or on socialProviders.google.",
                        )
                        .into());
                    }

                    // Always preserve Google provider ID-token claim restrictions (including `hd`
                    // in `verify_claims`) even when `opts.jwks_url` overrides the JWKS endpoint
                    // or when a custom `get_user_info` profile resolver is configured.
                    let payload = if let Some(bridge) = bridge
                        && let Some(OAuthIdTokenConfig::Jwks(jwks_cfg)) =
                            bridge.provider().id_token_config()
                    {
                        let mut cfg = jwks_cfg.clone();
                        cfg.audience = audience.clone();
                        if let Some(ref custom_jwks_url) = opts.jwks_url {
                            cfg.jwks = JwksResolver::RemoteUrl(custom_jwks_url.clone());
                        }
                        verify_id_token(&id_token, &cfg, nonce.as_deref())
                            .await
                            .ok()
                            .map(|v| v.payload)
                    } else {
                        verify_google_id_token(&VerifyGoogleIdTokenOptions {
                            token: id_token.clone(),
                            audience: audience.clone(),
                            nonce: nonce.clone(),
                            jwks_url: opts.jwks_url.clone(),
                        })
                        .await
                    };

                    let Some(payload) = payload else {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "invalid id token",
                        )
                        .into());
                    };

                    let Some(sub) = payload
                        .get("sub")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                    else {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "invalid id token",
                        )
                        .into());
                    };

                    if !is_google_hosted_domain_allowed(opts.hd.as_deref(), payload.get("hd")) {
                        ctx.context.logger.error(
                            &format!(
                                "Google One Tap sign-in rejected: id token hosted domain (hd) \"{}\" does not satisfy the configured \"hd\" option \"{}\".",
                                payload
                                    .get("hd")
                                    .and_then(Value::as_str)
                                    .unwrap_or("<missing>"),
                                opts.hd.as_deref().unwrap_or_default(),
                            ),
                            &[],
                        );
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "invalid id token",
                        )
                        .into());
                    }

                    let tokens = OAuth2Tokens {
                        id_token: Some(id_token.clone()),
                        scopes: Some(vec![
                            "openid".to_owned(),
                            "profile".to_owned(),
                            "email".to_owned(),
                        ]),
                        ..Default::default()
                    };

                    let (mut social_user, raw_profile) = if let Some(ref provider) = google_provider
                    {
                        let input = GetUserInfoInput {
                            tokens: tokens.clone(),
                            expected_id_token_nonce: nonce.clone(),
                            user: None,
                        };
                        let Some(info) = get_social_user_info(&**provider, &input).await? else {
                            return Err(ApiError::with_message(
                                StatusCode::BAD_REQUEST,
                                "invalid id token",
                            )
                            .into());
                        };
                        (info.user, info.data)
                    } else {
                        let user = SocialUser {
                            info: OAuth2UserInfo {
                                name: payload
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                                email: payload
                                    .get("email")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                                image: payload
                                    .get("picture")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                                email_verified: parse_string_boolean(payload.get("email_verified"))
                                    .unwrap_or(false),
                            },
                            additional: Map::new(),
                        };
                        (user, Value::Object(payload.clone()))
                    };

                    let Some(raw_email) =
                        social_user.info.email.as_deref().filter(|e| !e.is_empty())
                    else {
                        return Err(ApiError::with_message(
                            StatusCode::BAD_REQUEST,
                            "Email not available in token",
                        )
                        .into());
                    };
                    social_user.info.email = Some(raw_email.to_ascii_lowercase());
                    if social_user.info.name.is_none() {
                        social_user.info.name = Some(String::new());
                    }

                    let provider_disable_sign_up = google_provider
                        .as_deref()
                        .is_some_and(|p| p.disable_sign_up());
                    let override_user_info = google_provider
                        .as_deref()
                        .is_some_and(|p| p.override_user_info_on_sign_in());

                    let account_key = AccountKey {
                        provider_id: "google".to_owned(),
                        account_id: sub,
                    };
                    let account_data = OAuthAccountData::new(account_key, &tokens);

                    let outcome = handle_oauth_user_info(
                        &ctx,
                        HandleOAuthUserInfo {
                            user_info: social_user,
                            account: account_data,
                            account_fields: Default::default(),
                            callback_url: None,
                            disable_sign_up: opts.disable_sign_up
                                || opts.disable_signup
                                || provider_disable_sign_up,
                            override_user_info,
                            source: Some(UserProvisioningSource {
                                method: ValidateUserInfoMethod::OAuth,
                                oauth: Some(ProviderInfo {
                                    provider_id: "google".to_owned(),
                                    profile: raw_profile.as_object().cloned(),
                                }),
                                sso: None,
                            }),
                            ..Default::default()
                        },
                    )
                    .await?;

                    if let Some(err) = outcome.error() {
                        let code = err.code();
                        if code == cb_codes::EMAIL_NOT_VERIFIED {
                            return Err(fail(
                                StatusCode::FORBIDDEN,
                                BASE_ERROR_CODES.EMAIL_NOT_VERIFIED,
                            ));
                        }
                        let message = match code.as_str() {
                            "signup_disabled" => "signup disabled".to_owned(),
                            other => other.replace('_', " "),
                        };
                        return Err(
                            ApiError::with_message(StatusCode::UNAUTHORIZED, message).into()
                        );
                    }

                    let Some(signed_in) = outcome.signed_in() else {
                        return Err(ApiError::with_message(
                            StatusCode::UNAUTHORIZED,
                            "unable to create session",
                        )
                        .into());
                    };

                    let token = signed_in.session.session.token.clone();
                    let user_json =
                        parse_user_output(&ctx.context.options, &signed_in.session.user)?;
                    set_session_cookie(&ctx, signed_in.session, None).await?;

                    Ok(json!({
                        "token": token,
                        "user": user_json,
                    }))
                })
            },
        );
        endpoints.insert("oneTapCallback".to_owned(), callback);
        endpoints
    }
}
