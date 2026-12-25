//! Route handlers for the Passkey plugin (7 endpoints).

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use better_auth::api::middlewares::authorization::{
    ForbiddenStatus, IdSource, ResourceOwnershipConfig, require_resource_ownership,
};
use better_auth::api::routes::session::{
    GetSessionOptions, fresh_session_middleware, get_authoritative_session_from_ctx,
    get_session_from_ctx, is_stateful, sensitive_session_middleware, session_middleware,
};
use better_auth::cookies::{get_signed_cookie, set_signed_cookie};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::{AuthEndpointContext, current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{
    CreateArgs, FindManyArgs, FindOneArgs, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Result};
use better_auth_core::types::{
    BaseUrlConfig, CookieOptions, CreateSessionOptions, EndpointDef, EndpointMetadata, HttpMethod,
    SessionWithUser,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use chrono::Duration;
use http::StatusCode;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error_codes::PASSKEY_ERROR_CODES;
use crate::schema::PASSKEY_TABLE_NAME;
use crate::types::{
    AfterAuthenticationVerificationArgs, AfterRegistrationVerificationArgs,
    PasskeyExtensionsResolver, PasskeyOptions, PasskeyRegistrationUser, ResolveUserArgs,
};
use crate::utils::{get_expected_origins, get_rp_id};
use crate::webauthn::{
    CredentialDescriptor, VerifyAuthenticationParams, VerifyRegistrationParams,
    generate_authentication_options, generate_registration_options, verify_authentication_response,
    verify_registration_response,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum RegistrationSource {
    Session {
        #[serde(rename = "tokenHash")]
        token_hash: String,
    },
    Resolver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredChallengeUserData {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredChallengeValue {
    #[serde(rename = "type")]
    ceremony: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_source: Option<RegistrationSource>,
    expected_challenge: String,
    user_data: StoredChallengeUserData,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<String>,
}

fn hash_session_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn registration_source_matches(
    source: Option<&RegistrationSource>,
    session_token: Option<&str>,
) -> bool {
    match source {
        Some(RegistrationSource::Resolver) => true,
        Some(RegistrationSource::Session { token_hash }) => match session_token {
            Some(tok) => {
                let computed = hash_session_token(tok);
                bool::from(token_hash.as_bytes().ct_eq(computed.as_bytes()))
            }
            None => false,
        },
        None => false,
    }
}

fn registration_source_for(
    record_source: bool,
    session_token: Option<&str>,
) -> Option<RegistrationSource> {
    if !record_source {
        return None;
    }
    match session_token {
        None => Some(RegistrationSource::Resolver),
        Some(tok) => Some(RegistrationSource::Session {
            token_hash: hash_session_token(tok),
        }),
    }
}

fn expected_origin_unavailable(ctx: &AuthEndpointContext) -> ApiError {
    ctx.context
        .logger
        .error(PASSKEY_ERROR_CODES.ORIGIN_NOT_CONFIGURED.message, &[]);
    ApiError::from(
        StatusCode::INTERNAL_SERVER_ERROR,
        PASSKEY_ERROR_CODES.ORIGIN_NOT_CONFIGURED,
    )
}

fn static_base_url(ctx: &AuthEndpointContext) -> Option<&str> {
    match &ctx.context.options.base_url {
        Some(BaseUrlConfig::Static(url)) => Some(url.as_str()),
        _ => None,
    }
}

async fn resolve_extensions(
    resolver: Option<&PasskeyExtensionsResolver>,
    ctx: &Arc<AuthEndpointContext>,
) -> Result<Option<Value>> {
    match resolver {
        None => Ok(None),
        Some(PasskeyExtensionsResolver::Static(v)) => Ok(Some(v.clone())),
        Some(PasskeyExtensionsResolver::Dynamic(f)) => f(ctx.clone()).await,
    }
}

async fn resolve_registration_user(
    opts: &PasskeyOptions,
    ctx: &Arc<AuthEndpointContext>,
) -> Result<PasskeyRegistrationUser> {
    let require_session = opts
        .registration
        .as_ref()
        .and_then(|r| r.require_session)
        .unwrap_or(true);

    if require_session {
        let Some(session) = ctx.session() else {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                PASSKEY_ERROR_CODES.SESSION_REQUIRED,
            )
            .into());
        };
        if session.user.id.is_empty() {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                PASSKEY_ERROR_CODES.SESSION_REQUIRED,
            )
            .into());
        }
        let name = if !session.user.email.is_empty() {
            session.user.email.clone()
        } else {
            session.user.id.clone()
        };
        return Ok(PasskeyRegistrationUser {
            id: session.user.id,
            name: name.clone(),
            display_name: Some(name),
        });
    }

    if let Some(session) = get_authoritative_session_from_ctx(ctx).await
        && !session.user.id.is_empty()
    {
        let name = if !session.user.email.is_empty() {
            session.user.email.clone()
        } else {
            session.user.id.clone()
        };
        return Ok(PasskeyRegistrationUser {
            id: session.user.id,
            name: name.clone(),
            display_name: Some(name),
        });
    }

    let Some(resolver) = opts
        .registration
        .as_ref()
        .and_then(|r| r.resolve_user.as_ref())
    else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.RESOLVE_USER_REQUIRED,
        )
        .into());
    };

    let context = ctx
        .query
        .get("context")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let resolved = resolver(ResolveUserArgs {
        ctx: ctx.clone(),
        context,
    })
    .await?;

    if resolved.id.is_empty() || resolved.name.is_empty() {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.RESOLVED_USER_INVALID,
        )
        .into());
    }

    Ok(resolved)
}

fn passkey_record_to_json(rec: &DbRecord) -> Value {
    DbValue::Object(rec.clone()).into()
}

fn passkey_credential_descriptors(records: &[DbRecord]) -> Vec<CredentialDescriptor> {
    records
        .iter()
        .filter_map(|rec| {
            let id = rec
                .get("credentialID")
                .and_then(DbValue::as_str)?
                .to_owned();
            let transports = rec
                .get("transports")
                .and_then(DbValue::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                });
            Some(CredentialDescriptor {
                id,
                cred_type: "public-key".to_owned(),
                transports,
            })
        })
        .collect()
}

fn build_challenge_cookie(
    ctx: &AuthEndpointContext,
    cookie_name: &str,
    max_age_secs: i64,
) -> Result<better_auth_core::types::BetterAuthCookie> {
    let mut cookie = if let Some(ref create) = ctx.context.create_auth_cookie {
        create(cookie_name, None)
    } else {
        better_auth_core::types::BetterAuthCookie {
            name: cookie_name.to_owned(),
            attributes: CookieOptions::default(),
        }
    };
    cookie.attributes.max_age = Some(max_age_secs);
    Ok(cookie)
}

/// `GET /passkey/generate-register-options`
pub fn generate_passkey_registration_options(
    opts: Arc<PasskeyOptions>,
    max_age_in_seconds: i64,
) -> EndpointDef {
    let require_session = opts
        .registration
        .as_ref()
        .and_then(|r| r.require_session)
        .unwrap_or(true);

    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
        openapi: Some(json!({
            "operationId": "generatePasskeyRegistrationOptions",
            "description": "Generate registration options for a new passkey",
            "parameters": [
                {
                    "name": "authenticatorAttachment",
                    "in": "query",
                    "required": false,
                    "description": "Type of authenticator to use for registration. \"platform\" for device-specific authenticators, \"cross-platform\" for authenticators that can be used across devices.",
                    "schema": {
                        "type": "string",
                        "enum": ["platform", "cross-platform"]
                    }
                },
                {
                    "name": "name",
                    "in": "query",
                    "required": false,
                    "description": "Optional custom name for the passkey.",
                    "schema": { "type": "string" }
                },
                {
                    "name": "context",
                    "in": "query",
                    "required": false,
                    "description": "Optional context for passkey-first registration flows.",
                    "schema": { "type": "string" }
                }
            ],
            "responses": {
                "200": {
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "challenge": { "type": "string" },
                                    "rp": {
                                        "type": "object",
                                        "properties": {
                                            "name": { "type": "string" },
                                            "id": { "type": "string" }
                                        }
                                    },
                                    "user": {
                                        "type": "object",
                                        "properties": {
                                            "id": { "type": "string" },
                                            "name": { "type": "string" },
                                            "displayName": { "type": "string" }
                                        }
                                    },
                                    "pubKeyCredParams": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "type": { "type": "string" },
                                                "alg": { "type": "number" }
                                            }
                                        }
                                    },
                                    "timeout": { "type": "number" },
                                    "excludeCredentials": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "type": { "type": "string" },
                                                "transports": {
                                                    "type": "array",
                                                    "items": { "type": "string" }
                                                }
                                            }
                                        }
                                    },
                                    "authenticatorSelection": {
                                        "type": "object",
                                        "properties": {
                                            "authenticatorAttachment": { "type": "string" },
                                            "requireResidentKey": { "type": "boolean" },
                                            "userVerification": { "type": "string" }
                                        }
                                    },
                                    "attestation": { "type": "string" },
                                    "extensions": { "type": "object" }
                                }
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.operation_id = Some("generatePasskeyRegistrationOptions".to_owned());
    if require_session {
        endpoint_opts
            .middlewares
            .push(sensitive_session_middleware());
        endpoint_opts.middlewares.push(fresh_session_middleware());
    }

    create_auth_endpoint(
        "/passkey/generate-register-options",
        endpoint_opts,
        move |ctx| {
            let opts = opts.clone();
            Box::pin(async move {
                handle_generate_register_options(ctx, &opts, require_session, max_age_in_seconds)
                    .await
            })
        },
    )
}

async fn handle_generate_register_options(
    ctx: Arc<AuthEndpointContext>,
    opts: &PasskeyOptions,
    require_session: bool,
    max_age_in_seconds: i64,
) -> Result<Value> {
    let user = resolve_registration_user(opts, &ctx).await?;
    let session_token = ctx.session().map(|s| s.session.token);

    let user_passkeys = ctx
        .context
        .adapter
        .find_many(FindManyArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("userId", user.id.clone())],
        ))
        .await?;

    let registration_extensions = resolve_extensions(
        opts.registration
            .as_ref()
            .and_then(|r| r.extensions.as_ref()),
        &ctx,
    )
    .await?;

    let random_user_id = generate_random_string(
        32,
        Alphabet::Custom("abcdefghijklmnopqrstuvwxyz0123456789".to_owned()),
    )
    .map_err(|e| better_auth_core::error::Error::msg(e.to_string()))?;

    let query_attachment = ctx
        .query
        .get("authenticatorAttachment")
        .and_then(Value::as_str);
    if let Some(att) = query_attachment
        && att != "platform"
        && att != "cross-platform"
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Invalid authenticatorAttachment",
        )
        .into());
    }
    let query_name = ctx.query.get("name").and_then(Value::as_str);
    let query_context = ctx
        .query
        .get("context")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut auth_sel = Map::new();
    auth_sel.insert("residentKey".to_owned(), json!("preferred"));
    auth_sel.insert("userVerification".to_owned(), json!("preferred"));
    if let Some(ref configured_sel) = opts.authenticator_selection {
        if let Some(ref att) = configured_sel.authenticator_attachment {
            auth_sel.insert("authenticatorAttachment".to_owned(), json!(att));
        }
        if let Some(ref rk) = configured_sel.resident_key {
            auth_sel.insert("residentKey".to_owned(), json!(rk));
        }
        if let Some(rrk) = configured_sel.require_resident_key {
            auth_sel.insert("requireResidentKey".to_owned(), json!(rrk));
        }
        if let Some(ref uv) = configured_sel.user_verification {
            auth_sel.insert("userVerification".to_owned(), json!(uv));
        }
    }
    if let Some(att) = query_attachment {
        auth_sel.insert("authenticatorAttachment".to_owned(), json!(att));
    }

    let rp_name = opts.rp_name.as_deref().unwrap_or(&ctx.context.app_name);
    let rp_id = get_rp_id(opts, static_base_url(&ctx));
    let user_name = query_name
        .filter(|s| !s.is_empty())
        .or_else(|| (!user.name.is_empty()).then_some(user.name.as_str()))
        .unwrap_or(&user.id);
    let user_display_name = user
        .display_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| (!user.name.is_empty()).then_some(user.name.as_str()))
        .unwrap_or(&user.id);

    let supported_algs = opts
        .registration
        .as_ref()
        .and_then(|r| r.supported_algorithm_ids.as_deref());

    let (challenge, options_json) = generate_registration_options(
        rp_name,
        &rp_id,
        random_user_id.as_bytes(),
        user_name,
        user_display_name,
        passkey_credential_descriptors(&user_passkeys),
        supported_algs,
        Value::Object(auth_sel),
        registration_extensions,
    )?;

    let verification_token = generate_random_string(32, Alphabet::Alphanumeric)
        .map_err(|e| better_auth_core::error::Error::msg(e.to_string()))?;
    let expiration_time = opts.now() + Duration::seconds(max_age_in_seconds);

    let stored_value = StoredChallengeValue {
        ceremony: "registration".to_owned(),
        registration_source: registration_source_for(
            !require_session && is_stateful(&ctx),
            session_token.as_deref(),
        ),
        expected_challenge: challenge,
        user_data: StoredChallengeUserData {
            id: user.id,
            name: Some(user.name),
            display_name: user.display_name,
        },
        context: query_context,
    };

    let internal_adapter = ctx.context.require_internal_adapter()?;
    let mut verif_rec = DbRecord::new();
    verif_rec.insert(
        "identifier".to_owned(),
        DbValue::from(verification_token.clone()),
    );
    verif_rec.insert(
        "value".to_owned(),
        DbValue::from(serde_json::to_string(&stored_value)?),
    );
    verif_rec.insert("expiresAt".to_owned(), DbValue::from(expiration_time));
    let created = internal_adapter
        .create_verification_value(verif_rec)
        .await?;

    if created.is_none() {
        return Err(ApiError::from(
            StatusCode::INTERNAL_SERVER_ERROR,
            BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION,
        )
        .into());
    }

    let cookie = build_challenge_cookie(&ctx, opts.challenge_cookie_name(), max_age_in_seconds)?;
    set_signed_cookie(&ctx, &cookie, &verification_token)?;

    Ok(options_json)
}

/// `GET /passkey/generate-authenticate-options`
pub fn generate_passkey_authentication_options(
    opts: Arc<PasskeyOptions>,
    max_age_in_seconds: i64,
) -> EndpointDef {
    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
        openapi: Some(json!({
            "operationId": "passkeyGenerateAuthenticateOptions",
            "description": "Generate authentication options for a passkey",
            "responses": {
                "200": {
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "challenge": { "type": "string" },
                                    "rpId": { "type": "string" },
                                    "timeout": { "type": "number" },
                                    "allowCredentials": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "type": { "type": "string" },
                                                "transports": {
                                                    "type": "array",
                                                    "items": { "type": "string" }
                                                }
                                            }
                                        }
                                    },
                                    "userVerification": { "type": "string" },
                                    "extensions": { "type": "object" }
                                }
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.operation_id = Some("passkeyGenerateAuthenticateOptions".to_owned());

    create_auth_endpoint(
        "/passkey/generate-authenticate-options",
        endpoint_opts,
        move |ctx| {
            let opts = opts.clone();
            Box::pin(
                async move { handle_generate_auth_options(ctx, &opts, max_age_in_seconds).await },
            )
        },
    )
}

async fn handle_generate_auth_options(
    ctx: Arc<AuthEndpointContext>,
    opts: &PasskeyOptions,
    max_age_in_seconds: i64,
) -> Result<Value> {
    let session = get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
    let user_passkeys = if let Some(ref sess) = session {
        ctx.context
            .adapter
            .find_many(FindManyArgs::new(
                PASSKEY_TABLE_NAME,
                [Where::eq("userId", sess.user.id.clone())],
            ))
            .await?
    } else {
        Vec::new()
    };

    let auth_extensions = resolve_extensions(
        opts.authentication
            .as_ref()
            .and_then(|a| a.extensions.as_ref()),
        &ctx,
    )
    .await?;

    let rp_id = get_rp_id(opts, static_base_url(&ctx));
    let user_verification = opts
        .authenticator_selection
        .as_ref()
        .and_then(|a| a.user_verification.as_deref())
        .unwrap_or("preferred");

    let (challenge, options_json) = generate_authentication_options(
        &rp_id,
        passkey_credential_descriptors(&user_passkeys),
        user_verification,
        auth_extensions,
    )?;

    let stored_value = StoredChallengeValue {
        ceremony: "authentication".to_owned(),
        registration_source: None,
        expected_challenge: challenge,
        user_data: StoredChallengeUserData {
            id: session.map(|s| s.user.id).unwrap_or_default(),
            name: None,
            display_name: None,
        },
        context: None,
    };

    let verification_token = generate_random_string(32, Alphabet::Alphanumeric)
        .map_err(|e| better_auth_core::error::Error::msg(e.to_string()))?;
    let expiration_time = opts.now() + Duration::seconds(max_age_in_seconds);

    let internal_adapter = ctx.context.require_internal_adapter()?;
    let mut verif_rec = DbRecord::new();
    verif_rec.insert(
        "identifier".to_owned(),
        DbValue::from(verification_token.clone()),
    );
    verif_rec.insert(
        "value".to_owned(),
        DbValue::from(serde_json::to_string(&stored_value)?),
    );
    verif_rec.insert("expiresAt".to_owned(), DbValue::from(expiration_time));
    let created = internal_adapter
        .create_verification_value(verif_rec)
        .await?;

    if created.is_none() {
        return Err(ApiError::from(
            StatusCode::INTERNAL_SERVER_ERROR,
            BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION,
        )
        .into());
    }

    let cookie = build_challenge_cookie(&ctx, opts.challenge_cookie_name(), max_age_in_seconds)?;
    set_signed_cookie(&ctx, &cookie, &verification_token)?;

    Ok(options_json)
}

/// `POST /passkey/verify-registration`
pub fn verify_passkey_registration(opts: Arc<PasskeyOptions>) -> EndpointDef {
    let require_session = opts
        .registration
        .as_ref()
        .and_then(|r| r.require_session)
        .unwrap_or(true);

    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "operationId": "passkeyVerifyRegistration",
            "description": "Verify registration of a new passkey",
            "requestBody": {
                "required": true,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "response": { "type": "object" },
                                "name": { "type": "string", "description": "Name of the passkey" },
                                "createSession": { "type": "boolean", "description": "Create a session after registering the passkey" }
                            },
                            "required": ["response"]
                        }
                    }
                }
            },
            "responses": {
                "200": {
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "allOf": [
                                    { "$ref": "#/components/schemas/Passkey" },
                                    {
                                        "type": "object",
                                        "properties": {
                                            "session": { "$ref": "#/components/schemas/Session" },
                                            "user": { "$ref": "#/components/schemas/User" }
                                        }
                                    }
                                ]
                            }
                        }
                    }
                },
                "400": { "description": "Bad request" }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.operation_id = Some("passkeyVerifyRegistration".to_owned());
    if require_session {
        endpoint_opts
            .middlewares
            .push(sensitive_session_middleware());
        endpoint_opts.middlewares.push(fresh_session_middleware());
    }

    create_auth_endpoint("/passkey/verify-registration", endpoint_opts, move |ctx| {
        let opts = opts.clone();
        Box::pin(async move { handle_verify_registration(ctx, &opts, require_session).await })
    })
}

async fn handle_verify_registration(
    ctx: Arc<AuthEndpointContext>,
    opts: &PasskeyOptions,
    require_session: bool,
) -> Result<Value> {
    let Some(resp) = ctx.body.get("response").filter(|v| !v.is_null()) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Missing required field: response",
        )
        .into());
    };

    let client_name = ctx
        .body
        .get("name")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let create_session = ctx
        .body
        .get("createSession")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let client_data_json = resp.get("response").and_then(|r| r.get("clientDataJSON"));
    let expected_origins = match get_expected_origins(opts, &ctx, client_data_json) {
        None => return Err(expected_origin_unavailable(&ctx).into()),
        Some(origins) if origins.is_empty() => {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.FAILED_TO_VERIFY_REGISTRATION,
            )
            .into());
        }
        Some(origins) => origins,
    };

    let cookie = build_challenge_cookie(&ctx, opts.challenge_cookie_name(), 300)?;
    let Some(verification_token) = get_signed_cookie(&ctx, &cookie.name) else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    };

    let internal_adapter = ctx.context.require_internal_adapter()?;
    let Some(data) = internal_adapter
        .consume_verification_value(&verification_token)
        .await?
    else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    };

    let stored: StoredChallengeValue = serde_json::from_str(&data.value).map_err(|_| {
        ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
    })?;

    if stored.ceremony != "registration" {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    }

    let session = if require_session {
        ctx.session()
    } else {
        get_authoritative_session_from_ctx(&ctx).await
    };

    if !require_session
        && is_stateful(&ctx)
        && !registration_source_matches(
            stored.registration_source.as_ref(),
            session.as_ref().map(|s| s.session.token.as_str()),
        )
    {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            PASSKEY_ERROR_CODES.SESSION_REQUIRED,
        )
        .into());
    }

    if let Some(ref sess) = session
        && !sess.user.id.is_empty()
        && stored.user_data.id != sess.user.id
    {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            PASSKEY_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY,
        )
        .into());
    }

    let rp_id = get_rp_id(opts, static_base_url(&ctx));
    let require_uv = opts
        .authenticator_selection
        .as_ref()
        .and_then(|s| s.user_verification.as_deref())
        == Some("required");
    let supported_algs = opts
        .registration
        .as_ref()
        .and_then(|r| r.supported_algorithm_ids.as_deref());

    let verification = match verify_registration_response(VerifyRegistrationParams {
        response: resp,
        expected_challenge: &stored.expected_challenge,
        expected_origins: &expected_origins,
        expected_rp_id: &rp_id,
        require_user_verification: require_uv,
        supported_algorithm_ids: supported_algs,
    }) {
        Ok(v) if v.verified && v.registration_info.is_some() => v,
        Ok(_) => {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.FAILED_TO_VERIFY_REGISTRATION,
            )
            .into());
        }
        Err(err) => {
            ctx.context
                .logger
                .error("Failed to verify registration", &[err.into()]);
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.FAILED_TO_VERIFY_REGISTRATION,
            )
            .into());
        }
    };

    let reg_info = verification
        .registration_info
        .clone()
        .expect("checked above");

    // Reject duplicate credentialID
    let existing = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("credentialID", reg_info.credential.id.clone())],
        ))
        .await?;
    if existing.is_some() {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.PREVIOUSLY_REGISTERED,
        )
        .into());
    }

    let transports = resp
        .get("response")
        .and_then(|r| r.get("transports"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();

    let session_user_id = session.as_ref().map(|s| s.user.id.clone());
    let resp_cloned = resp.clone();
    let opts_cloned = opts.clone();
    let ctx_cloned = ctx.clone();

    let persist = || {
        let ctx = ctx_cloned.clone();
        let opts = opts_cloned.clone();
        let stored = stored.clone();
        let verification = verification.clone();
        let reg_info = reg_info.clone();
        let client_name = client_name.clone();
        let session_user_id = session_user_id.clone();
        let resp_cloned = resp_cloned.clone();
        let transports = transports.clone();
        async move {
            let resolved_user = PasskeyRegistrationUser {
                id: stored.user_data.id.clone(),
                name: stored
                    .user_data
                    .name
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| stored.user_data.id.clone()),
                display_name: stored.user_data.display_name.clone(),
            };

            let mut target_user_id = resolved_user.id.clone();
            let mut resolved_name = client_name;

            if let Some(hook) = opts
                .registration
                .as_ref()
                .and_then(|r| r.after_verification.as_ref())
            {
                let hook_res = hook(AfterRegistrationVerificationArgs {
                    ctx: ctx.clone(),
                    verification,
                    user: resolved_user,
                    client_data: resp_cloned,
                    context: stored.context,
                })
                .await?;

                if let Some(res) = hook_res {
                    if let Some(override_uid) = res.user_id {
                        if override_uid.is_empty() {
                            return Err(ApiError::from(
                                StatusCode::BAD_REQUEST,
                                PASSKEY_ERROR_CODES.RESOLVED_USER_INVALID,
                            )
                            .into());
                        }
                        if let Some(ref sess_uid) = session_user_id
                            && !sess_uid.is_empty()
                            && override_uid != *sess_uid
                        {
                            return Err(ApiError::from(
                                StatusCode::UNAUTHORIZED,
                                PASSKEY_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY,
                            )
                            .into());
                        }
                        target_user_id = override_uid;
                    }
                    if resolved_name.is_none() {
                        resolved_name = res
                            .name
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty());
                    }
                }
            }

            if target_user_id.is_empty() {
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    PASSKEY_ERROR_CODES.RESOLVED_USER_INVALID,
                )
                .into());
            }

            let internal_adapter = ctx.context.require_internal_adapter()?;
            let user = if create_session {
                let u = internal_adapter.find_user_by_id(&target_user_id).await?;
                if u.is_none() {
                    return Err(ApiError::from(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        PASSKEY_ERROR_CODES.USER_NOT_FOUND,
                    )
                    .into());
                }
                u
            } else {
                None
            };

            let pub_key_b64 = STANDARD.encode(&reg_info.credential.public_key);
            let adapter = current_adapter(&ctx.context.adapter);
            let mut rec = DbRecord::new();
            if let Some(n) = resolved_name {
                rec.insert("name".to_owned(), DbValue::from(n));
            }
            rec.insert("userId".to_owned(), DbValue::from(target_user_id.clone()));
            rec.insert(
                "credentialID".to_owned(),
                DbValue::from(reg_info.credential.id.clone()),
            );
            rec.insert("publicKey".to_owned(), DbValue::from(pub_key_b64));
            rec.insert(
                "counter".to_owned(),
                DbValue::from(reg_info.credential.counter as i64),
            );
            rec.insert(
                "deviceType".to_owned(),
                DbValue::from(reg_info.credential_device_type.clone()),
            );
            rec.insert("transports".to_owned(), DbValue::from(transports));
            rec.insert(
                "backedUp".to_owned(),
                DbValue::from(reg_info.credential_backed_up),
            );
            rec.insert("createdAt".to_owned(), DbValue::from(opts.now()));
            rec.insert("aaguid".to_owned(), DbValue::from(reg_info.aaguid.clone()));

            let passkey_rec = match adapter
                .create(CreateArgs::new(PASSKEY_TABLE_NAME, rec))
                .await
            {
                Ok(r) => r,
                Err(err) if is_unique_violation(&err) => {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        PASSKEY_ERROR_CODES.PREVIOUSLY_REGISTERED,
                    )
                    .into());
                }
                Err(err) => return Err(err),
            };

            let Some(user) = user else {
                return Ok((passkey_rec, None));
            };

            let created_session = internal_adapter
                .create_session(
                    &target_user_id,
                    CreateSessionOptions {
                        defer_secondary_storage_writes: true,
                        ..Default::default()
                    },
                )
                .await?;

            Ok((passkey_rec, Some((created_session, user))))
        }
    };

    let result = if create_session {
        run_with_transaction(&ctx.context.adapter, persist).await
    } else {
        persist().await
    };

    let (passkey_rec, maybe_session) = match result {
        Ok(v) => v,
        Err(err) => {
            if err.as_api_error().is_some() {
                return Err(err);
            }
            ctx.context
                .logger
                .error("Failed to verify registration", &[err.into()]);
            return Err(ApiError::from(
                StatusCode::INTERNAL_SERVER_ERROR,
                PASSKEY_ERROR_CODES.FAILED_TO_VERIFY_REGISTRATION,
            )
            .into());
        }
    };

    let mut passkey_json = passkey_record_to_json(&passkey_rec);
    if let Some((sess, user)) = maybe_session {
        better_auth::cookies::set_session_cookie(
            &ctx,
            SessionWithUser {
                session: sess.clone(),
                user: user.clone(),
            },
            None,
        )
        .await?;
        if let Some(obj) = passkey_json.as_object_mut() {
            obj.insert("session".to_owned(), serde_json::to_value(&sess)?);
            obj.insert("user".to_owned(), serde_json::to_value(&user)?);
        }
    }

    Ok(passkey_json)
}

/// `POST /passkey/verify-authentication`
pub fn verify_passkey_authentication(opts: Arc<PasskeyOptions>) -> EndpointDef {
    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "operationId": "passkeyVerifyAuthentication",
            "description": "Verify authentication of a passkey",
            "responses": {
                "200": {
                    "description": "Success",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "session": { "$ref": "#/components/schemas/Session" },
                                    "user": { "$ref": "#/components/schemas/User" }
                                }
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.operation_id = Some("passkeyVerifyAuthentication".to_owned());

    create_auth_endpoint(
        "/passkey/verify-authentication",
        endpoint_opts,
        move |ctx| {
            let opts = opts.clone();
            Box::pin(async move { handle_verify_authentication(ctx, &opts).await })
        },
    )
}

async fn handle_verify_authentication(
    ctx: Arc<AuthEndpointContext>,
    opts: &PasskeyOptions,
) -> Result<Value> {
    let Some(resp) = ctx.body.get("response").filter(|v| v.is_object()) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Missing required field: response",
        )
        .into());
    };

    let client_data_json = resp.get("response").and_then(|r| r.get("clientDataJSON"));
    let expected_origins = match get_expected_origins(opts, &ctx, client_data_json) {
        None => return Err(expected_origin_unavailable(&ctx).into()),
        Some(origins) if origins.is_empty() => {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED,
            )
            .into());
        }
        Some(origins) => origins,
    };

    let cookie = build_challenge_cookie(&ctx, opts.challenge_cookie_name(), 300)?;
    let Some(verification_token) = get_signed_cookie(&ctx, &cookie.name) else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    };

    let internal_adapter = ctx.context.require_internal_adapter()?;
    let Some(data) = internal_adapter
        .consume_verification_value(&verification_token)
        .await?
    else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    };

    let stored: StoredChallengeValue = serde_json::from_str(&data.value).map_err(|_| {
        ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
    })?;

    if stored.ceremony != "authentication" {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND,
        )
        .into());
    }

    let cred_id = resp.get("id").and_then(Value::as_str).unwrap_or_default();

    let Some(passkey_rec) = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            PASSKEY_TABLE_NAME,
            [Where::eq("credentialID", cred_id)],
        ))
        .await?
    else {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            PASSKEY_ERROR_CODES.PASSKEY_NOT_FOUND,
        )
        .into());
    };

    let passkey_id = passkey_rec
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap_or_default()
        .to_owned();
    let passkey_user_id = passkey_rec
        .get("userId")
        .and_then(DbValue::as_str)
        .unwrap_or_default()
        .to_owned();
    let passkey_cred_id = passkey_rec
        .get("credentialID")
        .and_then(DbValue::as_str)
        .unwrap_or_default()
        .to_owned();
    let passkey_pub_b64 = passkey_rec
        .get("publicKey")
        .and_then(DbValue::as_str)
        .unwrap_or_default();
    let passkey_counter = passkey_rec
        .get("counter")
        .and_then(|v| match v {
            DbValue::Integer(i) => Some(*i as u32),
            DbValue::Float(f) => Some(*f as u32),
            _ => None,
        })
        .unwrap_or(0);

    let pub_key_bytes = STANDARD
        .decode(passkey_pub_b64)
        .or_else(|_| URL_SAFE_NO_PAD.decode(passkey_pub_b64))
        .map_err(|_| {
            ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED,
            )
        })?;

    let rp_id = get_rp_id(opts, static_base_url(&ctx));
    let require_uv = opts
        .authenticator_selection
        .as_ref()
        .and_then(|s| s.user_verification.as_deref())
        == Some("required");

    let verification = match verify_authentication_response(VerifyAuthenticationParams {
        response: resp,
        expected_challenge: &stored.expected_challenge,
        expected_origins: &expected_origins,
        expected_rp_id: &rp_id,
        credential_id: &passkey_cred_id,
        credential_public_key: &pub_key_bytes,
        credential_counter: passkey_counter,
        require_user_verification: require_uv,
    }) {
        Ok(v) if v.verified => v,
        Ok(_) => {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED,
            )
            .into());
        }
        Err(err) => {
            ctx.context
                .logger
                .error("Failed to verify authentication", &[err.into()]);
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED,
            )
            .into());
        }
    };

    if let Some(hook) = opts
        .authentication
        .as_ref()
        .and_then(|a| a.after_verification.as_ref())
    {
        hook(AfterAuthenticationVerificationArgs {
            ctx: ctx.clone(),
            verification: verification.clone(),
            client_data: resp.clone(),
        })
        .await?;
    }

    let new_counter = verification.authentication_info.new_counter;
    if new_counter > 0 || passkey_counter > 0 {
        let mut update_rec = DbRecord::new();
        update_rec.insert("counter".to_owned(), DbValue::from(new_counter as i64));
        let updated = ctx
            .context
            .adapter
            .update(UpdateArgs::new(
                PASSKEY_TABLE_NAME,
                [
                    Where::eq("id", passkey_id.as_str()),
                    Where::eq("counter", passkey_counter as i64),
                ],
                update_rec,
            ))
            .await?;
        if updated.is_none() {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                PASSKEY_ERROR_CODES.AUTHENTICATION_FAILED,
            )
            .into());
        }
    }

    let session = internal_adapter
        .create_session(&passkey_user_id, CreateSessionOptions::default())
        .await?;

    let Some(user) = internal_adapter.find_user_by_id(&passkey_user_id).await? else {
        return Err(
            ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, "User not found").into(),
        );
    };

    better_auth::cookies::set_session_cookie(
        &ctx,
        SessionWithUser {
            session: session.clone(),
            user: user.clone(),
        },
        None,
    )
    .await?;

    Ok(json!({
        "session": session,
        "user": user,
    }))
}

/// `GET /passkey/list-user-passkeys`
pub fn list_passkeys() -> EndpointDef {
    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "List all passkeys for the authenticated user",
            "responses": {
                "200": {
                    "description": "Passkeys retrieved successfully",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "array",
                                "items": { "$ref": "#/components/schemas/Passkey" }
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.middlewares.push(session_middleware());

    create_auth_endpoint("/passkey/list-user-passkeys", endpoint_opts, |ctx| {
        Box::pin(async move {
            let Some(session) = ctx.session() else {
                return Err(ApiError::from_status(StatusCode::UNAUTHORIZED, None).into());
            };
            let passkeys = ctx
                .context
                .adapter
                .find_many(FindManyArgs::new(
                    PASSKEY_TABLE_NAME,
                    [Where::eq("userId", session.user.id)],
                ))
                .await?;
            let items: Vec<Value> = passkeys.iter().map(passkey_record_to_json).collect();
            Ok(Value::Array(items))
        })
    })
}

/// `POST /passkey/delete-passkey`
pub fn delete_passkey() -> EndpointDef {
    let mut ownership = ResourceOwnershipConfig::new(PASSKEY_TABLE_NAME, "id", IdSource::Body);
    ownership.not_found_error = Some(PASSKEY_ERROR_CODES.PASSKEY_NOT_FOUND);
    ownership.forbidden_status = ForbiddenStatus::Unauthorized;

    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Delete a specific passkey",
            "responses": {
                "200": {
                    "description": "Passkey deleted successfully",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "status": { "type": "boolean" }
                                },
                                "required": ["status"]
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.middlewares.push(session_middleware());
    endpoint_opts
        .middlewares
        .push(require_resource_ownership(ownership));

    create_auth_endpoint("/passkey/delete-passkey", endpoint_opts, |ctx| {
        Box::pin(async move {
            let Some(id) = ctx.body.get("id").and_then(Value::as_str) else {
                return Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    "Missing required field: id",
                )
                .into());
            };
            ctx.context
                .adapter
                .delete(WhereArgs::new(PASSKEY_TABLE_NAME, [Where::eq("id", id)]))
                .await?;
            Ok(json!({ "status": true }))
        })
    })
}

/// `POST /passkey/update-passkey`
pub fn update_passkey() -> EndpointDef {
    let mut ownership = ResourceOwnershipConfig::new(PASSKEY_TABLE_NAME, "id", IdSource::Body);
    ownership.not_found_error = Some(PASSKEY_ERROR_CODES.PASSKEY_NOT_FOUND);
    ownership.forbidden_error =
        Some(PASSKEY_ERROR_CODES.YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY);
    ownership.forbidden_status = ForbiddenStatus::Unauthorized;

    let mut endpoint_opts = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Update a specific passkey's name",
            "responses": {
                "200": {
                    "description": "Passkey updated successfully",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "passkey": { "$ref": "#/components/schemas/Passkey" }
                                },
                                "required": ["passkey"]
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    endpoint_opts.middlewares.push(session_middleware());
    endpoint_opts
        .middlewares
        .push(require_resource_ownership(ownership));

    create_auth_endpoint("/passkey/update-passkey", endpoint_opts, |ctx| {
        Box::pin(async move {
            let Some(id) = ctx.body.get("id").and_then(Value::as_str) else {
                return Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    "Missing required field: id",
                )
                .into());
            };
            let Some(raw_name) = ctx.body.get("name").and_then(Value::as_str) else {
                return Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    "Missing required field: name",
                )
                .into());
            };
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    "Passkey name cannot be empty",
                )
                .into());
            }

            let mut update = DbRecord::new();
            update.insert("name".to_owned(), DbValue::from(trimmed));
            let updated = ctx
                .context
                .adapter
                .update(UpdateArgs::new(
                    PASSKEY_TABLE_NAME,
                    [Where::eq("id", id)],
                    update,
                ))
                .await?;
            let Some(updated) = updated else {
                return Err(ApiError::from(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    PASSKEY_ERROR_CODES.FAILED_TO_UPDATE_PASSKEY,
                )
                .into());
            };
            Ok(json!({ "passkey": passkey_record_to_json(&updated) }))
        })
    })
}

/// Registers all 7 passkey plugin endpoints.
pub fn all_passkey_routes(
    opts: Arc<PasskeyOptions>,
    max_age_in_seconds: i64,
) -> IndexMap<String, EndpointDef> {
    let mut endpoints = IndexMap::new();
    endpoints.insert(
        "generatePasskeyRegistrationOptions".to_owned(),
        generate_passkey_registration_options(opts.clone(), max_age_in_seconds),
    );
    endpoints.insert(
        "generatePasskeyAuthenticationOptions".to_owned(),
        generate_passkey_authentication_options(opts.clone(), max_age_in_seconds),
    );
    endpoints.insert(
        "verifyPasskeyRegistration".to_owned(),
        verify_passkey_registration(opts.clone()),
    );
    endpoints.insert(
        "verifyPasskeyAuthentication".to_owned(),
        verify_passkey_authentication(opts),
    );
    endpoints.insert("listPasskeys".to_owned(), list_passkeys());
    endpoints.insert("deletePasskey".to_owned(), delete_passkey());
    endpoints.insert("updatePasskey".to_owned(), update_passkey());
    endpoints
}
