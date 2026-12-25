//! RFC 8628 OAuth 2.0 Device Authorization Grant plugin.
//!
//! Ported from `packages/better-auth/src/plugins/device-authorization/`.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::routes::session::get_authoritative_session_from_ctx;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{
    CreateArgs, FindOneArgs, IncrementArgs, Operator, Where, WhereArgs,
};
use better_auth_core::db::schema::{
    BetterAuthPluginDBSchema, DBFieldAttribute, DBTableIndex, PluginTableSchema,
};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::define_error_codes;
use better_auth_core::error::{ApiError, BetterAuthError, Error, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, Callback, CreateSessionOptions, EndpointDef, EndpointMetadata, HttpMethod,
    Plugin, PluginRateLimitRule, RateLimitRule, SessionWithUser, User,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_utils::time::ms;
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use indexmap::IndexMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::common::{PluginSchemaOverrides, merge_plugin_schema, query_str};

/// Maximum length of generated device and user codes (to fit indexed columns).
pub const DEVICE_AUTHORIZATION_CODE_MAX_LENGTH: usize = 191;

/// Grant type required by RFC 8628 §3.4.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

const DEFAULT_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_DEVICE_CODE_GENERATION_ATTEMPTS: usize = 3;
const BASE_REQUEST_FIELDS: &[&str] = &["client_id", "user_id", "scope"];
const BASE_VERIFICATION_FIELDS: &[&str] = &["user_code", "status", "client_id", "scope"];
const BASE_DEVICE_CODE_ERROR_CODES: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "unauthorized_client",
    "invalid_scope",
];

define_error_codes! {
    /// Error codes returned by the device authorization plugin.
    pub struct DeviceAuthorizationErrorCodes;
    /// Device authorization error codes.
    pub const DEVICE_AUTHORIZATION_ERROR_CODES;
    {
        INVALID_DEVICE_CODE: "Invalid device code",
        EXPIRED_DEVICE_CODE: "Device code has expired",
        EXPIRED_USER_CODE: "User code has expired",
        AUTHORIZATION_PENDING: "Authorization pending",
        ACCESS_DENIED: "Access denied",
        INVALID_USER_CODE: "Invalid user code",
        DEVICE_CODE_ALREADY_PROCESSED: "Device code already processed",
        DEVICE_CODE_NOT_CLAIMED:
            "Device code has not been claimed by a verifying session; call `GET /device` with the `user_code` while signed in before approving or denying",
        POLLING_TOO_FREQUENTLY: "Polling too frequently",
        USER_NOT_FOUND: "User not found",
        FAILED_TO_CREATE_SESSION: "Failed to create session",
        INVALID_DEVICE_CODE_STATUS: "Invalid device code status",
        AUTHENTICATION_REQUIRED: "Authentication required",
    }
}

/// A stored `deviceCode` row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCodeRecord {
    /// Primary key.
    pub id: String,
    /// Opaque device verification code.
    pub device_code: String,
    /// User-facing verification code.
    pub user_code: String,
    /// Claiming or pre-bound user ID.
    pub user_id: Option<String>,
    /// Expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Status (`pending`, `approved`, `denied`).
    pub status: String,
    /// Last time the device polled `/device/token`.
    pub last_polled_at: Option<DateTime<Utc>>,
    /// Minimum polling interval in milliseconds.
    pub polling_interval: Option<f64>,
    /// Client ID that requested the code.
    pub client_id: Option<String>,
    /// Requested scopes.
    pub scope: Option<String>,
}

/// The client binding and grant-owned fields produced by a grant's request authorization.
#[derive(Debug, Clone, Default)]
pub struct DeviceAuthorizationGrantAuthorization {
    /// Client identifier owning the device code.
    pub client_id: String,
    /// Additional grant-owned fields persisted with the `deviceCode` row.
    pub device_code_fields: DbRecord,
}

/// Optional token grant extending the standalone device authorization flow.
#[async_trait]
pub trait DeviceAuthorizationGrant: Send + Sync {
    /// Additional request field names accepted on `POST /device/code`.
    fn request_field_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// Additional error codes allowed on `POST /device/code`.
    fn request_error_codes(&self) -> Vec<String> {
        Vec::new()
    }

    /// Additional OpenAPI responses for `POST /device/code`.
    fn request_openapi_responses(&self) -> IndexMap<String, Value> {
        IndexMap::new()
    }

    /// Validates grant-specific request fields before authorizing the request.
    fn validate_request_fields(&self, _body: &Value) -> Result<()> {
        Ok(())
    }

    /// Additional database columns on `deviceCode`.
    fn device_code_schema_fields(&self) -> IndexMap<String, DBFieldAttribute> {
        IndexMap::new()
    }

    /// Authorizes a `POST /device/code` request.
    async fn authorize_request(
        &self,
        _ctx: &AuthEndpointContext,
        _body: &Value,
    ) -> Result<Option<DeviceAuthorizationGrantAuthorization>> {
        Ok(None)
    }

    /// Refuses standalone session-token redemption for grant-owned codes by default.
    ///
    /// Grant implementations that intentionally permit standalone `/device/token` session
    /// redemption must explicitly override this method.
    async fn assert_session_redemption(
        &self,
        _ctx: &AuthEndpointContext,
        device_code: &DbRecord,
    ) -> Result<()> {
        if is_grant_owned(device_code) {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Grant-owned device codes cannot be redeemed for standalone sessions",
            ));
        }
        Ok(())
    }

    /// Additional fields returned in the owner-only `GET /device` response.
    fn get_verification_context(&self, _device_code: &DbRecord) -> Option<Map<String, Value>> {
        None
    }

    /// OpenAPI properties matching [`Self::get_verification_context`].
    fn verification_openapi_properties(&self) -> IndexMap<String, Value> {
        IndexMap::new()
    }
}

/// Options for the [`device_authorization`] plugin.
#[derive(Clone)]
pub struct DeviceAuthorizationOptions {
    /// Time string until the device code expires (e.g. `"30m"`, `"5min"`). Defaults to `"30m"`.
    pub expires_in: String,
    /// Minimum polling interval time string (e.g. `"5s"`, `"2s"`). Defaults to `"5s"`.
    pub interval: String,
    /// Generated device code length (1..=191). Defaults to `40`.
    pub device_code_length: usize,
    /// Generated user code length (1..=191). Defaults to `8`.
    pub user_code_length: usize,
    /// Optional custom device code generator.
    pub generate_device_code: Option<AsyncCallback<(), String>>,
    /// Optional custom user code generator.
    pub generate_user_code: Option<AsyncCallback<(), String>>,
    /// Optional client ID validator.
    pub validate_client: Option<AsyncCallback<String, bool>>,
    /// Optional hook invoked on each authorized `POST /device/code` request.
    pub on_device_auth_request: Option<AsyncCallback<(String, Option<String>), ()>>,
    /// Verification URI (absolute URL or relative path). Defaults to `"/device"`.
    pub verification_uri: Option<String>,
    /// Optional table/column name overrides.
    pub schema: Option<PluginSchemaOverrides>,
    /// Optional token grant extension.
    pub grant: Option<Arc<dyn DeviceAuthorizationGrant>>,
}

impl Default for DeviceAuthorizationOptions {
    fn default() -> Self {
        Self {
            expires_in: "30m".to_owned(),
            interval: "5s".to_owned(),
            device_code_length: 40,
            user_code_length: 8,
            generate_device_code: None,
            generate_user_code: None,
            validate_client: None,
            on_device_auth_request: None,
            verification_uri: None,
            schema: None,
            grant: None,
        }
    }
}

impl std::fmt::Debug for DeviceAuthorizationOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorizationOptions")
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .field("device_code_length", &self.device_code_length)
            .field("user_code_length", &self.user_code_length)
            .field("verification_uri", &self.verification_uri)
            .field("has_grant", &self.grant.is_some())
            .finish()
    }
}

/// Validates [`DeviceAuthorizationOptions`] (duration strings, code lengths, and grant contracts).
pub fn validate_device_authorization_options(options: &DeviceAuthorizationOptions) -> Result<()> {
    let expires_ms = ms(&options.expires_in).map_err(|_| {
        BetterAuthError::new("Invalid time string format. Use formats like '30m', '5s', '1h', etc.")
    })?;
    if !expires_ms.is_finite() || expires_ms <= 0.0 {
        return Err(BetterAuthError::new("expiresIn must be a positive duration").into());
    }
    let interval_ms = ms(&options.interval).map_err(|_| {
        BetterAuthError::new("Invalid time string format. Use formats like '30m', '5s', '1h', etc.")
    })?;
    if !interval_ms.is_finite() || interval_ms <= 0.0 {
        return Err(BetterAuthError::new("interval must be a positive duration").into());
    }
    if options.device_code_length == 0
        || options.device_code_length > DEVICE_AUTHORIZATION_CODE_MAX_LENGTH
    {
        return Err(BetterAuthError::new(format!(
            "deviceCodeLength must be between 1 and {DEVICE_AUTHORIZATION_CODE_MAX_LENGTH}"
        ))
        .into());
    }
    if options.user_code_length == 0
        || options.user_code_length > DEVICE_AUTHORIZATION_CODE_MAX_LENGTH
    {
        return Err(BetterAuthError::new(format!(
            "userCodeLength must be between 1 and {DEVICE_AUTHORIZATION_CODE_MAX_LENGTH}"
        ))
        .into());
    }

    if let Some(grant) = &options.grant {
        let base_schema = device_authorization_schema();
        let base_fields = &base_schema["deviceCode"].fields;
        let conflicting_schema: Vec<String> = grant
            .device_code_schema_fields()
            .keys()
            .filter(|field| base_fields.contains_key(*field))
            .cloned()
            .collect();
        if !conflicting_schema.is_empty() {
            return Err(BetterAuthError::new(format!(
                "Device authorization grant fields must be additional and cannot redefine deviceCode fields: {}",
                conflicting_schema.join(", ")
            ))
            .into());
        }

        let base_req: HashSet<&str> = BASE_REQUEST_FIELDS.iter().copied().collect();
        let conflicting_req: Vec<String> = grant
            .request_field_names()
            .into_iter()
            .filter(|field| base_req.contains(field.as_str()))
            .collect();
        if !conflicting_req.is_empty() {
            return Err(BetterAuthError::new(format!(
                "Device authorization grant request fields must be additional and cannot redefine request fields: {}",
                conflicting_req.join(", ")
            ))
            .into());
        }

        let base_verify: HashSet<&str> = BASE_VERIFICATION_FIELDS.iter().copied().collect();
        let conflicting_verify: Vec<String> = grant
            .verification_openapi_properties()
            .keys()
            .filter(|field| base_verify.contains(field.as_str()))
            .cloned()
            .collect();
        if !conflicting_verify.is_empty() {
            return Err(BetterAuthError::new(format!(
                "Device authorization grant verification fields must be additional and cannot redefine response fields: {}",
                conflicting_verify.join(", ")
            ))
            .into());
        }
    }

    Ok(())
}

/// Default database schema for the device authorization plugin.
pub fn device_authorization_schema() -> BetterAuthPluginDBSchema {
    let mut table = PluginTableSchema::new([
        ("deviceCode", DBFieldAttribute::string().required(true)),
        ("userCode", DBFieldAttribute::string().required(true)),
        ("userId", DBFieldAttribute::string().required(false)),
        ("expiresAt", DBFieldAttribute::date().required(true)),
        ("status", DBFieldAttribute::string().required(true)),
        ("lastPolledAt", DBFieldAttribute::date().required(false)),
        (
            "pollingInterval",
            DBFieldAttribute::number().required(false),
        ),
        ("clientId", DBFieldAttribute::string().required(false)),
        ("scope", DBFieldAttribute::string().required(false)),
        (
            "grantOwned",
            DBFieldAttribute::boolean()
                .required(false)
                .default_value(false),
        ),
    ]);
    table.indexes = Some(vec![
        DBTableIndex::new(["deviceCode"]).unique(),
        DBTableIndex::new(["userCode"]).unique(),
    ]);
    IndexMap::from([("deviceCode".to_owned(), table)])
}

fn is_grant_owned(record: &DbRecord) -> bool {
    matches!(
        record.get("grantOwned"),
        Some(DbValue::Bool(true) | DbValue::Integer(1))
    )
}

fn is_expired_or_invalid_expiry(record: &DbRecord, now: DateTime<Utc>) -> bool {
    match record_date(record, "expiresAt") {
        Some(exp) => exp <= now,
        // Fail closed on missing or malformed `expiresAt`.
        None => true,
    }
}

fn ceil_ms_to_secs(ms_val: i64) -> i64 {
    if ms_val <= 0 {
        return 1;
    }
    ms_val.saturating_add(999) / 1000
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Error {
    ApiError::from_status(
        status,
        Some(json!({
            "error": error,
            "error_description": description,
        })),
    )
    .into()
}

fn validate_generated_code(code: String, label: &str) -> Result<String> {
    if code.chars().count() > DEVICE_AUTHORIZATION_CODE_MAX_LENGTH {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!(
                "Generated {label} code must be at most {DEVICE_AUTHORIZATION_CODE_MAX_LENGTH} characters"
            ),
        ));
    }
    Ok(code)
}

fn default_generate_device_code(length: usize) -> Result<String> {
    generate_random_string(length, Alphabet::Alphanumeric).map_err(Error::other)
}

fn default_generate_user_code(length: usize) -> String {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| DEFAULT_CHARSET[(b as usize) % DEFAULT_CHARSET.len()] as char)
        .collect()
}

fn normalize_user_code(user_code: &str) -> String {
    user_code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn is_default_user_code_charset(code: &str) -> bool {
    !code.is_empty()
        && code
            .bytes()
            .all(|b| DEFAULT_CHARSET.contains(&b.to_ascii_uppercase()))
}

fn record_str(record: &DbRecord, key: &str) -> Option<String> {
    record.get(key).and_then(DbValue::as_str).map(str::to_owned)
}

fn record_date(record: &DbRecord, key: &str) -> Option<DateTime<Utc>> {
    match record.get(key)? {
        DbValue::Date(dt) => Some(*dt),
        DbValue::String(s) => DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc)),
        DbValue::Integer(ms) => DateTime::from_timestamp_millis(*ms),
        DbValue::Float(ms) => DateTime::from_timestamp_millis(*ms as i64),
        _ => None,
    }
}

fn record_f64(record: &DbRecord, key: &str) -> Option<f64> {
    match record.get(key)? {
        DbValue::Float(v) => Some(*v),
        DbValue::Integer(v) => Some(*v as f64),
        _ => None,
    }
}

async fn find_device_code_by_user_code(
    ctx: &AuthEndpointContext,
    user_code: &str,
) -> Result<Option<DbRecord>> {
    let find_exact = |value: String| async move {
        let found = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                "deviceCode",
                vec![Where::eq("userCode", value.clone())],
            ))
            .await?;
        Ok::<Option<DbRecord>, Error>(
            found.filter(|rec| record_str(rec, "userCode").as_deref() == Some(value.as_str())),
        )
    };

    if let Some(exact) = find_exact(user_code.to_owned()).await? {
        return Ok(Some(exact));
    }

    let normalized = normalize_user_code(user_code);
    if normalized == user_code || !is_default_user_code_charset(&normalized) {
        return Ok(None);
    }

    find_exact(normalized).await
}

fn build_verification_uris(
    verification_uri: Option<&str>,
    base_url: &str,
    user_code: &str,
) -> Result<(String, String)> {
    let uri = verification_uri.unwrap_or("/device");
    let verification_url = match Url::parse(uri) {
        Ok(u) => u,
        Err(_) => {
            let base = Url::parse(base_url).map_err(Error::other)?;
            base.join(uri).map_err(Error::other)?
        }
    };
    let mut complete_url = verification_url.clone();
    complete_url
        .query_pairs_mut()
        .append_pair("user_code", user_code);
    Ok((verification_url.to_string(), complete_url.to_string()))
}

fn normalize_device_code_request_body(ctx: &AuthEndpointContext) -> Result<Value> {
    let mut obj = match &ctx.body {
        Value::Object(map) => map.clone(),
        Value::Null => Map::new(),
        _ => {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid request body",
            ));
        }
    };

    for field in BASE_REQUEST_FIELDS {
        if obj.get(*field).and_then(Value::as_str) == Some("") {
            obj.remove(*field);
        }
    }

    if let Some(request) = &ctx.request {
        let content_type = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if content_type.contains("application/x-www-form-urlencoded") {
            let pairs: Vec<(String, String)> = url::form_urlencoded::parse(request.body())
                .into_owned()
                .collect();
            for field in BASE_REQUEST_FIELDS {
                let effective: Vec<&str> = pairs
                    .iter()
                    .filter(|(k, v)| k == field && !v.is_empty())
                    .map(|(_, v)| v.as_str())
                    .collect();
                if effective.len() > 1 {
                    return Err(oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        &format!("{field} must not be repeated"),
                    ));
                }
                if let Some(val) = effective.first() {
                    obj.insert((*field).to_owned(), Value::String((*val).to_owned()));
                } else {
                    obj.remove(*field);
                }
            }
        }
    }

    Ok(Value::Object(obj))
}

/// Ownership predicate and issuer context returned by [`redeem_device_code`]'s authorization callback.
#[derive(Debug, Clone)]
pub struct DeviceCodeRedemptionAuthorization<C> {
    /// Additional ownership condition applied to the atomic `consume_one` claim.
    pub ownership_where: Where,
    /// Issuer-specific authorization context.
    pub context: C,
}

/// Outcome of [`redeem_device_code`].
#[derive(Debug, Clone)]
pub struct DeviceCodeRedemptionResult<A, R> {
    /// The atomically consumed `deviceCode` record.
    pub claimed_device_code: DbRecord,
    /// Authorization context.
    pub authorization_context: A,
    /// Redemption context.
    pub redemption_context: R,
    /// The approving user.
    pub user: User,
}

/// Runs the RFC 8628 polling and one-time atomic claim state machine.
pub async fn redeem_device_code<A, R, FAuth, FutAuth, FPrep, FutPrep>(
    ctx: &AuthEndpointContext,
    device_code: &str,
    authorize_redemption: FAuth,
    prepare_redemption: FPrep,
) -> Result<DeviceCodeRedemptionResult<A, R>>
where
    FAuth: FnOnce(&DbRecord) -> FutAuth,
    FutAuth: std::future::Future<Output = Result<DeviceCodeRedemptionAuthorization<A>>>,
    FPrep: FnOnce(&DbRecord, &A) -> FutPrep,
    FutPrep: std::future::Future<Output = Result<R>>,
{
    let Some(record) = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            "deviceCode",
            vec![Where::eq("deviceCode", device_code)],
        ))
        .await?
    else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_DEVICE_CODE.message,
        ));
    };

    let record_id = record_str(&record, "id").ok_or_else(|| {
        oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Device code record missing id",
        )
    })?;

    let authorization = authorize_redemption(&record).await?;

    let now = Utc::now();
    let polling_interval_ms = record_f64(&record, "pollingInterval")
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.ceil() as i64);

    if let Some(interval_ms) = polling_interval_ms {
        if let Some(last_polled_at) = record_date(&record, "lastPolledAt") {
            let elapsed_ms = (now - last_polled_at).num_milliseconds();
            if elapsed_ms < interval_ms {
                return Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "slow_down",
                    DEVICE_AUTHORIZATION_ERROR_CODES
                        .POLLING_TOO_FREQUENTLY
                        .message,
                ));
            }
        }

        // Atomically enforce and claim the polling window so concurrent polls cannot bypass `slow_down`.
        let cutoff = now - Duration::milliseconds(interval_ms);
        let mut poll_update = DbRecord::new();
        poll_update.insert("lastPolledAt".to_owned(), DbValue::Date(now));

        let mut claimed_poll = if record.get("lastPolledAt").is_none()
            || matches!(record.get("lastPolledAt"), Some(DbValue::Null))
        {
            ctx.context
                .adapter
                .increment_one(IncrementArgs {
                    model: "deviceCode".to_owned(),
                    where_clause: vec![
                        Where::eq("id", record_id.clone()),
                        Where::eq("lastPolledAt", DbValue::Null),
                    ],
                    increment: IndexMap::new(),
                    set: Some(poll_update.clone()),
                })
                .await?
        } else {
            None
        };

        if claimed_poll.is_none() {
            claimed_poll = ctx
                .context
                .adapter
                .increment_one(IncrementArgs {
                    model: "deviceCode".to_owned(),
                    where_clause: vec![
                        Where::eq("id", record_id.clone()),
                        Where::new("lastPolledAt", Operator::Lte, DbValue::Date(cutoff)),
                    ],
                    increment: IndexMap::new(),
                    set: Some(poll_update),
                })
                .await?;
        }

        if claimed_poll.is_none() {
            let still_exists = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(
                    "deviceCode",
                    vec![Where::eq("id", record_id.clone())],
                ))
                .await?;
            return if still_exists.is_some() {
                Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "slow_down",
                    DEVICE_AUTHORIZATION_ERROR_CODES
                        .POLLING_TOO_FREQUENTLY
                        .message,
                ))
            } else {
                Err(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_DEVICE_CODE.message,
                ))
            };
        }
    } else {
        let mut poll_update = DbRecord::new();
        poll_update.insert("lastPolledAt".to_owned(), DbValue::Date(now));
        let updated = ctx
            .context
            .adapter
            .increment_one(IncrementArgs {
                model: "deviceCode".to_owned(),
                where_clause: vec![Where::eq("id", record_id.clone())],
                increment: IndexMap::new(),
                set: Some(poll_update),
            })
            .await?;
        if updated.is_none() {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_DEVICE_CODE.message,
            ));
        }
    }

    if is_expired_or_invalid_expiry(&record, now) {
        ctx.context
            .adapter
            .delete(WhereArgs::new(
                "deviceCode",
                vec![Where::eq("id", record_id)],
            ))
            .await?;
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "expired_token",
            DEVICE_AUTHORIZATION_ERROR_CODES.EXPIRED_DEVICE_CODE.message,
        ));
    }

    let status = record_str(&record, "status").unwrap_or_default();
    if status == "pending" {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "authorization_pending",
            DEVICE_AUTHORIZATION_ERROR_CODES
                .AUTHORIZATION_PENDING
                .message,
        ));
    }
    if status == "denied" {
        ctx.context
            .adapter
            .delete(WhereArgs::new(
                "deviceCode",
                vec![Where::eq("id", record_id)],
            ))
            .await?;
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "access_denied",
            DEVICE_AUTHORIZATION_ERROR_CODES.ACCESS_DENIED.message,
        ));
    }
    let user_id = record_str(&record, "userId").filter(|s| !s.is_empty());
    if status != "approved" || user_id.is_none() {
        return Err(oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            DEVICE_AUTHORIZATION_ERROR_CODES
                .INVALID_DEVICE_CODE_STATUS
                .message,
        ));
    }
    let user_id = user_id.unwrap();

    let redemption_context = prepare_redemption(&record, &authorization.context).await?;
    let adapter = ctx.context.require_internal_adapter()?;
    let Some(user) = adapter.find_user_by_id(&user_id).await? else {
        return Err(oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            DEVICE_AUTHORIZATION_ERROR_CODES.USER_NOT_FOUND.message,
        ));
    };

    // Final atomic claim enforces row identity, client ownership, expected user,
    // approved status, and non-expiration simultaneously.
    let claim_now = Utc::now();
    let claimed = ctx
        .context
        .adapter
        .consume_one(WhereArgs::new(
            "deviceCode",
            vec![
                Where::eq("id", record_id),
                authorization.ownership_where,
                Where::eq("userId", user_id.clone()),
                Where::eq("status", "approved"),
                Where::new("expiresAt", Operator::Gt, DbValue::Date(claim_now)),
            ],
        ))
        .await?;

    let Some(claimed_device_code) =
        claimed.filter(|rec| record_str(rec, "userId").as_deref() == Some(user_id.as_str()))
    else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_DEVICE_CODE.message,
        ));
    };

    Ok(DeviceCodeRedemptionResult {
        claimed_device_code,
        authorization_context: authorization.context,
        redemption_context,
        user,
    })
}

/// The RFC 8628 Device Authorization Grant plugin.
#[derive(Debug, Clone)]
pub struct DeviceAuthorizationPlugin {
    options: Arc<DeviceAuthorizationOptions>,
    expires_in_ms: i64,
    interval_ms: i64,
}

impl DeviceAuthorizationPlugin {
    /// Validates options and creates a new [`DeviceAuthorizationPlugin`].
    pub fn try_new(options: DeviceAuthorizationOptions) -> Result<Self> {
        validate_device_authorization_options(&options)?;
        let expires_in_ms = ms(&options.expires_in).map_err(Error::other)? as i64;
        let interval_ms = ms(&options.interval).map_err(Error::other)? as i64;
        Ok(Self {
            options: Arc::new(options),
            expires_in_ms,
            interval_ms,
        })
    }
}

/// Creates a new [`DeviceAuthorizationPlugin`].
///
/// # Panics
///
/// Panics if the configuration fails [`validate_device_authorization_options`].
/// Use [`DeviceAuthorizationPlugin::try_new`] for fallible construction.
pub fn device_authorization(options: DeviceAuthorizationOptions) -> DeviceAuthorizationPlugin {
    DeviceAuthorizationPlugin::try_new(options).expect("valid device authorization plugin options")
}

#[async_trait]
impl Plugin for DeviceAuthorizationPlugin {
    fn id(&self) -> &str {
        "device-authorization"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        let mut schema = device_authorization_schema();
        if let Some(grant) = &self.options.grant
            && let Some(table) = schema.get_mut("deviceCode")
        {
            for (name, attr) in grant.device_code_schema_fields() {
                table.fields.insert(name, attr);
            }
        }
        Some(merge_plugin_schema(schema, self.options.schema.as_ref()))
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();

        // 1. POST /device/code
        let opts = self.options.clone();
        let expires_in_ms = self.expires_in_ms;
        let interval_ms = self.interval_ms;
        let mut request_error_codes: Vec<String> = BASE_DEVICE_CODE_ERROR_CODES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut openapi_responses = Map::new();
        if let Some(grant) = &self.options.grant {
            request_error_codes.extend(grant.request_error_codes());
            for (status, resp) in grant.request_openapi_responses() {
                openapi_responses.insert(status, resp);
            }
        }
        openapi_responses.insert(
            "200".to_owned(),
            json!({
                "description": "Success",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "device_code": { "type": "string" },
                                "user_code": { "type": "string" },
                                "verification_uri": { "type": "string", "format": "uri" },
                                "verification_uri_complete": { "type": "string", "format": "uri" },
                                "expires_in": { "type": "number" },
                                "interval": { "type": "number" }
                            }
                        }
                    }
                }
            }),
        );
        openapi_responses.insert(
            "400".to_owned(),
            json!({
                "description": "Error response",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "error": { "type": "string", "enum": request_error_codes },
                                "error_description": { "type": "string" }
                            }
                        }
                    }
                }
            }),
        );
        openapi_responses.insert(
            "500".to_owned(),
            json!({
                "description": "Server error",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "error": { "type": "string", "enum": ["server_error"] },
                                "error_description": { "type": "string" }
                            }
                        }
                    }
                }
            }),
        );

        let device_code_ep = create_auth_endpoint(
            "/device/code",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("deviceCode".to_owned()),
                metadata: EndpointMetadata {
                    no_store: true,
                    allowed_media_types: vec![
                        "application/json".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    ],
                    openapi: Some(json!({
                        "description": "Request a device and user code\n\nFollow [rfc8628#section-3.2](https://datatracker.ietf.org/doc/html/rfc8628#section-3.2)",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "client_id": { "type": "string" },
                                            "scope": { "type": "string" },
                                            "user_id": { "type": "string" }
                                        },
                                        "required": ["client_id"]
                                    }
                                }
                            }
                        },
                        "responses": Value::Object(openapi_responses),
                    })),
                    ..Default::default()
                },
                middlewares: Vec::new(),
            },
            move |ctx| {
                let opts = opts.clone();
                Box::pin(async move {
                    let body = normalize_device_code_request_body(&ctx)?;
                    if let Some(grant) = &opts.grant {
                        grant.validate_request_fields(&body)?;
                    }
                    let req_client_id = body
                        .get("client_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let req_user_id = body
                        .get("user_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let req_scope = body
                        .get("scope")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);

                    let grant_auth = match &opts.grant {
                        Some(grant) => grant.authorize_request(&ctx, &body).await?,
                        None => None,
                    };

                    let client_id = match &grant_auth {
                        Some(auth) => Some(auth.client_id.clone()),
                        None => {
                            let Some(cid) = req_client_id.clone() else {
                                return Err(oauth_error(
                                    StatusCode::BAD_REQUEST,
                                    "invalid_request",
                                    "client_id is required",
                                ));
                            };
                            match &opts.validate_client {
                                None => {
                                    if opts.grant.is_some() {
                                        return Err(oauth_error(
                                            StatusCode::BAD_REQUEST,
                                            "invalid_client",
                                            "Invalid client ID",
                                        ));
                                    }
                                }
                                Some(validator) => {
                                    if !validator(cid.clone()).await? {
                                        return Err(oauth_error(
                                            StatusCode::BAD_REQUEST,
                                            "invalid_client",
                                            "Invalid client ID",
                                        ));
                                    }
                                }
                            }
                            Some(cid)
                        }
                    };
                    let Some(client_id) = client_id.filter(|s| !s.is_empty()) else {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            "client_id is required",
                        ));
                    };

                    if let Some(hook) = &opts.on_device_auth_request {
                        hook((client_id.clone(), req_scope.clone())).await?;
                    }

                    let expires_at = Utc::now() + Duration::milliseconds(expires_in_ms);

                    for _attempt in 0..MAX_DEVICE_CODE_GENERATION_ATTEMPTS {
                        let raw_device_code = match &opts.generate_device_code {
                            Some(gen_fn) => gen_fn(()).await?,
                            None => default_generate_device_code(opts.device_code_length)?,
                        };
                        let device_code = validate_generated_code(raw_device_code, "device")?;

                        let raw_user_code = match &opts.generate_user_code {
                            Some(gen_fn) => gen_fn(()).await?,
                            None => default_generate_user_code(opts.user_code_length),
                        };
                        let user_code = validate_generated_code(raw_user_code, "user")?;

                        let mut data = DbRecord::new();
                        if let Some(auth) = &grant_auth {
                            for (k, v) in &auth.device_code_fields {
                                data.insert(k.clone(), v.clone());
                            }
                        }
                        data.insert(
                            "deviceCode".to_owned(),
                            DbValue::String(device_code.clone()),
                        );
                        data.insert("userCode".to_owned(), DbValue::String(user_code.clone()));
                        data.insert(
                            "userId".to_owned(),
                            match &req_user_id {
                                Some(uid) => DbValue::String(uid.clone()),
                                None => DbValue::Null,
                            },
                        );
                        data.insert("expiresAt".to_owned(), DbValue::Date(expires_at));
                        data.insert("status".to_owned(), DbValue::String("pending".to_owned()));
                        data.insert(
                            "pollingInterval".to_owned(),
                            DbValue::Float(interval_ms as f64),
                        );
                        data.insert("clientId".to_owned(), DbValue::String(client_id.clone()));
                        data.insert("grantOwned".to_owned(), DbValue::Bool(grant_auth.is_some()));
                        if let Some(scope) = &req_scope {
                            data.insert("scope".to_owned(), DbValue::String(scope.clone()));
                        }

                        match ctx
                            .context
                            .adapter
                            .create(CreateArgs::new("deviceCode", data))
                            .await
                        {
                            Ok(_) => {
                                let (verification_uri, verification_uri_complete) =
                                    build_verification_uris(
                                        opts.verification_uri.as_deref(),
                                        &ctx.context.base_url,
                                        &user_code,
                                    )?;
                                ctx.set_header(
                                    CACHE_CONTROL,
                                    http::HeaderValue::from_static("no-store"),
                                );
                                ctx.set_header(PRAGMA, http::HeaderValue::from_static("no-cache"));
                                return Ok(json!({
                                    "device_code": device_code,
                                    "user_code": user_code,
                                    "verification_uri": verification_uri,
                                    "verification_uri_complete": verification_uri_complete,
                                    "expires_in": ceil_ms_to_secs(expires_in_ms),
                                    "interval": ceil_ms_to_secs(interval_ms),
                                }));
                            }
                            Err(err) => {
                                if is_unique_violation(&err) {
                                    continue;
                                }
                                return Err(err);
                            }
                        }
                    }

                    Err(oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Failed to generate a unique device code",
                    ))
                })
            },
        );
        endpoints.insert("deviceCode".to_owned(), device_code_ep);

        // 2. POST /device/token
        let opts = self.options.clone();
        let device_token_ep = create_auth_endpoint(
            "/device/token",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("deviceToken".to_owned()),
                metadata: EndpointMetadata {
                    no_store: true,
                    allowed_media_types: vec![
                        "application/json".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    ],
                    openapi: Some(json!({
                        "description": "Exchange device code for access token",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "grant_type": { "type": "string", "enum": [DEVICE_CODE_GRANT_TYPE] },
                                            "device_code": { "type": "string" },
                                            "client_id": { "type": "string" }
                                        },
                                        "required": ["grant_type", "device_code", "client_id"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "Access token issued",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "access_token": { "type": "string" },
                                                "token_type": { "type": "string" },
                                                "expires_in": { "type": "integer" },
                                                "scope": { "type": "string" }
                                            },
                                            "required": ["access_token", "token_type", "expires_in"]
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
                let opts = opts.clone();
                Box::pin(async move {
                    let grant_type = ctx
                        .body
                        .get("grant_type")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if grant_type != DEVICE_CODE_GRANT_TYPE {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            "Invalid grant_type",
                        ));
                    }
                    let device_code = ctx
                        .body
                        .get("device_code")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            oauth_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                "device_code is required",
                            )
                        })?
                        .to_owned();
                    let client_id = ctx
                        .body
                        .get("client_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            oauth_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                "client_id is required",
                            )
                        })?
                        .to_owned();

                    if let Some(validator) = &opts.validate_client
                        && !validator(client_id.clone()).await?
                    {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_client",
                            "Invalid client ID",
                        ));
                    }

                    let grant = opts.grant.clone();
                    let client_id_for_auth = client_id.clone();
                    let ctx_for_auth = ctx.clone();
                    let redeemed = redeem_device_code(
                        &ctx,
                        &device_code,
                        move |record| {
                            let grant = grant.clone();
                            let client_id = client_id_for_auth.clone();
                            let ctx_ref = ctx_for_auth.clone();
                            let record_clone = record.clone();
                            async move {
                                if let Some(stored_cid) =
                                    record_str(&record_clone, "clientId").filter(|s| !s.is_empty())
                                    && stored_cid != client_id
                                {
                                    return Err(oauth_error(
                                        StatusCode::BAD_REQUEST,
                                        "invalid_grant",
                                        "Client ID mismatch",
                                    ));
                                }
                                if let Some(grant) = &grant {
                                    grant
                                        .assert_session_redemption(&ctx_ref, &record_clone)
                                        .await?;
                                } else if is_grant_owned(&record_clone) {
                                    return Err(oauth_error(
                                        StatusCode::BAD_REQUEST,
                                        "invalid_grant",
                                        "Grant-owned device codes cannot be redeemed for standalone sessions",
                                    ));
                                }
                                Ok(DeviceCodeRedemptionAuthorization {
                                    ownership_where: Where::eq("clientId", client_id),
                                    context: (),
                                })
                            }
                        },
                        |_record, _auth| async { Ok(()) },
                    )
                    .await?;

                    let adapter = ctx.context.require_internal_adapter()?;
                    let session = adapter
                        .create_session(&redeemed.user.id, CreateSessionOptions::default())
                        .await
                        .map_err(|_| {
                            oauth_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                DEVICE_AUTHORIZATION_ERROR_CODES
                                    .FAILED_TO_CREATE_SESSION
                                    .message,
                            )
                        })?;

                    let ttl_secs = ((session.expires_at - Utc::now()).num_seconds()).max(0);
                    let token = session.token.clone();
                    if let Some(secondary) = &ctx.context.secondary_storage {
                        let serialized = json!({
                            "user": &redeemed.user,
                            "session": &session,
                        })
                        .to_string();
                        secondary
                            .set(&token, &serialized, Some(ttl_secs as u64))
                            .await?;
                    }
                    ctx.set_new_session(Some(SessionWithUser {
                        session,
                        user: redeemed.user,
                    }));

                    ctx.set_header(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
                    ctx.set_header(PRAGMA, http::HeaderValue::from_static("no-cache"));
                    let scope =
                        record_str(&redeemed.claimed_device_code, "scope").unwrap_or_default();
                    Ok(json!({
                        "access_token": token,
                        "token_type": "Bearer",
                        "expires_in": ttl_secs,
                        "scope": scope,
                    }))
                })
            },
        );
        endpoints.insert("deviceToken".to_owned(), device_token_ep);

        // 3. GET /device
        let grant_for_verify = self.options.grant.clone();
        let mut verify_props = Map::new();
        verify_props.insert("user_code".to_owned(), json!({ "type": "string" }));
        verify_props.insert(
            "status".to_owned(),
            json!({ "type": "string", "enum": ["pending", "approved", "denied"] }),
        );
        verify_props.insert("client_id".to_owned(), json!({ "type": "string" }));
        verify_props.insert("scope".to_owned(), json!({ "type": "string" }));
        if let Some(grant) = &self.options.grant {
            for (k, v) in grant.verification_openapi_properties() {
                verify_props.insert(k, v);
            }
        }
        let device_verify_ep = create_auth_endpoint(
            "/device",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("deviceVerify".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Verify user code and get device authorization status",
                        "parameters": [
                            {
                                "name": "user_code",
                                "in": "query",
                                "required": true,
                                "schema": { "type": "string" }
                            }
                        ],
                        "responses": {
                            "200": {
                                "description": "Device authorization status",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": Value::Object(verify_props),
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
                let grant = grant_for_verify.clone();
                Box::pin(async move {
                    let Some(user_code) = query_str(&ctx, "user_code").map(str::to_owned) else {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
                        ));
                    };
                    let Some(mut record) = find_device_code_by_user_code(&ctx, &user_code).await?
                    else {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
                        ));
                    };

                    if is_expired_or_invalid_expiry(&record, Utc::now()) {
                        return Err(oauth_error(
                            StatusCode::BAD_REQUEST,
                            "expired_token",
                            DEVICE_AUTHORIZATION_ERROR_CODES.EXPIRED_USER_CODE.message,
                        ));
                    }

                    let session = get_authoritative_session_from_ctx(&ctx).await;
                    let current_user_id = record_str(&record, "userId").filter(|s| !s.is_empty());
                    let current_status = record_str(&record, "status").unwrap_or_default();
                    let record_id = record_str(&record, "id").unwrap_or_default();

                    if let Some(ref sess) = session
                        && current_user_id.is_none()
                        && current_status == "pending"
                    {
                        let mut set_fields = DbRecord::new();
                        set_fields
                            .insert("userId".to_owned(), DbValue::String(sess.user.id.clone()));
                        let claimed = ctx
                            .context
                            .adapter
                            .increment_one(IncrementArgs {
                                model: "deviceCode".to_owned(),
                                where_clause: vec![
                                    Where::eq("id", record_id.clone()),
                                    Where::eq("status", "pending"),
                                    Where::eq("userId", DbValue::Null),
                                ],
                                increment: IndexMap::new(),
                                set: Some(set_fields),
                            })
                            .await?;
                        if claimed.is_some() {
                            record
                                .insert("userId".to_owned(), DbValue::String(sess.user.id.clone()));
                        } else {
                            let Some(current) = ctx
                                .context
                                .adapter
                                .find_one(FindOneArgs::new(
                                    "deviceCode",
                                    vec![Where::eq("id", record_id)],
                                ))
                                .await?
                            else {
                                return Err(oauth_error(
                                    StatusCode::BAD_REQUEST,
                                    "invalid_request",
                                    DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
                                ));
                            };
                            if let Some(uid) = current.get("userId").cloned() {
                                record.insert("userId".to_owned(), uid);
                            }
                            if let Some(st) = current.get("status").cloned() {
                                record.insert("status".to_owned(), st);
                            }
                        }
                    }

                    let owner_id = record_str(&record, "userId").filter(|s| !s.is_empty());
                    let can_review = session
                        .as_ref()
                        .is_some_and(|s| owner_id.as_deref() == Some(s.user.id.as_str()));

                    let mut resp = Map::new();
                    if can_review
                        && let Some(grant) = &grant
                        && let Some(extra) = grant.get_verification_context(&record)
                    {
                        for (k, v) in extra {
                            resp.insert(k, v);
                        }
                    }
                    // Host-owned fields ALWAYS win over grant context.
                    resp.insert("user_code".to_owned(), Value::String(user_code));
                    resp.insert(
                        "status".to_owned(),
                        Value::String(record_str(&record, "status").unwrap_or_default()),
                    );
                    if can_review {
                        if let Some(cid) = record_str(&record, "clientId") {
                            resp.insert("client_id".to_owned(), Value::String(cid));
                        } else {
                            resp.remove("client_id");
                        }
                        if let Some(scope) = record_str(&record, "scope") {
                            resp.insert("scope".to_owned(), Value::String(scope));
                        } else {
                            resp.remove("scope");
                        }
                    } else {
                        resp.remove("client_id");
                        resp.remove("scope");
                    }

                    Ok(Value::Object(resp))
                })
            },
        );
        endpoints.insert("deviceVerify".to_owned(), device_verify_ep);

        // 4. POST /device/approve
        let device_approve_ep = create_auth_endpoint(
            "/device/approve",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("deviceApprove".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Approve device authorization",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "userCode": { "type": "string" }
                                        },
                                        "required": ["userCode"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "Approved",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": { "success": { "type": "boolean" } },
                                            "required": ["success"]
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
            |ctx| Box::pin(handle_device_decision(ctx, "approved", "approve")),
        );
        endpoints.insert("deviceApprove".to_owned(), device_approve_ep);

        // 5. POST /device/deny
        let device_deny_ep = create_auth_endpoint(
            "/device/deny",
            EndpointOptions {
                methods: vec![HttpMethod::Post],
                operation_id: Some("deviceDeny".to_owned()),
                metadata: EndpointMetadata {
                    openapi: Some(json!({
                        "description": "Deny device authorization",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "userCode": { "type": "string" }
                                        },
                                        "required": ["userCode"]
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "Denied",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": { "success": { "type": "boolean" } },
                                            "required": ["success"]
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
            |ctx| Box::pin(handle_device_decision(ctx, "denied", "deny")),
        );
        endpoints.insert("deviceDeny".to_owned(), device_deny_ep);

        endpoints
    }

    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        let window_secs = (ceil_ms_to_secs(self.expires_in_ms).max(1)) as u64;
        vec![PluginRateLimitRule {
            rule: RateLimitRule {
                window: window_secs,
                max: 5,
            },
            path_matcher: Callback(Arc::new(|path: &str| {
                matches!(path, "/device" | "/device/approve" | "/device/deny")
            })),
        }]
    }

    fn error_codes(&self) -> &[RawError] {
        DeviceAuthorizationErrorCodes::ALL
    }
}

async fn handle_device_decision(
    ctx: Arc<AuthEndpointContext>,
    new_status: &'static str,
    verb: &'static str,
) -> Result<Value> {
    let Some(session) = get_authoritative_session_from_ctx(&ctx).await else {
        return Err(oauth_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            DEVICE_AUTHORIZATION_ERROR_CODES
                .AUTHENTICATION_REQUIRED
                .message,
        ));
    };

    let Some(user_code) = ctx
        .body
        .get("userCode")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
        ));
    };

    let Some(record) = find_device_code_by_user_code(&ctx, user_code).await? else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
        ));
    };

    let now = Utc::now();
    if is_expired_or_invalid_expiry(&record, now) {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "expired_token",
            DEVICE_AUTHORIZATION_ERROR_CODES.EXPIRED_USER_CODE.message,
        ));
    }

    if record_str(&record, "status").as_deref() != Some("pending") {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            DEVICE_AUTHORIZATION_ERROR_CODES
                .DEVICE_CODE_ALREADY_PROCESSED
                .message,
        ));
    }

    let owner_id = record_str(&record, "userId").filter(|s| !s.is_empty());
    let Some(owner_id) = owner_id else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            DEVICE_AUTHORIZATION_ERROR_CODES
                .DEVICE_CODE_NOT_CLAIMED
                .message,
        ));
    };

    if owner_id != session.user.id {
        return Err(oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            &format!("You are not authorized to {verb} this device authorization"),
        ));
    }

    let record_id = record_str(&record, "id").unwrap_or_default();
    let mut update = DbRecord::new();
    update.insert("status".to_owned(), DbValue::String(new_status.to_owned()));
    update.insert(
        "userId".to_owned(),
        DbValue::String(session.user.id.clone()),
    );

    // Atomic conditional update: only transitions the row if it still exists, belongs to this
    // user, is still `pending`, and has not expired.
    let updated = ctx
        .context
        .adapter
        .increment_one(IncrementArgs {
            model: "deviceCode".to_owned(),
            where_clause: vec![
                Where::eq("id", record_id.clone()),
                Where::eq("userId", session.user.id.clone()),
                Where::eq("status", "pending"),
                Where::new("expiresAt", Operator::Gt, DbValue::Date(Utc::now())),
            ],
            increment: IndexMap::new(),
            set: Some(update),
        })
        .await?;

    if updated.is_none() {
        let current = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                "deviceCode",
                vec![Where::eq("id", record_id)],
            ))
            .await?;
        let Some(current) = current else {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                DEVICE_AUTHORIZATION_ERROR_CODES.INVALID_USER_CODE.message,
            ));
        };
        if is_expired_or_invalid_expiry(&current, Utc::now()) {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "expired_token",
                DEVICE_AUTHORIZATION_ERROR_CODES.EXPIRED_USER_CODE.message,
            ));
        }
        if record_str(&current, "status").as_deref() != Some("pending") {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                DEVICE_AUTHORIZATION_ERROR_CODES
                    .DEVICE_CODE_ALREADY_PROCESSED
                    .message,
            ));
        }
        return Err(oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            &format!("You are not authorized to {verb} this device authorization"),
        ));
    }

    Ok(json!({ "success": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_at_fails_closed_when_missing_or_malformed() {
        let now = Utc::now();

        let missing = DbRecord::new();
        assert!(is_expired_or_invalid_expiry(&missing, now));

        let mut null_exp = DbRecord::new();
        null_exp.insert("expiresAt".to_owned(), DbValue::Null);
        assert!(is_expired_or_invalid_expiry(&null_exp, now));

        let mut malformed = DbRecord::new();
        malformed.insert(
            "expiresAt".to_owned(),
            DbValue::String("not-a-timestamp".to_owned()),
        );
        assert!(is_expired_or_invalid_expiry(&malformed, now));

        let mut past = DbRecord::new();
        past.insert(
            "expiresAt".to_owned(),
            DbValue::Date(now - Duration::seconds(1)),
        );
        assert!(is_expired_or_invalid_expiry(&past, now));

        let mut future = DbRecord::new();
        future.insert(
            "expiresAt".to_owned(),
            DbValue::Date(now + Duration::seconds(60)),
        );
        assert!(!is_expired_or_invalid_expiry(&future, now));
    }

    #[test]
    fn ceil_ms_to_secs_rounds_positive_fractional_intervals_upward() {
        assert_eq!(ceil_ms_to_secs(1), 1);
        assert_eq!(ceil_ms_to_secs(500), 1);
        assert_eq!(ceil_ms_to_secs(1000), 1);
        assert_eq!(ceil_ms_to_secs(1500), 2);
        assert_eq!(ceil_ms_to_secs(2000), 2);
        assert_eq!(ceil_ms_to_secs(300_000), 300);
    }
}
