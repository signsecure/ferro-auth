use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
pub(crate) use better_auth::{
    cookies,
    db::{parse_session_output, parse_user_output},
    password,
};
pub(crate) use better_auth_core::{
    api::{EndpointOptions, create_auth_endpoint, create_server_only_endpoint},
    context::AuthEndpointContext as Ctx,
    db::{
        BetterAuthPluginDBSchema as Schema, DBFieldAttribute as Field, DbRecord, DbValue,
        PluginTableSchema as Table,
        adapter::{FindOneArgs, Where},
    },
    error::{ApiError, BASE_ERROR_CODES as BASE, Error, RawError, Result},
    record,
    types::*,
};
pub(crate) use better_auth_crypto::{generate_id, symmetric_decrypt, symmetric_encrypt};
pub(crate) use chrono::{Duration, Utc};
pub(crate) use http::StatusCode as Status;
pub(crate) use indexmap::IndexMap;
pub(crate) use serde_json::{Value, json};
use sha2::{Digest, Sha256};
pub(crate) use std::sync::Arc;
use subtle::ConstantTimeEq;
pub(crate) type Routes = IndexMap<String, EndpointDef>;
pub(crate) type Hook = HookEndpointContext;
pub(crate) type Outcome = MiddlewareOutcome;
pub(crate) type Shared = Arc<Ctx>;

pub(crate) fn route<P, F, Fut>(p: &P, path: &str, f: F) -> EndpointDef
where
    P: Clone + Send + Sync + 'static,
    F: Fn(P, Shared) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value>> + Send + 'static,
{
    route_with_no_store(p, path, true, f)
}
pub(crate) fn route_with_no_store<P, F, Fut>(p: &P, path: &str, no_store: bool, f: F) -> EndpointDef
where
    P: Clone + Send + Sync + 'static,
    F: Fn(P, Shared) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value>> + Send + 'static,
{
    let plugin = p.clone();
    let handler = move |ctx| Box::pin(f(plugin.clone(), ctx));
    let mut options = EndpointOptions::new(HttpMethod::Post);
    options.metadata.no_store = no_store;
    if path.is_empty() {
        return create_server_only_endpoint(options, handler);
    }
    let (method, path) = if let Some(path) = path.strip_prefix("GET ") {
        (HttpMethod::Get, path)
    } else {
        (HttpMethod::Post, path)
    };
    options.methods = vec![method];
    if path.starts_with("/sign-in/") {
        options
            .middlewares
            .push(better_auth::api::middlewares::form_csrf_middleware());
    }
    create_auth_endpoint(path, options, handler)
}
pub(crate) fn hook<P, F, Fut>(p: &P, paths: &'static [&'static str], f: F) -> PluginHook
where
    P: Clone + Send + Sync + 'static,
    F: Fn(P, Hook) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Outcome>> + Send + 'static,
{
    let plugin = p.clone();
    PluginHook {
        matcher: Callback(Arc::new(move |c: &Hook| {
            paths.is_empty() || paths.contains(&c.path.as_str())
        })),
        handler: AsyncCallback::from_async(move |ctx| Box::pin(f(plugin.clone(), ctx))),
    }
}
pub(crate) fn limit(
    paths: &'static [&'static str],
    window: u64,
    max: u64,
) -> Vec<PluginRateLimitRule> {
    vec![PluginRateLimitRule {
        rule: RateLimitRule { window, max },
        path_matcher: Callback(Arc::new(move |s: &str| {
            paths.iter().any(|p| s.starts_with(p))
        })),
    }]
}
pub(crate) fn fail(status: Status, e: RawError) -> Error {
    ApiError::from(status, e).into()
}
pub(crate) fn bad(e: RawError) -> Error {
    fail(Status::BAD_REQUEST, e)
}
pub(crate) fn unauthorized() -> Error {
    fail(
        Status::UNAUTHORIZED,
        RawError::new("UNAUTHORIZED", "Unauthorized"),
    )
}
pub(crate) fn invalid() -> Error {
    bad(RawError::new("VALIDATION_ERROR", "Invalid request"))
}
pub(crate) fn field<'a>(c: &'a Ctx, k: &str) -> Result<&'a str> {
    c.body[k].as_str().ok_or_else(invalid)
}
pub(crate) fn email(c: &Ctx, k: &str) -> Result<String> {
    let e = field(c, k)?.to_lowercase();
    if !better_auth_utils::is_valid_email(&e) {
        return Err(bad(BASE.INVALID_EMAIL));
    }
    Ok(e)
}
pub(crate) fn db(c: &Ctx) -> Result<&dyn InternalAdapter> {
    Ok(c.context.require_internal_adapter()?.as_ref())
}
pub(crate) async fn session(c: &Ctx) -> Result<SessionWithUser> {
    Box::pin(better_auth::api::routes::session::get_authoritative_session_from_ctx(c))
        .await
        .ok_or_else(unauthorized)
}
/// Only sessions explicitly marked by their provider can skip revocation checks.
pub(crate) async fn active_session(c: &Ctx) -> Result<SessionWithUser> {
    if let Some(s) = c.session()
        && better_auth::api::state::is_session_outside_store(&s.session.token).await
    {
        return Ok(s);
    }
    session(c).await
}
pub(crate) async fn issue(c: &Ctx, user: User, short: bool) -> Result<SessionWithUser> {
    let session = db(c)?
        .create_session(
            &user.id,
            CreateSessionOptions {
                dont_remember_me: short,
                ..Default::default()
            },
        )
        .await?;
    let s = SessionWithUser { session, user };
    Box::pin(cookies::set_session_cookie(c, s.clone(), Some(short))).await?;
    Ok(s)
}
pub(crate) fn output(c: &Ctx, s: &SessionWithUser) -> Result<Value> {
    Ok(
        json!({"session":parse_session_output(&c.context.options,&s.session)?,"user":parse_user_output(&c.context.options,&s.user)?}),
    )
}
pub(crate) fn signed_in(c: &Ctx, s: &SessionWithUser) -> Result<Value> {
    Ok(json!({"token":s.session.token,"user":parse_user_output(&c.context.options,&s.user)?}))
}
pub(crate) async fn find_user(c: &Ctx, key: &str, val: &str) -> Result<Option<User>> {
    c.context
        .adapter
        .find_one(FindOneArgs::new("user", [Where::eq(key, val)]))
        .await?
        .map(better_auth_core::db::from_record)
        .transpose()
}
pub(crate) async fn create_user(
    c: &Ctx,
    data: DbRecord,
    method: ValidateUserInfoMethod,
) -> Result<User> {
    db(c)?
        .create_user(
            data,
            UserProvisioningSource {
                method,
                oauth: None,
                sso: None,
            },
        )
        .await
}
pub(crate) async fn promote(c: &Ctx, user: User) -> Result<User> {
    if user.email_verified {
        return Ok(user);
    }
    better_auth_adapters::revoke_unproven_account_access::revoke_unproven_account_access(
        db(c)?,
        &user.id,
    )
    .await?
    .filter(|u| u.email_verified)
    .ok_or_else(|| bad(BASE.USER_NOT_FOUND))
}
pub(crate) fn expose(c: &Ctx, key: &'static str, v: &str) -> Result<()> {
    let headers = c.response_headers();
    let mut names: Vec<_> = headers
        .get(http::header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|s| s.to_str().ok())
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !names.iter().any(|s| s.eq_ignore_ascii_case(key)) {
        names.push(key)
    }
    c.set_header(
        http::HeaderName::from_static(key),
        v.parse().map_err(Error::other)?,
    );
    c.set_header(
        http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
        names.join(", ").parse().map_err(Error::other)?,
    );
    Ok(())
}
pub(crate) fn failed_verification() -> Error {
    fail(
        Status::INTERNAL_SERVER_ERROR,
        BASE.FAILED_TO_CREATE_VERIFICATION,
    )
}
pub(crate) async fn save(c: &Ctx, key: &str, value: &str, ttl: i64) -> Result<bool> {
    let expires = Utc::now() + Duration::seconds(ttl);
    let data = record! {"identifier" => key, "value" => value, "expiresAt" => expires};
    Ok(db(c)?.create_verification_value(data).await?.is_some())
}
pub(crate) fn digest(s: &str) -> String {
    B64.encode(Sha256::digest(s))
}
pub(crate) fn equal(a: &str, b: &str) -> bool {
    Sha256::digest(a).ct_eq(&Sha256::digest(b)).into()
}
pub(crate) fn encrypt(c: &Ctx, v: &str) -> Result<String> {
    symmetric_encrypt(&cookies::secret_key(&c.context), v).map_err(Error::other)
}
pub(crate) fn decrypt(c: &Ctx, v: &str) -> Result<String> {
    symmetric_decrypt(&cookies::secret_key(&c.context), v).map_err(Error::other)
}
/// Storage policy for issued secrets. Encrypted lookup keys use a hash index.
#[derive(Clone, Default)]
pub enum Storage {
    #[default]
    Plain,
    Hashed,
    Encrypted,
    CustomHash(AsyncCallback<String, String>),
    CustomEncryption {
        encrypt: AsyncCallback<String, String>,
        decrypt: AsyncCallback<String, String>,
    },
}
impl Storage {
    pub(crate) async fn index(&self, v: &str) -> Result<String> {
        match self {
            Self::Plain => Ok(v.to_owned()),
            Self::CustomHash(f) => f(v.to_owned()).await,
            _ => Ok(digest(v)),
        }
    }
    pub(crate) async fn store(&self, c: &Ctx, v: &str) -> Result<String> {
        match self {
            Self::Encrypted => encrypt(c, v),
            Self::CustomEncryption { encrypt, .. } => encrypt(v.to_owned()).await,
            _ => self.index(v).await,
        }
    }
    pub(crate) async fn read(&self, c: &Ctx, v: &str) -> Result<Option<String>> {
        Ok(match self {
            Self::Plain => Some(v.to_owned()),
            Self::Encrypted => Some(decrypt(c, v)?),
            Self::CustomEncryption { decrypt, .. } => Some(decrypt(v.to_owned()).await?),
            _ => None,
        })
    }
    pub(crate) async fn matches(&self, c: &Ctx, stored: &str, code: &str) -> Result<bool> {
        Ok(match self.read(c, stored).await? {
            Some(v) => equal(&v, code),
            None => equal(stored, &self.index(code).await?),
        })
    }
}
/// A pending OTP or magic link, passed only to the application's delivery callback.
#[derive(Clone)]
pub struct Delivery {
    pub destination: String,
    pub code: String,
    pub purpose: String,
    pub url: Option<String>,
    pub metadata: Value,
    pub context: Shared,
}
impl Delivery {
    pub(crate) fn new(c: &Shared, destination: &str, code: String, purpose: &str) -> Self {
        Self {
            destination: destination.to_owned(),
            code,
            purpose: purpose.to_owned(),
            url: None,
            metadata: c.body["metadata"].clone(),
            context: c.clone(),
        }
    }
}
