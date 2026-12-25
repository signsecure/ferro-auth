//! Helpers shared by the endpoints.

pub mod client_assertion;
pub(crate) mod initial_access_token;
pub(crate) mod jwks;
pub mod params;

use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
use better_auth::cookies;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{FindManyArgs, FindOneArgs, Where};
use better_auth_core::db::schema::Session;
use better_auth_core::db::{DbRecord, DbValue, from_record};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthContext, SessionWithUser};
use better_auth_crypto::{Alphabet, generate_random_string, symmetric_decrypt, symmetric_encrypt};
use better_auth_utils::host::is_loopback_host;
use chrono::{DateTime, Utc};
use http::{HeaderMap, StatusCode};
use serde_json::{Map, Value};
use url::Url;

use crate::error::{BASIC_CHALLENGE, bad_request, challenge_headers, oauth_api_error};
use crate::extensions::{
    get_client_discoveries, get_extension_client_authentication_strategy,
    is_extension_token_endpoint_auth_method,
};
pub use crate::signed_query::{
    POST_LOGIN_CLEARED_PARAM, SIGNED_QUERY_ISSUED_AT_PARAM, get_signed_query_issued_at,
};
use crate::signed_query::{canonicalize_oauth_query_params, to_base64_url};
use crate::types::oauth::{AUTHORIZATION_CODE, REFRESH_TOKEN};
use crate::types::{
    Client, Confirmation, ConsentReferenceInput, OAuthClientAuthenticationInput, OAuthConsent,
    OAuthOptions, OAuthRefreshToken, Provider, SharedContext, StoreClientSecret, StoreTokenType,
    StoreTokens,
};
use params::SearchParams;

/// The body of a request as named fields.
pub(crate) type Fields = Map<String, Value>;

/// The current time in seconds since the epoch.
pub(crate) fn now_seconds() -> i64 {
    Utc::now().timestamp()
}

pub(crate) fn from_seconds(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// The body of a request, or no fields.
pub(crate) fn body_fields(ctx: &AuthEndpointContext) -> Fields {
    ctx.body.as_object().cloned().unwrap_or_default()
}

/// A non-empty text field.
pub(crate) fn text<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// Compares two secrets without leaking where they differ.
pub(crate) fn constant_time_equal(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    Sha256::digest(a).ct_eq(&Sha256::digest(b)).into()
}

/// A random string of upper and lower case letters.
pub(crate) fn random_letters() -> String {
    const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    generate_random_string(32, Alphabet::Custom(LETTERS.into()))
        .expect("the alphabet has enough characters")
}

/// A list of strings, or `None` when it is empty.
pub(crate) fn non_empty(values: Vec<String>) -> Option<Vec<String>> {
    (!values.is_empty()).then_some(values)
}

/// Removes repeated values and keeps the order.
pub(crate) fn unique<S: Into<String>>(values: impl IntoIterator<Item = S>) -> Vec<String> {
    let values: indexmap::IndexSet<String> = values.into_iter().map(Into::into).collect();
    values.into_iter().collect()
}

pub(crate) fn split_scopes(scope: &str) -> Vec<String> {
    scope.split(' ').map(str::to_owned).collect()
}

/// Sets a list unless there is none. Some databases have lists that cannot be
/// null.
pub(crate) fn insert_list(record: &mut DbRecord, name: &str, values: Option<&[String]>) {
    if let Some(values) = values {
        record.insert(name.to_owned(), values.to_vec().into());
    }
}

/// Extracts the token from an `Authorization: Bearer` header.
///
/// # Errors
///
/// Fails when the header is malformed.
pub fn parse_bearer_token(authorization: Option<&str>) -> Result<Option<String>> {
    let mut parts = authorization.unwrap_or_default().split_whitespace();
    let Some(scheme) = parts.next() else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    match (parts.next(), parts.next()) {
        (Some(credentials), None) => Ok(Some(credentials.to_owned())),
        _ => Err(bad_request(
            "invalid_request",
            "Malformed Bearer Authorization header",
        )),
    }
}

/// A header of the request as text.
pub(crate) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
}

/// The session of the request.
pub(crate) async fn current_session(ctx: &AuthEndpointContext) -> Option<SessionWithUser> {
    Box::pin(get_session_from_ctx(ctx, GetSessionOptions::default())).await
}

/// Reads the dates databases and clients use: numbers are milliseconds.
pub fn normalize_timestamp_value(value: &Value) -> Option<DateTime<Utc>> {
    let from_millis = |millis: f64| {
        (millis.is_finite() && millis.abs() <= 8.64e15)
            .then(|| DateTime::from_timestamp_millis(millis as i64))
            .flatten()
    };
    match value {
        Value::Number(number) => from_millis(number.as_f64()?),
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                return None;
            }
            match text.parse::<f64>() {
                Ok(millis) if millis.is_finite() => from_millis(millis),
                _ => better_auth_core::db::parse_date(text),
            }
        }
        _ => None,
    }
}

/// When the user of a session signed in. Accepts a date, a session, or an
/// object with a `session`.
pub fn resolve_session_auth_time(value: &Value) -> Option<DateTime<Utc>> {
    let created_at = |object: &Value| {
        ["createdAt", "created_at"]
            .iter()
            .find_map(|key| normalize_timestamp_value(&object[*key]))
    };
    if !value.is_object() {
        return normalize_timestamp_value(value);
    }
    created_at(value).or_else(|| created_at(&value["session"]))
}

pub(crate) async fn find_session_by_id(
    ctx: &AuthEndpointContext,
    session_id: &str,
) -> Result<Option<Session>> {
    ctx.context
        .adapter
        .find_one(FindOneArgs::new("session", [Where::eq("id", session_id)]))
        .await?
        .map(from_record)
        .transpose()
}

/// The id of the session if it has not ended.
pub(crate) async fn find_active_session_id(
    ctx: &AuthEndpointContext,
    session_id: Option<&str>,
) -> Result<Option<String>> {
    let Some(session_id) = session_id.filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let session = find_session_by_id(ctx, session_id).await?;
    Ok(session
        .filter(|session| session.expires_at >= Utc::now())
        .map(|_| session_id.to_owned()))
}

/// Whether a refresh token ends with the session it was issued in. Tokens with
/// `offline_access` outlive it.
pub(crate) fn is_session_bound_refresh_token(token: &OAuthRefreshToken, scopes: &[String]) -> bool {
    !scopes.iter().any(|scope| scope == "offline_access")
        && (token.session_id.is_some() || token.authorization_code_id.is_some())
}

/// The session of a refresh token, and whether its end also ended the token.
pub(crate) struct RefreshTokenSession {
    pub session_id: Option<String>,
    pub ended: bool,
}

pub(crate) async fn resolve_refresh_token_session(
    ctx: &AuthEndpointContext,
    token: &OAuthRefreshToken,
) -> Result<RefreshTokenSession> {
    let session_id = find_active_session_id(ctx, token.session_id.as_deref()).await?;
    let ended = session_id.is_none() && is_session_bound_refresh_token(token, &token.scopes);
    Ok(RefreshTokenSession { session_id, ended })
}

/// A `resource` parameter as a list, or `None` when it is absent.
pub fn to_resource_list(value: Option<&Value>) -> Option<Vec<String>> {
    match value? {
        Value::String(resource) => Some(vec![resource.clone()]),
        Value::Array(resources) => non_empty(
            resources
                .iter()
                .filter_map(|resource| resource.as_str().map(str::to_owned))
                .collect(),
        ),
        _ => None,
    }
}

/// An `aud` claim, which is text when there is only one audience.
pub fn to_audience_claim(audience: &[String]) -> Option<Value> {
    match audience {
        [] => None,
        [only] => Some(only.as_str().into()),
        audience => Some(audience.into()),
    }
}

/// Verifies the signature and the expiration of a signed authorization query.
pub fn verify_oauth_query_params(oauth_query: &str, secret: &str) -> bool {
    let mut params = SearchParams::parse(oauth_query);
    let signatures: Vec<_> = params
        .get_all("sig")
        .into_iter()
        .map(str::to_owned)
        .collect();
    let expires_at = params
        .get("exp")
        .and_then(|exp| exp.trim().parse::<f64>().ok())
        .unwrap_or(f64::NAN);
    params.delete("sig");
    let [signature] = signatures.as_slice() else {
        return false;
    };
    let canonical = canonicalize_oauth_query_params(&params).to_string();
    let expected = better_auth_crypto::make_signature(&canonical, secret.as_bytes());
    !signature.is_empty()
        && constant_time_equal(
            &to_base64_url(&signature.replace(' ', "+")),
            &to_base64_url(&expected),
        )
        && expires_at * 1000.0 >= Utc::now().timestamp_millis() as f64
}

pub(crate) fn assert_not_trusted_client(provider: &Provider, client_id: &str) -> Result<()> {
    if provider
        .cached_trusted_clients
        .iter()
        .any(|id| id == client_id)
    {
        return Err(bad_request(
            "invalid_client",
            "trusted clients must be updated manually",
        ));
    }
    Ok(())
}

/// Finds a client in the cache, the database, or a discovery source.
///
/// # Errors
///
/// Fails when the database or the discovery source does.
pub async fn get_client(
    ctx: &SharedContext,
    provider: &Provider,
    client_id: &str,
) -> Result<Option<Client>> {
    let is_valid = !client_id.is_empty() && client_id.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if !is_valid {
        return Ok(None);
    }
    {
        let mut trusted = provider.trusted_clients();
        if let Some(client) = trusted.get(client_id) {
            if client.expires_at.is_some_and(|date| date < Utc::now()) {
                trusted.remove(client_id);
            } else {
                return Ok(Some(client.clone()));
            }
        }
    }
    let row = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            "oauthClient",
            [Where::eq("clientId", client_id)],
        ))
        .await?;
    let client: Option<Client> = row.map(from_record).transpose()?;
    let discoveries = get_client_discoveries(provider);
    let Some(client) = client else {
        for discovery in discoveries {
            if discovery.matches(client_id)
                && let Some(client) = discovery.resolve(ctx, provider, client_id, None).await?
            {
                return Ok(Some(client));
            }
        }
        return Ok(None);
    };
    let discovery_id = client
        .client_discovery_id
        .clone()
        .filter(|id| !id.is_empty());
    if let Some(discovery_id) = discovery_id {
        let discovery = discoveries
            .iter()
            .find(|discovery| discovery.id() == discovery_id)
            .filter(|discovery| discovery.matches(client_id));
        return match discovery {
            Some(discovery) => {
                discovery
                    .resolve(ctx, provider, client_id, Some(client))
                    .await
            }
            None => Ok(None),
        };
    }
    if provider
        .cached_trusted_clients
        .iter()
        .any(|id| id == client_id)
    {
        provider
            .trusted_clients()
            .insert(client_id.to_owned(), client.clone());
    }
    Ok(Some(client))
}

/// The base64url-encoded SHA-256 digest of a value.
pub(crate) fn default_hash(value: &str) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(value))
}

pub(crate) fn encrypt(ctx: &AuthEndpointContext, value: &str) -> Result<String> {
    symmetric_encrypt(&cookies::secret_key(&ctx.context), value).map_err(Error::other)
}

pub(crate) fn decrypt(ctx: &AuthEndpointContext, value: &str) -> Result<String> {
    symmetric_decrypt(&cookies::secret_key(&ctx.context), value).map_err(Error::other)
}

fn secret_storage(opts: &OAuthOptions) -> &StoreClientSecret {
    match &opts.store_client_secret {
        Some(storage) => storage,
        None if opts.disable_jwt_plugin => &StoreClientSecret::Encrypted,
        None => &StoreClientSecret::Hashed,
    }
}

/// Reads a client secret back, which only works for encrypted ones.
pub(crate) async fn decrypt_stored_client_secret(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    stored: &str,
) -> Result<String> {
    match secret_storage(opts) {
        StoreClientSecret::Encrypted => decrypt(ctx, stored),
        StoreClientSecret::CustomEncryption { decrypt, .. } => decrypt(stored.to_owned()).await,
        StoreClientSecret::Hashed | StoreClientSecret::CustomHash { .. } => Err(Error::msg(
            "Unsupported decryption storageMethod type 'hashed'",
        )),
    }
}

async fn verify_stored_client_secret(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    stored: &str,
    secret: &str,
) -> Result<bool> {
    let prefix = opts.prefix.client_secret.as_deref().unwrap_or_default();
    let Some(secret) = secret.strip_prefix(prefix).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    Ok(match secret_storage(opts) {
        StoreClientSecret::Hashed => constant_time_equal(&default_hash(secret), stored),
        StoreClientSecret::CustomHash {
            verify: Some(verify),
            ..
        } => verify((secret.to_owned(), stored.to_owned())).await?,
        StoreClientSecret::CustomHash { hash, .. } => {
            constant_time_equal(&hash(secret.to_owned()).await?, stored)
        }
        StoreClientSecret::Encrypted => decrypt_stored_client_secret(ctx, opts, stored)
            .await
            .is_ok_and(|stored| constant_time_equal(&stored, secret)),
        StoreClientSecret::CustomEncryption { .. } => {
            let stored = decrypt_stored_client_secret(ctx, opts, stored).await?;
            constant_time_equal(&stored, secret)
        }
    })
}

/// The form of a client secret to store.
pub(crate) async fn store_client_secret(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    secret: &str,
) -> Result<String> {
    match secret_storage(opts) {
        StoreClientSecret::Hashed => Ok(default_hash(secret)),
        StoreClientSecret::Encrypted => encrypt(ctx, secret),
        StoreClientSecret::CustomHash { hash, .. } => hash(secret.to_owned()).await,
        StoreClientSecret::CustomEncryption { encrypt, .. } => encrypt(secret.to_owned()).await,
    }
}

/// The form of a token to store and to look it up with.
pub(crate) async fn store_token(
    opts: &OAuthOptions,
    token: &str,
    kind: StoreTokenType,
) -> Result<String> {
    match &opts.store_tokens {
        StoreTokens::Hashed => Ok(default_hash(token)),
        StoreTokens::CustomHash(hash) => hash((token.to_owned(), kind)).await,
    }
}

/// The scheme of an `Authorization` header, if it starts with a valid one.
fn authorization_scheme(authorization: &str) -> Option<&str> {
    let end = authorization
        .find(char::is_whitespace)
        .unwrap_or(authorization.len());
    let scheme = &authorization[..end];
    let is_token = !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    is_token.then_some(scheme)
}

fn is_basic_authorization(authorization: &str) -> bool {
    authorization
        .get(..6)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "))
}

const CLIENT_AUTHENTICATION_FIELDS: [&str; 3] =
    ["client_secret", "client_assertion", "client_assertion_type"];

/// The form of the request, for reading parameters that repeat.
pub(crate) fn form_params(ctx: &AuthEndpointContext) -> Option<SearchParams> {
    let request = ctx.request.as_ref()?;
    let content_type = header(request.headers(), "content-type")?.to_lowercase();
    content_type
        .contains("application/x-www-form-urlencoded")
        .then(|| SearchParams::parse(&String::from_utf8_lossy(request.body())))
}

/// Requires a request to authenticate its client in only one way, and makes
/// empty parameters absent. Returns whether the request tries to authenticate.
pub(crate) fn normalize_client_authentication_parameters(
    ctx: &AuthEndpointContext,
    body: &mut Fields,
) -> Result<bool> {
    let invalid = |description: String| bad_request("invalid_request", description);
    let read = |body: &Fields, field: &str| match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(invalid(format!("{field} must be a string"))),
    };
    let form = form_params(ctx);
    let read_form = |field: &str| {
        let Some(form) = &form else { return Ok(None) };
        let values: Vec<_> = form
            .get_all(field)
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect();
        match values.as_slice() {
            [] => Ok(None),
            [value] => Ok(Some((*value).to_owned())),
            _ => Err(invalid(format!("{field} must not be repeated"))),
        }
    };
    let mut client_id = read(body, "client_id")?;
    let mut fields = Vec::new();
    for field in CLIENT_AUTHENTICATION_FIELDS {
        fields.push(read(body, field)?);
    }
    if form.is_some() {
        client_id = read_form("client_id")?;
        for (field, value) in CLIENT_AUTHENTICATION_FIELDS.iter().zip(&mut fields) {
            if let Some(sent) = read_form(field)? {
                *value = Some(sent);
            }
        }
    }
    let has_authorization = ctx
        .request
        .as_ref()
        .is_some_and(|request| header(request.headers(), "authorization").is_some());
    let has_secret = fields[0].is_some();
    let has_assertion = fields[1].is_some() || fields[2].is_some();
    if usize::from(has_authorization) + usize::from(has_secret) + usize::from(has_assertion) > 1 {
        return Err(invalid(
            "A request must use only one client authentication method".into(),
        ));
    }
    let names = ["client_id"]
        .into_iter()
        .chain(CLIENT_AUTHENTICATION_FIELDS);
    for (field, value) in names.zip(std::iter::once(client_id).chain(fields)) {
        match value {
            Some(value) => body.insert(field.to_owned(), value.into()),
            None => body.remove(field),
        };
    }
    Ok(has_authorization || has_secret || has_assertion)
}

/// Whether the client may use a grant type.
pub(crate) fn client_allows_grant(client: &Client, grant_type: &str) -> bool {
    let allows = |grant_type: &str| match client.grant_types.as_deref() {
        Some(grants) if !grants.is_empty() => grants.iter().any(|grant| grant == grant_type),
        _ => grant_type == AUTHORIZATION_CODE,
    };
    allows(grant_type) || (grant_type == REFRESH_TOKEN && allows(AUTHORIZATION_CODE))
}

pub(crate) fn validate_client_scopes(client: &Client, scopes: &[String]) -> Result<()> {
    let Some(allowed) = &client.scopes else {
        return Ok(());
    };
    match scopes.iter().find(|scope| !allowed.contains(scope)) {
        Some(scope) => Err(bad_request(
            "invalid_scope",
            format!("client does not allow scope {scope}"),
        )),
        None => Ok(()),
    }
}

fn invalid_client(description: &str, method: Option<&str>, scheme: Option<&str>) -> Error {
    let is_basic = scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
        || method == Some("client_secret_basic");
    let challenge = if is_basic {
        Some(BASIC_CHALLENGE)
    } else {
        scheme
    };
    match challenge {
        Some(challenge) => oauth_api_error(StatusCode::UNAUTHORIZED, "invalid_client", description)
            .with_headers(challenge_headers(challenge))
            .into(),
        None => bad_request("invalid_client", description),
    }
}

/// What a client has to prove.
#[derive(Default)]
pub(crate) struct ClientRequirements<'a> {
    /// The scopes it requests.
    pub scopes: Option<&'a [String]>,
    /// The grant type it uses.
    pub grant_type: Option<&'a str>,
}

pub(crate) async fn validate_client_credentials(
    ctx: &SharedContext,
    provider: &Provider,
    credentials: &ClientCredentials,
    requirements: ClientRequirements<'_>,
) -> Result<Client> {
    let method = credentials.method.as_deref();
    let fail = |description: &str| invalid_client(description, method, None);
    let client = get_client(ctx, provider, &credentials.client_id)
        .await?
        .ok_or_else(|| fail("client not found"))?;
    if client.is_disabled() {
        return Err(fail("client is disabled"));
    }
    let registered = client
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    if let Some(method) = method
        && registered != method
    {
        return Err(fail(&format!(
            "client registered for {registered} cannot use {method}"
        )));
    }
    let needs_assertion = client.token_endpoint_auth_method.is_some()
        && (registered == "private_key_jwt"
            || is_extension_token_endpoint_auth_method(provider, Some(registered)));
    if !credentials.pre_verified {
        if needs_assertion {
            return Err(bad_request(
                "invalid_client",
                format!("client registered for {registered} must use client_assertion"),
            ));
        }
        match (&credentials.client_secret, &client.client_secret) {
            (None, _) if !client.is_public() => {
                return Err(fail("client secret must be provided"));
            }
            (None, _) => {}
            (Some(_), None) => {
                return Err(fail("public client, client secret should not be received"));
            }
            (Some(secret), Some(stored)) => {
                if !verify_stored_client_secret(ctx, provider, stored, secret).await? {
                    return Err(fail("invalid client_secret"));
                }
                if client.expires_at.is_some_and(|date| date <= Utc::now()) {
                    return Err(fail("client_secret has expired"));
                }
            }
        }
    }
    validate_client_scopes(&client, requirements.scopes.unwrap_or_default())?;
    if let Some(grant_type) = requirements.grant_type
        && !client_allows_grant(&client, grant_type)
    {
        return Err(bad_request(
            "unauthorized_client",
            format!("client is not authorized to use grant type {grant_type}"),
        ));
    }
    Ok(client)
}

/// How a request identifies its client.
#[derive(Clone, Default)]
pub(crate) struct ClientCredentials {
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Whether an assertion already proved the identity.
    pub pre_verified: bool,
    /// The authentication method.
    pub method: Option<String>,
    pub confirmation: Option<Confirmation>,
}

/// Reads the client credentials of a request and verifies assertions.
pub(crate) async fn extract_client_credentials(
    ctx: &SharedContext,
    provider: &Provider,
    expected_audience: Option<&str>,
) -> Result<Option<ClientCredentials>> {
    let mut body = body_fields(ctx);
    normalize_client_authentication_parameters(ctx, &mut body)?;
    let client_id = text(&body, "client_id");
    let assertion = text(&body, "client_assertion");
    let assertion_type = text(&body, "client_assertion_type");
    if assertion.is_some() || assertion_type.is_some() {
        let (Some(assertion), Some(assertion_type)) = (assertion, assertion_type) else {
            return Err(bad_request(
                "invalid_client",
                "client_assertion and client_assertion_type must both be provided",
            ));
        };
        let strategy = get_extension_client_authentication_strategy(provider, assertion_type);
        if let Some((method, strategy)) = strategy {
            let input = OAuthClientAuthenticationInput {
                ctx: ctx.clone(),
                opts: provider.clone(),
                assertion: assertion.to_owned(),
                assertion_type: assertion_type.to_owned(),
                client_id: client_id.map(str::to_owned),
                expected_audience: expected_audience.map(str::to_owned),
            };
            let result = (strategy.authenticate)(input).await?;
            return Ok(Some(ClientCredentials {
                client_id: result.client_id,
                pre_verified: true,
                method: Some(method),
                confirmation: result.confirmation,
                ..ClientCredentials::default()
            }));
        }
        let client = Box::pin(client_assertion::verify_client_assertion(
            ctx,
            provider,
            client_assertion::VerifyClientAssertion {
                assertion,
                assertion_type,
                client_id_hint: client_id,
                expected_audience,
                ..Default::default()
            },
        ))
        .await?;
        return Ok(Some(ClientCredentials {
            client_id: client.client_id,
            pre_verified: true,
            method: Some("private_key_jwt".into()),
            ..ClientCredentials::default()
        }));
    }
    let authorization = ctx
        .request
        .as_ref()
        .and_then(|request| header(request.headers(), "authorization"));
    if let Some(authorization) = authorization {
        if !is_basic_authorization(authorization) {
            return Err(match authorization_scheme(authorization) {
                Some(scheme) => {
                    invalid_client("unsupported authorization scheme", None, Some(scheme))
                }
                None => bad_request("invalid_request", "Invalid authorization header format"),
            });
        }
        let credentials =
            better_auth_oauth2::decode_basic_credentials(authorization).map_err(|_| {
                invalid_client("invalid authorization header format", None, Some("Basic"))
            })?;
        return Ok(Some(ClientCredentials {
            client_id: credentials.client_id.clone(),
            client_secret: Some(credentials.client_secret.clone()).filter(|s| !s.is_empty()),
            method: Some("client_secret_basic".into()),
            ..ClientCredentials::default()
        }));
    }
    let Some(client_id) = client_id else {
        return Ok(None);
    };
    let client_secret = text(&body, "client_secret").map(str::to_owned);
    let method = if client_secret.is_some() {
        "client_secret_post"
    } else {
        "none"
    };
    Ok(Some(ClientCredentials {
        client_id: client_id.to_owned(),
        client_secret,
        method: Some(method.into()),
        ..ClientCredentials::default()
    }))
}

/// The known values of a `prompt` parameter.
pub fn parse_prompt(prompt: &str) -> Vec<&str> {
    let known = ["login", "consent", "create", "select_account", "none"];
    let mut prompts = Vec::new();
    for value in prompt.split(' ').map(str::trim) {
        if known.contains(&value) && !prompts.contains(&value) {
            prompts.push(value);
        }
    }
    prompts
}

/// The host of a URL with its port, as `URL.host` in JavaScript.
pub(crate) fn url_host(url: &Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => String::new(),
    }
}

/// The secret of pairwise subject identifiers. Without one, every client sees
/// the public identifier.
pub(crate) fn get_pairwise_secret(opts: &OAuthOptions) -> Option<&str> {
    opts.pairwise_secret.as_deref().filter(|s| !s.is_empty())
}

/// Finds every row, where a plain query stops at the default limit.
pub(crate) fn find_all(model: &str, filter: impl Into<Vec<Where>>) -> FindManyArgs {
    let mut args = FindManyArgs::new(model, filter);
    args.limit = Some(i64::MAX as u64);
    args
}

/// The subject identifier a client sees for a user.
///
/// # Errors
///
/// Fails for a pairwise client without a redirect URI that has a host.
pub fn resolve_subject_identifier(
    user_id: &str,
    client: &Client,
    opts: &OAuthOptions,
) -> Result<String> {
    let secret = get_pairwise_secret(opts);
    let Some(secret) = secret.filter(|_| client.subject_type.as_deref() == Some("pairwise")) else {
        return Ok(user_id.to_owned());
    };
    let uri = client
        .redirect_uris
        .as_ref()
        .and_then(|uris| uris.first())
        .ok_or_else(|| Error::msg("Client has no redirect URIs for sector identifier"))?;
    let sector = url_host(&Url::parse(uri).map_err(Error::other)?);
    if sector.is_empty() {
        return Err(Error::msg(
            "Client has no redirect URI with a host for its sector identifier",
        ));
    }
    Ok(better_auth_crypto::make_signature(
        &format!("{sector}.{user_id}"),
        secret.as_bytes(),
    ))
}

pub(crate) async fn get_consent_reference_id(
    opts: &OAuthOptions,
    session: &SessionWithUser,
    scopes: &[String],
) -> Result<Option<String>> {
    let Some(post_login) = &opts.post_login else {
        return Ok(None);
    };
    let input = ConsentReferenceInput {
        user: session.user.clone(),
        session: session.session.clone(),
        scopes: scopes.to_vec(),
    };
    let reference = (post_login.consent_reference_id)(input).await?;
    Ok(reference.filter(|reference| !reference.is_empty()))
}

pub(crate) async fn find_consent(
    ctx: &AuthEndpointContext,
    client_id: &str,
    user_id: &str,
    reference_id: Option<&str>,
) -> Result<Option<OAuthConsent>> {
    // Some databases store a missing reference as empty text.
    let references = match reference_id.filter(|id| !id.is_empty()) {
        Some(id) => vec![DbValue::from(id)],
        None => vec![DbValue::Null, DbValue::from("")],
    };
    for reference in references {
        let row = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                "oauthConsent",
                [
                    Where::eq("clientId", client_id),
                    Where::eq("userId", user_id),
                    Where::eq("referenceId", reference),
                ],
            ))
            .await?;
        if let Some(row) = row {
            return from_record(row).map(Some);
        }
    }
    Ok(None)
}

/// Whether the session was created after the signed query was issued, so that
/// the user signed in for this request.
pub fn is_session_fresh_for_signed_query(
    session_created_at: Option<DateTime<Utc>>,
    signed_query_issued_at: Option<DateTime<Utc>>,
) -> bool {
    matches!(
        (session_created_at, signed_query_issued_at),
        (Some(created_at), Some(issued_at)) if created_at >= issued_at
    )
}

/// The query without one value of its `prompt`.
pub fn remove_prompt_from_query(query: &SearchParams, prompt: &str) -> SearchParams {
    let mut next = query.clone();
    let Some(current) = query.get("prompt") else {
        return next;
    };
    let mut prompts: Vec<_> = current.split(' ').collect();
    let Some(index) = prompts.iter().position(|value| *value == prompt) else {
        return next;
    };
    prompts.remove(index);
    if prompts.is_empty() {
        next.delete("prompt");
    } else {
        next.set("prompt", prompts.join(" "));
    }
    next
}

/// The query without `max_age`.
pub fn remove_max_age_from_query(query: &SearchParams) -> SearchParams {
    let mut next = query.clone();
    next.delete("max_age");
    next
}

/// Why an authorization request must use PKCE, or `None` when it need not.
pub fn is_pkce_required(
    client: &Client,
    scopes: &[String],
    nonce: Option<&str>,
) -> Option<&'static str> {
    if client.is_public() {
        return Some("pkce is required for public clients");
    }
    let has = |scope: &str| scopes.iter().any(|s| s == scope);
    let has_oidc_nonce = has("openid") && nonce.is_some_and(|nonce| !nonce.is_empty());
    if has("offline_access") && !has_oidc_nonce {
        return Some("pkce or OIDC nonce is required when requesting offline_access scope");
    }
    client
        .require_pkce
        .unwrap_or(true)
        .then_some("pkce is required for this client")
}

/// Whether a redirect URI does not send codes in the clear.
pub(crate) fn is_redirect_uri_transport_allowed(
    opts: &OAuthOptions,
    uri: &str,
    is_web_client: bool,
) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    url.scheme() != "http"
        || (!is_web_client && is_loopback_host(&url_host(&url)))
        || is_insecure_redirect_uri_allowed(opts, &url)
}

pub(crate) fn is_insecure_redirect_uri_allowed(opts: &OAuthOptions, url: &Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && opts
            .allow_insecure_redirect_uri
            .as_ref()
            .is_some_and(|allow| allow(url))
}

/// The URL of an endpoint.
pub(crate) fn get_auth_endpoint_url(context: &AuthContext, path: &str) -> String {
    format!("{}{path}", context.base_url.trim_end_matches('/'))
}

/// A stored row as JSON.
pub(crate) fn record_to_json(record: DbRecord) -> Value {
    let members = record.into_iter().map(|(name, value)| (name, value.into()));
    Value::Object(members.collect())
}
