//! Dynamic client registration, and what every way to store a client shares.

use std::collections::{BTreeSet, HashSet};
use std::fmt;

use better_auth_core::api::apply_no_store_headers;
use better_auth_core::context::{current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, Operator, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, from_record, is_unique_violation};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_utils::host::{is_loopback_host, is_loopback_ip};
use better_auth_utils::redirect_uri::{
    INSECURE_REDIRECT_URI_MESSAGE, is_native_private_use_redirect_uri,
};
use chrono::{DateTime, Utc};
use http::StatusCode;
use serde_json::{Value, json};
use url::Url;

use crate::client_jwks::assert_valid_client_jwks;
use crate::client_metadata::strip_reserved_client_metadata;
use crate::error::{bad_request, challenge_headers, oauth_error, unauthorized};
use crate::extensions::{
    get_client_discoveries, get_supported_auth_methods, get_supported_grant_types,
    is_extension_token_endpoint_auth_method,
};
use crate::oauth_client::client_credentials::{
    normalize_client_credentials_scopes, validate_client_credentials_scopes,
};
use crate::oauth_client::privileges::{assert_client_privileges, get_client_reference};
use crate::oauth_resource::privileges::assert_resource_privileges;
use crate::resources::{client_resource_row, get_resource};
use crate::types::oauth::{AUTHORIZATION_CODE, CLIENT_CREDENTIALS};
use crate::types::{
    Claims, Client, ClientAction, DefaultApplicationType, OAuthOptions, Provider, ResourceAction,
    SharedContext,
};
use crate::utils::client_assertion::{
    is_cross_origin_jwks_uri_allowed_by_discovery, is_private_hostname,
};
use crate::utils::initial_access_token::authorize_initial_access_token;
use crate::utils::{
    body_fields, current_session, find_all, from_seconds, get_pairwise_secret,
    is_insecure_redirect_uri_allowed, is_redirect_uri_transport_allowed, now_seconds,
    random_letters, split_scopes, store_client_secret, text, unique, url_host,
};

const CLIENT: &str = "oauthClient";
const LINK: &str = "oauthClientResource";
const INVALID_METADATA: &str = "invalid_client_metadata";

/// The wire name and the stored name of each member that is stored as is.
const FIELDS: [(&str, &str); 29] = [
    ("client_id", "clientId"),
    ("client_secret", "clientSecret"),
    ("disabled", "disabled"),
    ("user_id", "userId"),
    ("client_name", "name"),
    ("client_uri", "uri"),
    ("logo_uri", "icon"),
    ("contacts", "contacts"),
    ("tos_uri", "tos"),
    ("policy_uri", "policy"),
    ("software_id", "softwareId"),
    ("software_version", "softwareVersion"),
    ("software_statement", "softwareStatement"),
    ("redirect_uris", "redirectUris"),
    ("post_logout_redirect_uris", "postLogoutRedirectUris"),
    ("backchannel_logout_uri", "backchannelLogoutUri"),
    (
        "backchannel_logout_session_required",
        "backchannelLogoutSessionRequired",
    ),
    ("token_endpoint_auth_method", "tokenEndpointAuthMethod"),
    ("grant_types", "grantTypes"),
    ("response_types", "responseTypes"),
    ("application_type", "applicationType"),
    ("jwks_uri", "jwksUri"),
    ("skip_consent", "skipConsent"),
    ("enable_end_session", "enableEndSession"),
    ("require_pkce", "requirePKCE"),
    ("dpop_bound_access_tokens", "dpopBoundAccessTokens"),
    ("subject_type", "subjectType"),
    ("reference_id", "referenceId"),
    ("client_discovery_id", "clientDiscoveryId"),
];

/// Fields a metadata document owns. A refresh clears those it no longer has.
const DOCUMENT_FIELDS: [(&str, bool); 14] = [
    ("name", false),
    ("uri", false),
    ("icon", false),
    ("tos", false),
    ("policy", false),
    ("contacts", true),
    ("jwks", false),
    ("jwksUri", false),
    ("softwareId", false),
    ("softwareVersion", false),
    ("softwareStatement", false),
    ("postLogoutRedirectUris", true),
    ("responseTypes", true),
    ("dpopBoundAccessTokens", false),
];

/// Where the metadata of a client comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationSource {
    /// The registration endpoint.
    Dynamic,
    /// A user or an admin of this server.
    Managed,
    /// A document the client publishes.
    ClientMetadataDocument {
        /// The discovery that owns the client.
        client_discovery_id: String,
    },
}

impl RegistrationSource {
    fn is_document(&self) -> bool {
        matches!(self, Self::ClientMetadataDocument { .. })
    }
}

fn invalid_metadata(description: impl AsRef<str>) -> Error {
    bad_request(INVALID_METADATA, description)
}

fn invalid_redirect_uri(description: impl AsRef<str>) -> Error {
    bad_request("invalid_redirect_uri", description)
}

/// A list of texts.
pub(crate) fn string_list(value: Option<&Value>) -> Option<Vec<String>> {
    let values = value?.as_array()?.iter();
    Some(
        values
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect(),
    )
}

fn has(values: Option<&Vec<String>>, value: &str) -> bool {
    values.is_some_and(|values| values.iter().any(|known| known == value))
}

/// The secret of a new client.
pub(crate) fn generate_client_secret(opts: &OAuthOptions) -> String {
    let generated = opts.generate_client_secret.as_ref();
    generated
        .map(|generate| generate())
        .filter(|secret| !secret.is_empty())
        .unwrap_or_else(random_letters)
}

fn resolve_registration_scopes(opts: &OAuthOptions) -> Vec<String> {
    let default = opts
        .client_registration_default_scopes
        .as_ref()
        .or(opts.scopes.as_ref());
    let allowed = opts.client_registration_allowed_scopes.as_ref();
    unique(default.into_iter().chain(allowed).flatten())
}

fn resolve_registration_grant_types(client: &Claims) -> Result<Vec<String>> {
    let grant_types = string_list(client.get("grant_types"))
        .unwrap_or_else(|| vec![AUTHORIZATION_CODE.to_owned()]);
    if grant_types.is_empty() {
        return Err(invalid_metadata(
            "grant_types must contain at least one grant type",
        ));
    }
    Ok(grant_types)
}

/// The requested grants this server knows. Fails if there are none.
fn resolve_supported_grant_types(
    provider: &Provider,
    grant_types: &[String],
) -> Result<Vec<String>> {
    let supported = get_supported_grant_types(provider);
    let mutual: Vec<_> = grant_types
        .iter()
        .filter(|grant| supported.contains(grant))
        .cloned()
        .collect();
    if mutual.is_empty() {
        return Err(invalid_metadata(format!(
            "no mutually supported grant_type among {}",
            grant_types.join(", ")
        )));
    }
    Ok(mutual)
}

/// Adds the defaults of omitted members.
fn apply_registration_defaults(
    client: &Claims,
    application_type: Option<&'static str>,
) -> Result<Claims> {
    let grant_types = resolve_registration_grant_types(client)?;
    let is_missing = |name: &str| client.get(name).is_none_or(Value::is_null);
    let mut next = client.clone();
    if is_missing("token_endpoint_auth_method") {
        next.insert(
            "token_endpoint_auth_method".into(),
            "client_secret_basic".into(),
        );
    }
    if let Some(application_type) = application_type.filter(|_| is_missing("application_type")) {
        next.insert("application_type".into(), application_type.into());
    }
    if is_missing("response_types") && grant_types.iter().any(|grant| grant == AUTHORIZATION_CODE) {
        next.insert("response_types".into(), json!(["code"]));
    }
    next.insert("grant_types".into(), grant_types.into());
    Ok(next)
}

/// The host as it was written, before the parser turned forms like `127.1`
/// into an address.
fn get_raw_http_hostname(redirect_uri: &str) -> Option<String> {
    let scheme = redirect_uri.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let authority = redirect_uri[7..].split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    if authority.is_empty() {
        return None;
    }
    let host = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        host.split(':').next()?
    };
    Some(host.to_ascii_lowercase())
}

fn is_exact_loopback_http_redirect_uri(redirect_uri: &str) -> bool {
    matches!(
        get_raw_http_hostname(redirect_uri).as_deref(),
        Some("localhost" | "127.0.0.1" | "[::1]")
    )
}

fn is_non_http_redirect_uri(redirect_uri: &str) -> bool {
    Url::parse(redirect_uri).is_ok_and(|url| !matches!(url.scheme(), "http" | "https"))
}

fn resolve_default_application_type(
    opts: &OAuthOptions,
    client: &Claims,
    source: &RegistrationSource,
) -> Option<&'static str> {
    if source.is_document() {
        return None;
    }
    let configured = opts.client_registration_default_application_type;
    let is_native = match configured {
        _ if *source == RegistrationSource::Managed => false,
        None | Some(DefaultApplicationType::Web) => false,
        Some(DefaultApplicationType::Native) => true,
        Some(DefaultApplicationType::Infer) => string_list(client.get("redirect_uris"))
            .unwrap_or_default()
            .iter()
            .any(|uri| is_non_http_redirect_uri(uri) || is_exact_loopback_http_redirect_uri(uri)),
    };
    Some(if is_native { "native" } else { "web" })
}

fn assert_registration_resources_allowed(opts: &OAuthOptions, requested: &[String]) -> Result<()> {
    let is_allowed = |resource: &String| {
        [
            &opts.client_registration_default_resources,
            &opts.client_registration_allowed_resources,
        ]
        .into_iter()
        .flatten()
        .any(|resources| resources.contains(resource))
    };
    match requested.iter().find(|resource| !is_allowed(resource)) {
        None => Ok(()),
        Some(identifier) => Err(bad_request(
            "invalid_target",
            format!("requested resource {identifier} is not allowed for client registration"),
        )),
    }
}

/// The resources a new client is linked to.
async fn resolve_registration_resources(
    ctx: &SharedContext,
    provider: &Provider,
    requested: &[String],
) -> Result<Vec<String>> {
    let default = provider.client_registration_default_resources.as_deref();
    let resources = unique(default.unwrap_or_default().iter().chain(requested));
    for identifier in &resources {
        let refuse = |reason: &str| {
            Err(bad_request(
                "invalid_target",
                format!("requested resource {identifier} {reason}"),
            ))
        };
        match get_resource(&ctx.context, provider, identifier).await? {
            None => return refuse("does not exist"),
            Some(resource) if resource.disabled == Some(true) => return refuse("is disabled"),
            Some(_) => {}
        }
    }
    Ok(resources)
}

fn has_credentials(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some_and(|password| !password.is_empty())
}

fn validate_client_redirect_uri(
    redirect_uri: &str,
    is_native: bool,
    opts: &OAuthOptions,
) -> Result<()> {
    let refuse = |reason: &str| Err(invalid_redirect_uri(format!("{reason}: {redirect_uri}")));
    let Ok(url) = Url::parse(redirect_uri) else {
        return refuse("redirect URI must be an absolute URI");
    };
    if redirect_uri.contains('#') || has_credentials(&url) {
        return refuse("redirect URI must not include credentials or a fragment");
    }
    let hostname = url.host_str().unwrap_or_default();
    let without_dots = hostname.trim_end_matches('.');
    if without_dots != hostname && without_dots.eq_ignore_ascii_case("localhost") {
        return refuse("redirect URI localhost must not include trailing dots");
    }
    let is_loopback = is_loopback_ip(hostname) || hostname == "localhost";
    let allows_insecure = || is_insecure_redirect_uri_allowed(opts, &url);
    match (url.scheme(), is_native) {
        ("http", false) if allows_insecure() => Ok(()),
        ("https", false) if !is_loopback => Ok(()),
        (_, false) => refuse("web clients require https redirect URIs on non-loopback hosts"),
        ("https", true) if is_loopback => {
            refuse("native clients must not use https loopback redirect URIs")
        }
        ("https", true) => Ok(()),
        ("http", true) => {
            let is_allowed = is_exact_loopback_http_redirect_uri(redirect_uri)
                || (!is_loopback_host(&url_host(&url)) && allows_insecure());
            if is_allowed {
                return Ok(());
            }
            refuse(
                "native clients may use http only on the exact loopback hosts localhost, 127.0.0.1, or [::1]",
            )
        }
        (_, true) if is_native_private_use_redirect_uri(&url) => Ok(()),
        (_, true) => refuse(
            "native private-use redirect URI schemes must not use a reserved scheme; they must be an authority-free reverse-domain URI or a custom-scheme URI with a host and a path",
        ),
    }
}

/// Registers a client.
pub(crate) async fn register_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    if !provider.allow_dynamic_client_registration {
        return Err(oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "Client registration is disabled",
        ));
    }
    let mut metadata = body_fields(ctx);
    let session = current_session(ctx).await;
    let token = match session {
        Some(_) => None,
        None => authorize_initial_access_token(ctx, provider, &metadata).await?,
    };
    let is_authenticated = session.is_some() || token.is_some();
    if !is_authenticated && !provider.allow_unauthenticated_client_registration {
        let mut headers = challenge_headers("Bearer");
        apply_no_store_headers(&mut headers);
        let body = json!({
            "error_description": "Authentication required for client registration",
        });
        return Err(ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body))
            .with_headers(headers)
            .into());
    }
    if let Some(requested) = string_list(metadata.get("grant_types")).filter(|g| !g.is_empty()) {
        let grant_types = resolve_supported_grant_types(provider, &requested)?;
        let is_code = |grant: &String| grant == AUTHORIZATION_CODE;
        if requested.iter().any(is_code) && !grant_types.iter().any(is_code) {
            metadata.remove("response_types");
        }
        if !is_authenticated && grant_types.iter().any(|grant| grant == CLIENT_CREDENTIALS) {
            return Err(invalid_metadata(
                "client_credentials grant requires authenticated registration",
            ));
        }
        metadata.insert("grant_types".into(), grant_types.into());
    }
    let requested_resources = string_list(metadata.get("resources"))
        .unwrap_or_default()
        .into_iter()
        .filter(|resource| !resource.is_empty())
        .collect();
    let mut reference_id = token.and_then(|token| token.reference_id);
    if let Some(session) = &session {
        assert_client_privileges(ctx, provider, ClientAction::Create, None).await?;
        reference_id = get_client_reference(provider, session).await?;
    }
    let registration = ClientRegistration {
        metadata,
        user_id: session
            .filter(|_| reference_id.is_none())
            .map(|session| session.session.user_id),
        reference_id,
        requested_resources,
        ..ClientRegistration::new(RegistrationSource::Dynamic)
    };
    let result = persist_client_registration(ctx, provider, registration).await?;
    ctx.set_status(StatusCode::CREATED);
    Ok(registration_response(&result, provider).into())
}

/// Whether a redirect URI has a host to derive subject identifiers from. Every
/// app can use a custom scheme, so its host proves nothing.
fn has_sector(uri: &str) -> bool {
    Url::parse(uri)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && !url_host(&url).is_empty())
}

fn check_subject_type(client: &Claims, opts: &OAuthOptions) -> Result<()> {
    match client.get("subject_type") {
        None | Some(Value::Null) => return Ok(()),
        Some(kind) if kind == "public" => return Ok(()),
        Some(kind) if kind == "pairwise" => {}
        Some(_) => {
            return Err(invalid_metadata(
                "subject_type must be \"public\" or \"pairwise\"",
            ));
        }
    }
    if get_pairwise_secret(opts).is_none() {
        return Err(invalid_metadata(
            "pairwise subject_type requires server pairwiseSecret configuration",
        ));
    }
    let redirect_uris = string_list(client.get("redirect_uris")).unwrap_or_default();
    if !redirect_uris.iter().all(|uri| has_sector(uri)) {
        return Err(invalid_metadata(
            "pairwise clients can only use http and https redirect URIs, whose host is the sector of their subject identifiers",
        ));
    }
    let hosts: HashSet<_> = redirect_uris
        .iter()
        .filter_map(|uri| Url::parse(uri).ok())
        .map(|url| url_host(&url))
        .collect();
    if hosts.len() > 1 {
        return Err(invalid_metadata(
            "pairwise clients with redirect_uris on different hosts require a sector_identifier_uri, which is not yet supported. All redirect_uris must share the same host.",
        ));
    }
    Ok(())
}

async fn check_jwks_uri(
    ctx: Option<&SharedContext>,
    provider: &Provider,
    client: &Claims,
    jwks_uri: &str,
    source: &RegistrationSource,
) -> Result<()> {
    let uri = Url::parse(jwks_uri).map_err(|_| invalid_metadata("jwks_uri must be a valid URL"))?;
    let reason = if uri.scheme() != "https" {
        Some("jwks_uri must use HTTPS")
    } else if has_credentials(&uri) {
        Some("jwks_uri must not contain credentials")
    } else if jwks_uri.contains('#') {
        Some("jwks_uri must not include a fragment component")
    } else if is_private_hostname(uri.host_str().unwrap_or_default()) {
        Some("jwks_uri must not point to a private or reserved address")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(invalid_metadata(reason));
    }
    let Some(ctx) = ctx else { return Ok(()) };
    if ctx.context.is_trusted_origin(uri.as_str(), false) {
        return Ok(());
    }
    if let RegistrationSource::ClientMetadataDocument {
        client_discovery_id,
    } = source
        && let Some(client_id) = text(client, "client_id")
    {
        if Url::parse(client_id).is_ok_and(|id| id.origin() == uri.origin()) {
            return Ok(());
        }
        let discoveries = get_client_discoveries(provider);
        let discovery = discoveries
            .iter()
            .find(|discovery| discovery.id() == client_discovery_id)
            .map(AsRef::as_ref);
        if is_cross_origin_jwks_uri_allowed_by_discovery(ctx, discovery, client_id, jwks_uri).await
        {
            return Ok(());
        }
    }
    Err(invalid_metadata(
        "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin",
    ))
}

fn check_backchannel_logout_uri(uri: &str, opts: &OAuthOptions) -> Result<()> {
    if opts.disable_jwt_plugin {
        return Err(invalid_metadata(
            "backchannel_logout_uri requires the jwt plugin (disableJwtPlugin must be false)",
        ));
    }
    let url = Url::parse(uri)
        .map_err(|_| invalid_metadata("backchannel_logout_uri must be an absolute URL"))?;
    let reason = if uri.contains('#') {
        "backchannel_logout_uri must not include a fragment component"
    } else if url.scheme() != "https" {
        "backchannel_logout_uri must use https"
    } else if has_credentials(&url) {
        "backchannel_logout_uri must not contain credentials"
    } else if is_private_hostname(url.host_str().unwrap_or_default()) {
        "backchannel_logout_uri must not point to a private or reserved address"
    } else {
        return Ok(());
    };
    Err(invalid_metadata(reason))
}

/// Checks the metadata of a client.
///
/// Without `ctx` the origin of `jwks_uri` is not checked.
///
/// # Errors
///
/// Fails with an RFC 7591 error for metadata this server refuses.
pub async fn check_oauth_client(
    ctx: Option<&SharedContext>,
    provider: &Provider,
    client: &Claims,
    source: &RegistrationSource,
) -> Result<()> {
    let application_type = resolve_default_application_type(provider, client, source);
    let client = apply_registration_defaults(client, application_type)?;
    let get = |name: &str| client.get(name).filter(|value| !value.is_null());
    let list = |name: &str| string_list(get(name));

    let method = get("token_endpoint_auth_method").and_then(Value::as_str);
    let method = method.unwrap_or("client_secret_basic");
    if !get_supported_auth_methods(provider, true)
        .iter()
        .any(|supported| supported == method)
    {
        return Err(invalid_metadata(format!(
            "unsupported token_endpoint_auth_method {method}"
        )));
    }
    if get("dpop_bound_access_tokens").is_some_and(|value| !value.is_boolean()) {
        return Err(invalid_metadata(
            "dpop_bound_access_tokens must be a boolean",
        ));
    }
    let is_native = match get("application_type") {
        None => source.is_document(),
        Some(kind) if kind == "web" => false,
        Some(kind) if kind == "native" => true,
        Some(_) => return Err(invalid_metadata("application_type must be web or native")),
    };
    let grant_types = list("grant_types").unwrap_or_default();
    let uses_code = grant_types.iter().any(|grant| grant == AUTHORIZATION_CODE);
    let redirect_uris = list("redirect_uris").unwrap_or_default();
    if uses_code && redirect_uris.is_empty() {
        return Err(invalid_redirect_uri(
            "Redirect URIs are required for authorization_code and implicit grant types",
        ));
    }
    for uri in &redirect_uris {
        validate_client_redirect_uri(uri, is_native, provider)?;
    }
    for uri in list("post_logout_redirect_uris").unwrap_or_default() {
        if !Url::parse(&uri).is_ok_and(|url| !has_credentials(&url)) {
            return Err(invalid_redirect_uri(format!(
                "post-logout redirect URI must be an absolute URI without credentials: {uri}"
            )));
        }
        if !is_redirect_uri_transport_allowed(provider, &uri, false) {
            return Err(invalid_redirect_uri(format!(
                "{INSECURE_REDIRECT_URI_MESSAGE}: {uri}"
            )));
        }
    }
    if source.is_document() {
        resolve_supported_grant_types(provider, &grant_types)?;
    } else {
        let supported = get_supported_grant_types(provider);
        if let Some(grant) = grant_types.iter().find(|grant| !supported.contains(grant)) {
            return Err(invalid_metadata(format!("unsupported grant_type {grant}")));
        }
    }
    let has_code_response = has(list("response_types").as_ref(), "code");
    if uses_code && !has_code_response {
        return Err(invalid_metadata(
            "When 'authorization_code' grant type is used, 'code' response type must be included",
        ));
    }
    if !uses_code && has_code_response {
        return Err(invalid_metadata(
            "When 'code' response type is used, 'authorization_code' grant type must be included",
        ));
    }
    check_subject_type(&client, provider)?;

    let is_managed = *source == RegistrationSource::Managed;
    let allowed_scopes = if is_managed {
        provider.scopes.clone()
    } else {
        Some(resolve_registration_scopes(provider))
    };
    if let Some(allowed) = allowed_scopes
        && let Some(scope) = split_scopes(text(&client, "scope").unwrap_or_default())
            .into_iter()
            .find(|scope| !scope.is_empty() && !allowed.contains(scope))
    {
        return Err(bad_request(
            "invalid_scope",
            format!("cannot request scope {scope}"),
        ));
    }
    if !is_managed && get("require_pkce") == Some(&Value::Bool(false)) {
        return Err(invalid_metadata("pkce is required for registered clients."));
    }

    let jwks = get("jwks");
    let jwks_uri = text(&client, "jwks_uri");
    if jwks.is_some() && jwks_uri.is_some() {
        return Err(invalid_metadata("jwks and jwks_uri are mutually exclusive"));
    }
    if let Some(jwks_uri) = jwks_uri {
        check_jwks_uri(ctx, provider, &client, jwks_uri, source).await?;
    }
    if let Some(jwks) = jwks {
        assert_valid_client_jwks(jwks)?;
    }
    if method == "private_key_jwt" && jwks.is_none() && jwks_uri.is_none() {
        return Err(invalid_metadata(
            "private_key_jwt requires either jwks or jwks_uri",
        ));
    }
    if let Some(uri) = get("backchannel_logout_uri") {
        check_backchannel_logout_uri(uri.as_str().unwrap_or_default(), provider)?;
    }
    Ok(())
}

/// A client to store.
pub struct ClientRegistration {
    /// The metadata by their RFC 7591 names.
    pub metadata: Claims,
    /// Where the metadata comes from.
    pub source: RegistrationSource,
    /// The user that owns the client.
    pub user_id: Option<String>,
    /// The reference that owns the client. It wins over the user.
    pub reference_id: Option<String>,
    /// The id. A random one is used when unset.
    pub client_id: Option<String>,
    /// The resources to link the client to.
    pub requested_resources: Vec<String>,
    /// The scopes the client may request for itself.
    pub client_credentials_scopes: Vec<String>,
    /// The stored client to refresh from its document.
    pub existing_client: Option<Client>,
    /// When the secret of a managed client expires.
    pub client_secret_expires_at: Option<DateTime<Utc>>,
}

impl ClientRegistration {
    fn new(source: RegistrationSource) -> Self {
        Self {
            metadata: Claims::new(),
            source,
            user_id: None,
            reference_id: None,
            client_id: None,
            requested_resources: Vec::new(),
            client_credentials_scopes: Vec::new(),
            existing_client: None,
            client_secret_expires_at: None,
        }
    }
}

/// A stored client.
#[derive(Clone)]
pub struct ClientRegistrationResult {
    /// The client.
    pub client: Client,
    /// The secret, which is not stored in this form.
    pub client_secret: Option<String>,
    /// The resources the client is linked to.
    pub resources: Vec<String>,
    /// Whether the client is new.
    pub created: bool,
}

impl fmt::Debug for ClientRegistrationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRegistrationResult")
            .field("client", &self.client)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("resources", &self.resources)
            .field("created", &self.created)
            .finish()
    }
}

/// Another request stored the same client or link first.
#[derive(Debug, thiserror::Error)]
#[error("client registration collided with another one: {cause}")]
struct RegistrationCollision {
    cause: Error,
    /// The resource of the link, or `None` when the client itself collided.
    resource_id: Option<String>,
}

fn as_collision(error: &Error) -> Option<&RegistrationCollision> {
    match error {
        Error::Other(source) => source.downcast_ref(),
        _ => None,
    }
}

/// Creates or refreshes the row of a client and links its resources.
async fn write_client(
    ctx: &SharedContext,
    client_id: &str,
    row: &DbRecord,
    registration: &ClientRegistration,
    resources: &[String],
) -> Result<(Client, bool)> {
    let adapter = current_adapter(&ctx.context.adapter);
    let to_collision = |error: Error, resource_id: Option<&String>| {
        if registration.source.is_document() && is_unique_violation(&error) {
            return Error::other(RegistrationCollision {
                cause: error,
                resource_id: resource_id.cloned(),
            });
        }
        error
    };
    let (client, created) = match (&registration.existing_client, &registration.source) {
        (
            Some(existing),
            RegistrationSource::ClientMetadataDocument {
                client_discovery_id,
            },
        ) => {
            let mut update = row.clone();
            // Only this server decides these.
            for name in [
                "clientCredentialsScopes",
                "disabled",
                "skipConsent",
                "enableEndSession",
            ] {
                update.shift_remove(name);
            }
            for (name, is_list) in DOCUMENT_FIELDS {
                if matches!(update.get(name), None | Some(DbValue::Null)) {
                    let cleared = if is_list {
                        DbValue::Array(Vec::new())
                    } else {
                        DbValue::Null
                    };
                    update.insert(name.to_owned(), cleared);
                }
            }
            update.insert("createdAt".into(), existing.created_at.into());
            let filter = [
                Where::eq("clientId", client_id),
                Where::eq("clientDiscoveryId", client_discovery_id.as_str()),
            ];
            let updated = adapter
                .update(UpdateArgs::new(CLIENT, filter, update))
                .await?
                .ok_or_else(|| bad_request("invalid_client", "client no longer exists"))?;
            (updated, false)
        }
        _ => {
            let created = adapter.create(CreateArgs::new(CLIENT, row.clone())).await;
            (created.map_err(|error| to_collision(error, None))?, true)
        }
    };
    if !resources.is_empty() {
        let filter = [
            Where::eq("clientId", client_id),
            Where::new("resourceId", Operator::In, resources.to_vec()),
        ];
        let links = adapter.find_many(find_all(LINK, filter)).await?;
        let linked: BTreeSet<_> = links
            .iter()
            .filter_map(|link| link.get("resourceId")?.as_str())
            .collect();
        for resource in resources {
            if !linked.contains(resource.as_str()) {
                let link = client_resource_row(client_id, resource);
                adapter
                    .create(CreateArgs::new(LINK, link))
                    .await
                    .map_err(|error| to_collision(error, Some(resource)))?;
            }
        }
    }
    Ok((from_record(client)?, created))
}

async fn persist_client_registration(
    ctx: &SharedContext,
    provider: &Provider,
    registration: ClientRegistration,
) -> Result<ClientRegistrationResult> {
    let source = &registration.source;
    let is_dynamic = *source == RegistrationSource::Dynamic;
    let mut metadata = registration.metadata.clone();
    if is_dynamic && text(&metadata, "scope").is_none() {
        let default = provider
            .client_registration_default_scopes
            .as_ref()
            .or(provider.scopes.as_ref());
        if let Some(scopes) = default {
            metadata.insert("scope".into(), scopes.join(" ").into());
        }
    }
    let application_type = resolve_default_application_type(provider, &metadata, source);
    let mut body = apply_registration_defaults(&metadata, application_type)?;
    let method = text(&body, "token_endpoint_auth_method").map(str::to_owned);
    let is_public = method.as_deref() == Some("none");
    check_oauth_client(Some(ctx), provider, &body, source).await?;

    let client_id = match (&registration.client_id, &provider.generate_client_id) {
        (Some(client_id), _) => client_id.clone(),
        (None, Some(generate)) => generate(),
        (None, None) => random_letters(),
    };
    let has_no_secret = is_public
        || method.as_deref() == Some("private_key_jwt")
        || is_extension_token_endpoint_auth_method(provider, method.as_deref());
    let client_secret = (!has_no_secret).then(|| generate_client_secret(provider));
    let stored_secret = match &client_secret {
        Some(secret) => Some(store_client_secret(ctx, provider, secret).await?),
        None => None,
    };
    let is_pkce_optional = is_dynamic
        && !is_public
        && provider.client_registration_require_pkce == Some(false)
        && body.get("require_pkce").is_none_or(Value::is_null);
    let iat = now_seconds();
    if *source != RegistrationSource::Managed {
        let scopes = resolve_registration_scopes(provider).join(" ");
        body.insert("scope".into(), scopes.into());
    }
    let has_secret = stored_secret.is_some();
    let expiration = provider
        .client_registration_client_secret_expiration
        .as_ref()
        .filter(|_| is_dynamic && has_secret);
    // Only an admin chooses the date of a client.
    let chosen_expiration = registration
        .client_secret_expires_at
        .filter(|_| *source == RegistrationSource::Managed && has_secret);

    for name in [
        "disabled",
        "client_id_issued_at",
        "client_secret",
        "client_secret_expires_at",
        "user_id",
        "reference_id",
        "client_discovery_id",
    ] {
        body.remove(name);
    }
    body.entry("redirect_uris").or_insert_with(|| json!([]));
    body.insert("client_id".into(), client_id.as_str().into());
    if let Some(secret) = stored_secret {
        body.insert("client_secret".into(), secret.into());
    }
    if is_pkce_optional {
        body.insert("require_pkce".into(), false.into());
    }
    if let Some(expiration) = expiration {
        let expires_at = expiration.resolve(iat)?;
        body.insert("client_secret_expires_at".into(), expires_at.into());
    } else if let Some(expires_at) = chosen_expiration {
        let expires_at = expires_at.timestamp();
        body.insert("client_secret_expires_at".into(), expires_at.into());
    }
    if let Some(reference_id) = &registration.reference_id {
        body.insert("reference_id".into(), reference_id.as_str().into());
    } else if let Some(user_id) = &registration.user_id {
        body.insert("user_id".into(), user_id.as_str().into());
    }
    let mut row = oauth_to_schema(&body)?;
    let scopes = match source {
        RegistrationSource::Managed => registration.client_credentials_scopes.clone(),
        _ => Vec::new(),
    };
    row.insert("clientCredentialsScopes".into(), scopes.into());
    let discovery_id = match source {
        RegistrationSource::ClientMetadataDocument {
            client_discovery_id,
        } => {
            if !row.contains_key("applicationType") {
                row.insert("applicationType".into(), DbValue::Null);
            }
            client_discovery_id.as_str().into()
        }
        _ => DbValue::Null,
    };
    row.insert("clientDiscoveryId".into(), discovery_id);
    row.insert("createdAt".into(), from_seconds(iat).into());
    row.insert("updatedAt".into(), from_seconds(iat).into());

    let requested: &[String] = if source.is_document() {
        &[]
    } else {
        &registration.requested_resources
    };
    if is_dynamic {
        assert_registration_resources_allowed(provider, requested)?;
    }
    let resources = resolve_registration_resources(ctx, provider, requested).await?;
    let (client, created) = run_with_transaction(&ctx.context.adapter, || {
        write_client(ctx, &client_id, &row, &registration, &resources)
    })
    .await?;
    Ok(ClientRegistrationResult {
        client,
        client_secret,
        resources,
        created,
    })
}

fn registration_response(result: &ClientRegistrationResult, opts: &OAuthOptions) -> Claims {
    let prefix = opts.prefix.client_secret.as_deref().unwrap_or_default();
    let client = Client {
        client_secret: result
            .client_secret
            .as_ref()
            .map(|secret| format!("{prefix}{secret}")),
        ..result.client.clone()
    };
    let mut response = schema_to_oauth(&client);
    if !result.resources.is_empty() {
        response.insert("resources".into(), result.resources.clone().into());
    }
    response
}

/// A client a discovery found, and the document that describes it.
#[derive(Debug, Clone)]
pub struct RegisterClientMetadataDocumentInput {
    /// The document.
    pub metadata: Claims,
    /// The id of the client.
    pub client_id: String,
    /// The id of the discovery.
    pub client_discovery_id: String,
    /// The stored client, if any.
    pub existing_client: Option<Client>,
}

/// Stores a client that publishes its metadata, or refreshes it.
///
/// When several requests discover a client at once, all but one refresh what
/// the first one stored.
///
/// # Errors
///
/// Fails when the document is refused or another source owns the client.
pub async fn register_client_metadata_document(
    ctx: &SharedContext,
    provider: &Provider,
    input: RegisterClientMetadataDocumentInput,
) -> Result<ClientRegistrationResult> {
    let discovery_id = input.client_discovery_id;
    let owns = |client: &Client| client.client_discovery_id.as_ref() == Some(&discovery_id);
    if input
        .existing_client
        .as_ref()
        .is_some_and(|client| !owns(client))
    {
        return Err(bad_request(
            "invalid_client",
            "client_id is already owned by a different registration source",
        ));
    }
    let mut metadata = input.metadata;
    if metadata.contains_key("backchannel_logout_uri")
        || metadata.contains_key("backchannel_logout_session_required")
    {
        return Err(invalid_metadata(
            "Client ID Metadata Documents cannot register a back-channel logout target",
        ));
    }
    match text(&metadata, "token_endpoint_auth_method") {
        Some("private_key_jwt" | "none") => {}
        None => {
            metadata.insert("token_endpoint_auth_method".into(), "none".into());
        }
        Some(_) => {
            return Err(invalid_metadata(
                "Client ID Metadata Document clients cannot use a shared secret",
            ));
        }
    }
    metadata.remove("client_secret");
    metadata.remove("client_secret_expires_at");
    let registration = |existing_client: Option<Client>| ClientRegistration {
        metadata: metadata.clone(),
        client_id: Some(input.client_id.clone()),
        existing_client,
        ..ClientRegistration::new(RegistrationSource::ClientMetadataDocument {
            client_discovery_id: discovery_id.clone(),
        })
    };
    let first = registration(input.existing_client);
    let error = match persist_client_registration(ctx, provider, first).await {
        Ok(result) => return Ok(result),
        Err(error) => error,
    };
    let Some(collision) = as_collision(&error) else {
        return Err(error);
    };
    let adapter = &ctx.context.adapter;
    let of_client = Where::eq("clientId", input.client_id.as_str());
    let current: Option<Client> = adapter
        .find_one(FindOneArgs::new(CLIENT, [of_client.clone()]))
        .await?
        .map(from_record)
        .transpose()?;
    let Some(current) = current.filter(owns) else {
        return Err(collision.cause.clone());
    };
    if let Some(resource_id) = &collision.resource_id {
        let filter = [of_client, Where::eq("resourceId", resource_id.as_str())];
        if adapter
            .find_one(FindOneArgs::new(LINK, filter))
            .await?
            .is_none()
        {
            return Err(collision.cause.clone());
        }
    }
    persist_client_registration(ctx, provider, registration(Some(current)))
        .await
        .map_err(|error| match as_collision(&error) {
            Some(collision) => collision.cause.clone(),
            None => error,
        })
}

/// Creates a client for the signed-in user. An admin can also set its
/// resources and the scopes it may request for itself.
pub(crate) async fn create_oauth_client_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
    is_admin: bool,
) -> Result<Value> {
    let session = assert_client_privileges(ctx, provider, ClientAction::Create, None).await?;
    let reference_id = get_client_reference(provider, &session).await?;
    let mut metadata = body_fields(ctx);
    let scopes = string_list(metadata.remove("client_credentials_scopes").as_ref());
    let scopes = scopes
        .filter(|_| is_admin)
        .map(|scopes| normalize_client_credentials_scopes(&scopes))
        .unwrap_or_default();
    validate_client_credentials_scopes(
        &scopes,
        &resolve_registration_grant_types(&metadata)?,
        text(&metadata, "token_endpoint_auth_method"),
        provider,
    )?;
    if !scopes.is_empty() {
        let action = ClientAction::ConfigureClientCredentialsScopes;
        assert_client_privileges(ctx, provider, action, None).await?;
    }
    let requested_resources = string_list(metadata.get("resources"))
        .filter(|_| is_admin)
        .unwrap_or_default();
    for resource in unique(&requested_resources) {
        assert_resource_privileges(ctx, provider, ResourceAction::Link, Some(&resource)).await?;
    }
    let client_secret_expires_at = match metadata.get("client_secret_expires_at") {
        Some(value) if is_admin => parse_secret_expiration(value)?,
        _ => None,
    };
    let registration = ClientRegistration {
        metadata,
        client_secret_expires_at,
        user_id: reference_id.is_none().then_some(session.session.user_id),
        reference_id,
        requested_resources,
        client_credentials_scopes: scopes,
        ..ClientRegistration::new(RegistrationSource::Managed)
    };
    if registration.user_id.is_none() && registration.reference_id.is_none() {
        return Err(unauthorized());
    }
    let result = persist_client_registration(ctx, provider, registration).await?;
    let mut response = registration_response(&result, provider);
    if is_admin {
        let scopes = result.client.client_credentials_scopes.unwrap_or_default();
        response.insert("client_credentials_scopes".into(), scopes.into());
    }
    ctx.set_status(StatusCode::CREATED);
    Ok(response.into())
}

/// Reads when a client secret expires, in seconds. A `0` means never.
pub(crate) fn parse_secret_expiration(value: &Value) -> Result<Option<DateTime<Utc>>> {
    let invalid = || invalid_metadata("client_secret_expires_at must be a time in seconds");
    let seconds = match value {
        Value::Null => return Ok(None),
        Value::String(seconds) => seconds.trim().parse().ok(),
        value => value.as_i64(),
    };
    match seconds
        .filter(|seconds| *seconds >= 0)
        .ok_or_else(invalid)?
    {
        0 => Ok(None),
        seconds => DateTime::from_timestamp(seconds, 0)
            .map(Some)
            .ok_or_else(invalid),
    }
}

/// Turns RFC 7591 metadata into the fields of a stored client. Omitted
/// members are omitted from the result.
///
/// # Errors
///
/// Fails when a date is out of range.
pub fn oauth_to_schema(input: &Claims) -> Result<DbRecord> {
    let mut row: DbRecord = FIELDS
        .iter()
        .filter_map(|(wire, stored)| {
            let value = input.get(*wire)?;
            Some(((*stored).to_owned(), value.clone().into()))
        })
        .collect();
    if let Some(scope) = input.get("scope").and_then(Value::as_str) {
        let scopes: Vec<_> = scope.split(' ').map(str::to_owned).collect();
        row.insert("scopes".into(), scopes.into());
    }
    for (wire, stored) in [
        ("client_id_issued_at", "createdAt"),
        ("client_secret_expires_at", "expiresAt"),
    ] {
        let seconds = match input.get(wire) {
            Some(Value::String(seconds)) => seconds.parse().ok(),
            value => value.and_then(Value::as_i64),
        };
        if let Some(seconds) = seconds.filter(|seconds| *seconds != 0) {
            let date = DateTime::from_timestamp(seconds, 0)
                .ok_or_else(|| invalid_metadata(format!("{wire} is out of range")))?;
            row.insert(stored.to_owned(), date.into());
        }
    }
    if let Some(jwks) = input.get("jwks").filter(|jwks| !jwks.is_null()) {
        row.insert("jwks".into(), jwks.to_string().into());
    }
    if let Some(Value::Object(metadata)) = input.get("metadata") {
        let metadata = strip_reserved_client_metadata(metadata.clone());
        if !metadata.is_empty() {
            row.insert("metadata".into(), Value::Object(metadata).into());
        }
    }
    Ok(row)
}

/// Turns a stored client into RFC 7591 metadata. Its custom metadata become
/// members.
pub fn schema_to_oauth(client: &Client) -> Claims {
    let mut output = strip_reserved_client_metadata(client.parsed_metadata().unwrap_or_default());
    let stored = match serde_json::to_value(client) {
        Ok(Value::Object(stored)) => stored,
        _ => Claims::new(),
    };
    for (wire, name) in FIELDS {
        if let Some(value) = stored.get(name).filter(|value| !value.is_null()) {
            output.insert(wire.to_owned(), value.clone());
        }
    }
    output.remove("client_discovery_id");
    let mut set = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            output.insert(name.to_owned(), value);
        }
    };
    let seconds = |date: chrono::DateTime<chrono::Utc>| date.timestamp();
    set(
        "client_secret_expires_at",
        client
            .client_secret
            .as_ref()
            .filter(|secret| !secret.is_empty())
            .map(|_| client.expires_at.map_or(0, seconds).into()),
    );
    set(
        "scope",
        client.scopes.as_ref().map(|scopes| scopes.join(" ").into()),
    );
    set(
        "client_id_issued_at",
        client.created_at.map(|date| seconds(date).into()),
    );
    set(
        "jwks",
        client
            .jwks
            .as_deref()
            .and_then(|jwks| serde_json::from_str(jwks).ok()),
    );
    if client.redirect_uris.is_none() {
        set("redirect_uris", Some(json!([])));
    }
    output
}
