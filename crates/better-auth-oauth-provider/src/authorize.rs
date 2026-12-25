//! The authorization endpoint.

use better_auth::api::{DispatchInput, dispatch_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{AuthContext, EndpointResponse, SessionWithUser};
use better_auth_crypto::{Alphabet, generate_random_string, make_signature};
use better_auth_utils::fetch_metadata::is_browser_fetch_request;
use better_auth_utils::host::is_loopback_ip;
use better_auth_utils::redirect_uri::INSECURE_REDIRECT_URI_MESSAGE;
use better_auth_utils::url::append_query_params;
use chrono::{DateTime, Duration, Utc};
use http::header::{ACCEPT, LOCATION, SET_COOKIE};
use http::{HeaderValue, Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};
use url::Url;

use crate::authentication_context::LEVEL_0_ACR;
use crate::claims_request::{
    can_satisfy_essential_acr_request, get_requested_user_info_claims, is_valid_oidc_claims_request,
};
use crate::error::{error_field, oauth_error};
use crate::oauth_endpoint::{
    FieldErrorCode, FieldErrorCodes, OAuthEndpointError, map_issues_to_oauth_error,
};
use crate::resources::resolve_resource_policy;
use crate::signed_query::{
    POST_LOGIN_CLEARED_PARAM, SIGNED_QUERY_ISSUED_AT_PARAM, canonicalize_oauth_query_params,
    set_signed_oauth_query_parameter_names,
};
use crate::standard_claims::get_supported_claims;
use crate::state::{OAuthProviderState, set_oauth_provider_state};
use crate::types::oauth::AUTHORIZATION_CODE;
use crate::types::zod::{authorization_query_schema, redirect_uri_syntax_schema};
use crate::types::{
    Client, InteractionInput, OAuthOptions, Provider, RedirectUriInput, RequestUriInput,
    SharedContext, SignupRedirect, StoreTokenType, VerificationValue,
};
use crate::utils::jwks::find_jwt_plugin;
use crate::utils::params::SearchParams;
use crate::utils::{
    client_allows_grant, current_session, find_consent, form_params, from_seconds, get_client,
    get_consent_reference_id, header, is_pkce_required, is_redirect_uri_transport_allowed,
    now_seconds, parse_prompt, split_scopes, store_token, to_resource_list,
};

/// The parameters of an authorization request in the order they were sent.
pub(crate) type AuthorizationQuery = IndexMap<String, Value>;

/// Where in the flow the endpoint is entered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AuthorizeSettings {
    /// A client started the request, instead of a page resuming it.
    pub is_authorize: bool,
    /// The session already finished the page after login.
    pub post_login: bool,
    /// The page after login resumes the request.
    pub is_post_login_continuation: bool,
}

tokio::task_local! {
    /// The settings of a resumed request.
    static RESUMED: AuthorizeSettings;
}

pub(crate) fn text_param<'a>(query: &'a AuthorizationQuery, name: &str) -> Option<&'a str> {
    query.get(name).and_then(Value::as_str)
}

fn to_params(values: &[(&str, Option<&str>)]) -> SearchParams {
    values
        .iter()
        .filter_map(|(name, value)| Some((*name, (*value)?)))
        .collect()
}

/// The response mode of errors, as far as the request tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseMode {
    Query,
    Fragment,
}

fn derive_response_mode(query: &AuthorizationQuery) -> ResponseMode {
    let is_token_type = |response_type: &str| {
        response_type
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| matches!(word, "token" | "id_token"))
    };
    match text_param(query, "response_mode") {
        Some("fragment") => ResponseMode::Fragment,
        Some("query") => ResponseMode::Query,
        _ if text_param(query, "response_type").is_some_and(is_token_type) => {
            ResponseMode::Fragment
        }
        _ => ResponseMode::Query,
    }
}

/// Adds an OAuth error to a URL.
pub(crate) fn format_error_url(
    url: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    issuer: Option<&str>,
    mode: ResponseMode,
) -> Result<String> {
    let params = to_params(&[
        ("error", Some(error)),
        ("error_description", Some(description)),
        ("state", state.filter(|state| !state.is_empty())),
        ("iss", issuer.filter(|issuer| !issuer.is_empty())),
    ]);
    if mode == ResponseMode::Fragment {
        return Ok(format!("{url}#{params}"));
    }
    append_query_params(url, params.iter()).map_err(Error::other)
}

/// Redirects a browser, and tells scripts where to go.
pub(crate) fn handle_redirect(ctx: &AuthEndpointContext, url: &str) -> Result<Value> {
    let request_headers = ctx.request.as_ref().map(|request| request.headers());
    let accepts_json =
        header(&ctx.headers, "accept").is_some_and(|accept| accept.contains("application/json"));
    if is_browser_fetch_request(request_headers) || accepts_json {
        return Ok(json!({ "redirect": true, "url": url }));
    }
    let location = HeaderValue::try_from(url).map_err(Error::other)?;
    ctx.set_header(LOCATION, location.clone());
    Err(ApiError::from_status(StatusCode::FOUND, None)
        .with_headers([(LOCATION, location)].into_iter().collect())
        .into())
}

/// The issuer without a query, fragment, or trailing slash.
pub(crate) fn validate_issuer_url(issuer: &str) -> String {
    let Ok(mut url) = Url::parse(issuer) else {
        return issuer.to_owned();
    };
    url.set_query(None);
    url.set_fragment(None);
    let url = url.to_string();
    url.strip_suffix('/').unwrap_or(&url).to_owned()
}

fn get_configured_issuer(ctx: &AuthContext, provider: &Provider) -> String {
    let issuer = match provider.disable_jwt_plugin {
        true => None,
        false => find_jwt_plugin(ctx).and_then(|plugin| plugin.issuer.clone()),
    };
    issuer.unwrap_or_else(|| ctx.base_url.clone())
}

/// The issuer identifier of this server.
pub fn get_issuer(ctx: &AuthContext, provider: &Provider) -> String {
    validate_issuer_url(&get_configured_issuer(ctx, provider))
}

/// The issuers of tokens this server signed.
pub(crate) fn get_accepted_issuers(ctx: &AuthContext, provider: &Provider) -> Vec<String> {
    let configured = get_configured_issuer(ctx, provider);
    let issuer = validate_issuer_url(&configured);
    if configured == issuer {
        vec![issuer]
    } else {
        vec![issuer, configured]
    }
}

/// The error page of this server for an error that must not reach a client.
pub(crate) fn get_error_url(ctx: &AuthContext, error: &str, description: &str) -> Result<String> {
    let page = match ctx.options.on_api_error.error_url.as_deref() {
        Some(page) if !page.is_empty() => page.to_owned(),
        _ => format!("{}/error", ctx.base_url),
    };
    format_error_url(&page, error, description, None, None, ResponseMode::Query)
}

/// Removes the port of a loopback redirect URI, which RFC 8252 lets native
/// apps choose. The rest of the text stays as it is.
fn strip_loopback_redirect_port(uri: &str) -> Option<String> {
    let url = Url::parse(uri).ok()?;
    let host = url.host_str()?;
    if url.scheme() != "http" || !(is_loopback_ip(host) || host == "localhost") {
        return None;
    }
    let start = uri.find("://")? + 3;
    let end = uri[start..]
        .find(['/', '?', '#'])
        .map_or(uri.len(), |offset| start + offset);
    let authority = &uri[start..end];
    let port_start = if authority.starts_with('[') {
        let closing = authority.find(']')?;
        if authority.as_bytes().get(closing + 1) != Some(&b':') {
            return Some(uri.to_owned());
        }
        closing + 1
    } else {
        match authority.rfind(':') {
            Some(start) => start,
            None => return Some(uri.to_owned()),
        }
    };
    authority[port_start + 1..]
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| format!("{}{}", &uri[..start + port_start], &uri[end..]))
}

fn is_registered_redirect_uri(registered: &[String], requested: &str, is_web_client: bool) -> bool {
    let Ok(url) = Url::parse(requested) else {
        return false;
    };
    let has_userinfo = !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty());
    if requested.contains('#') || has_userinfo {
        return false;
    }
    let without_port = match is_web_client {
        true => None,
        false => strip_loopback_redirect_port(requested),
    };
    registered.iter().any(|uri| {
        uri == requested
            || (without_port.is_some() && strip_loopback_redirect_port(uri) == without_port)
    })
}

fn is_safe_custom_redirect_uri(uri: &str) -> bool {
    redirect_uri_syntax_schema().accepts(&uri.into())
        && Url::parse(uri)
            .is_ok_and(|url| url.username().is_empty() && url.password().is_none_or(str::is_empty))
}

/// Whether a client may be redirected to a URI whose transport is allowed.
async fn is_redirect_uri_valid(opts: &OAuthOptions, client: &Client, redirect_uri: &str) -> bool {
    let registered = client.redirect_uris.clone().unwrap_or_default();
    let is_web_client = client.application_type.as_deref() == Some("web");
    let is_registered = is_registered_redirect_uri(&registered, redirect_uri, is_web_client);
    let Some(validate) = &opts.validate_redirect_uri else {
        return is_registered;
    };
    if !is_safe_custom_redirect_uri(redirect_uri) {
        return false;
    }
    let input = RedirectUriInput {
        redirect_uri: redirect_uri.to_owned(),
        registered_uris: registered,
        default_result: is_registered,
    };
    validate(input).await.unwrap_or(false)
}

fn is_transport_allowed(opts: &OAuthOptions, client: &Client, redirect_uri: &str) -> bool {
    let is_web_client = client.application_type.as_deref() == Some("web");
    is_redirect_uri_transport_allowed(opts, redirect_uri, is_web_client)
}

/// The redirect URI of a request that failed, if errors may be sent there.
pub(crate) async fn resolve_trusted_redirect_uri(
    ctx: &SharedContext,
    provider: &Provider,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
) -> Option<String> {
    let client_id = client_id.filter(|id| !id.is_empty())?;
    let redirect_uri = redirect_uri.filter(|uri| !uri.is_empty())?;
    let client = get_client(ctx, provider, client_id).await.ok().flatten()?;
    if client.is_disabled() || !is_transport_allowed(provider, &client, redirect_uri) {
        return None;
    }
    is_redirect_uri_valid(provider, &client, redirect_uri)
        .await
        .then(|| redirect_uri.to_owned())
}

/// Sends an error to the client, or to the error page of this server when the
/// redirect URI cannot be trusted.
async fn redirect_on_error(
    ctx: &SharedContext,
    provider: &Provider,
    query: &AuthorizationQuery,
    error: OAuthEndpointError,
) -> Result<Value> {
    let trusted = resolve_trusted_redirect_uri(
        ctx,
        provider,
        text_param(query, "client_id"),
        text_param(query, "redirect_uri"),
    )
    .await;
    let url = match trusted {
        Some(redirect_uri) => format_error_url(
            &redirect_uri,
            &error.error,
            &error.error_description,
            text_param(query, "state"),
            Some(&get_issuer(&ctx.context, provider)),
            derive_response_mode(query),
        )?,
        None => get_error_url(&ctx.context, &error.error, &error.error_description)?,
    };
    handle_redirect(ctx, &url)
}

fn error(error: &str, description: impl Into<String>) -> OAuthEndpointError {
    OAuthEndpointError {
        error: error.to_owned(),
        error_description: description.into(),
    }
}

/// Resolves `request_uri` and checks the parameters.
///
/// The error comes with the parameters that decide where it is sent.
async fn resolve_query(
    ctx: &SharedContext,
    provider: &Provider,
    query: AuthorizationQuery,
) -> Result<Result<AuthorizationQuery, (AuthorizationQuery, OAuthEndpointError)>> {
    const ERROR_CODES: FieldErrorCodes = &[
        (
            "response_type",
            FieldErrorCode::By {
                missing: None,
                invalid: Some("unsupported_response_type"),
            },
        ),
        (
            "resource",
            FieldErrorCode::By {
                missing: None,
                invalid: Some("invalid_target"),
            },
        ),
    ];
    let mut query = query;
    let has_request = text_param(&query, "request").is_some();
    let request_uri = text_param(&query, "request_uri").map(str::to_owned);
    if has_request {
        let error = match request_uri {
            Some(_) => error(
                "invalid_request",
                "request and request_uri cannot be used together",
            ),
            None => error("request_not_supported", "request object not supported"),
        };
        return Ok(Err((query, error)));
    }
    if let Some(request_uri) = request_uri {
        let client_id = text_param(&query, "client_id").filter(|id| !id.is_empty());
        let Some(client_id) = client_id.map(str::to_owned) else {
            let error = error("invalid_request", "client_id is required");
            return Ok(Err((query, error)));
        };
        let Some(resolve) = &provider.request_uri_resolver else {
            let error = error("request_uri_not_supported", "request_uri not supported");
            return Ok(Err((query, error)));
        };
        let input = RequestUriInput {
            request_uri,
            client_id: client_id.clone(),
            ctx: ctx.clone(),
        };
        let Some(resolved) = resolve(input).await? else {
            let error = error("invalid_request_uri", "request_uri is invalid or expired");
            return Ok(Err((query, error)));
        };
        query = resolved
            .into_iter()
            .map(|(name, value)| (name, value.into()))
            .collect();
        query.insert("client_id".into(), client_id.into());
    }
    let input = Value::Object(query.clone().into_iter().collect());
    Ok(
        match authorization_query_schema().parse_object(Some(&input)) {
            Ok(mut parsed) => {
                for (name, value) in &mut query {
                    if let Some(parsed) = parsed.remove(name) {
                        *value = parsed;
                    }
                }
                Ok(query)
            }
            Err(issues) => {
                let error = map_issues_to_oauth_error(&issues, ERROR_CODES, "invalid_request");
                Err((query, error))
            }
        },
    )
}

/// A checked authorization request.
struct Request<'a> {
    ctx: &'a SharedContext,
    provider: &'a Provider,
    query: AuthorizationQuery,
}

impl Request<'_> {
    fn param(&self, name: &str) -> Option<&str> {
        text_param(&self.query, name).filter(|value| !value.is_empty())
    }

    fn redirect_uri(&self) -> &str {
        self.param("redirect_uri").unwrap_or_default()
    }

    /// Sends an error to the client.
    fn fail(&self, error: &str, description: &str) -> Result<Value> {
        let url = format_error_url(
            self.redirect_uri(),
            error,
            description,
            self.param("state"),
            Some(&get_issuer(&self.ctx.context, self.provider)),
            ResponseMode::Query,
        )?;
        handle_redirect(self.ctx, &url)
    }

    /// Shows an error on this server.
    fn show_error(&self, error: &str, description: &str) -> Result<Value> {
        handle_redirect(
            self.ctx,
            &get_error_url(&self.ctx.context, error, description)?,
        )
    }

    fn redirect_to_page(&self, page: &str, cleared_session: Option<&str>) -> Result<Value> {
        let query = sign_params(self.ctx, self.provider, &self.query, cleared_session);
        handle_redirect(self.ctx, &format!("{page}?{query}"))
    }

    /// Asks for consent. The page after login does not run again for the
    /// session that gives it.
    fn redirect_to_consent(&self, session: &SessionWithUser) -> Result<Value> {
        let cleared_session = self
            .provider
            .post_login
            .is_some()
            .then_some(session.session.id.as_str());
        self.redirect_to_page(&self.provider.consent_page, cleared_session)
    }

    async fn redirect_with_code(
        &self,
        session: &SessionWithUser,
        reference_id: Option<String>,
        resource: Vec<String>,
    ) -> Result<Value> {
        let code = generate_random_string(32, Alphabet::Alphanumeric).map_err(Error::other)?;
        let iat = now_seconds();
        let exp = iat + self.provider.code_expires_in.unwrap_or(600);
        let value = VerificationValue {
            kind: AUTHORIZATION_CODE.into(),
            query: self.query.clone(),
            session_id: session.session.id.clone(),
            user_id: session.user.id.clone(),
            resource: Some(resource),
            reference_id,
            auth_time: Some(session.session.created_at.timestamp_millis() as f64),
        };
        let identifier =
            store_token(self.provider, &code, StoreTokenType::AuthorizationCode).await?;
        let stored = self
            .ctx
            .context
            .require_internal_adapter()?
            .create_verification_value(record! {
                "identifier" => identifier,
                "createdAt" => from_seconds(iat),
                "updatedAt" => from_seconds(iat),
                "expiresAt" => from_seconds(exp),
                "value" => serde_json::to_string(&value).map_err(Error::other)?,
            })
            .await?;
        if stored.is_none() {
            return self.fail("server_error", "unable to issue an authorization code");
        }
        let mut url = Url::parse(self.redirect_uri()).map_err(Error::other)?;
        let mut params = SearchParams::parse(url.query().unwrap_or_default());
        params.set("code", code);
        if let Some(state) = self.param("state") {
            params.set("state", state);
        }
        params.set("iss", get_issuer(&self.ctx.context, self.provider));
        url.set_query(Some(&params.to_string()));
        handle_redirect(self.ctx, url.as_str())
    }
}

/// Whether a session is young enough. A maximum age of zero always asks for a
/// new sign-in.
fn is_within_max_age(created_at: DateTime<Utc>, max_age: u64) -> bool {
    let max_age = i64::try_from(max_age)
        .ok()
        .and_then(Duration::try_seconds)
        .unwrap_or(Duration::MAX);
    !max_age.is_zero() && Utc::now() - created_at <= max_age
}

/// Serves an authorization request.
pub(crate) async fn authorize_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let settings = RESUMED
        .try_with(|settings| *settings)
        .unwrap_or(AuthorizeSettings {
            is_authorize: true,
            ..AuthorizeSettings::default()
        });
    if let Some(grants) = &provider.grant_types
        && !grants.iter().any(|grant| grant == AUTHORIZATION_CODE)
    {
        return Err(crate::error::status_error(StatusCode::NOT_FOUND));
    }
    let query = if ctx.method == Some(Method::POST) && settings.is_authorize {
        get_form_query(ctx)
    } else {
        ctx.query.clone()
    };
    let query = match resolve_query(ctx, provider, query).await? {
        Ok(query) => query,
        Err((query, error)) => return redirect_on_error(ctx, provider, &query, error).await,
    };
    set_oauth_provider_state(OAuthProviderState {
        query: Some(serialize_authorization_query(&query).to_string()),
        ..OAuthProviderState::default()
    })?;
    if text_param(&query, "response_type").is_none_or(str::is_empty) {
        let error = error("invalid_request", "response_type is required");
        return redirect_on_error(ctx, provider, &query, error).await;
    }
    let mut request = Request {
        ctx,
        provider,
        query,
    };
    let prompt = request.param("prompt").unwrap_or_default().to_owned();
    let prompts = parse_prompt(&prompt);
    let has_prompt = |prompt: &str| prompts.contains(&prompt);
    let select_account_page = provider
        .select_account
        .as_ref()
        .and_then(|options| options.page.as_deref())
        .filter(|page| !page.is_empty());
    if has_prompt("select_account") && select_account_page.is_none() {
        return request.show_error(
            "unsupported_prompt_select_account",
            "unsupported prompt type",
        );
    }

    let client_id = request.param("client_id").unwrap_or_default();
    let Some(client) = get_client(ctx, provider, client_id).await? else {
        return request.show_error("invalid_client", "client not found");
    };
    if client.is_disabled() {
        return request.show_error("client_disabled", "client is disabled");
    }
    if !client_allows_grant(&client, AUTHORIZATION_CODE) {
        return request.show_error(
            "unauthorized_client",
            "client is not authorized to use the authorization_code grant",
        );
    }
    let Some(redirect_uri) = request.param("redirect_uri") else {
        return request.show_error("invalid_redirect", "redirect_uri is required");
    };
    if !is_transport_allowed(provider, &client, redirect_uri) {
        return request.show_error("invalid_request", INSECURE_REDIRECT_URI_MESSAGE);
    }
    if !is_redirect_uri_valid(provider, &client, redirect_uri).await {
        return request.show_error("invalid_redirect", "invalid redirect uri");
    }

    let scopes = match text_param(&request.query, "scope") {
        Some(scope) => {
            let mut scopes = split_scopes(scope);
            scopes.retain(|scope| !scope.is_empty());
            let valid = client.scopes.as_ref().or(provider.scopes.as_ref());
            let invalid: Vec<_> = scopes
                .iter()
                .filter(|scope| !valid.is_some_and(|valid| valid.contains(scope)))
                .map(String::as_str)
                .collect();
            if !invalid.is_empty() {
                let description =
                    format!("The following scopes are invalid: {}", invalid.join(", "));
                return request.fail("invalid_scope", &description);
            }
            Some(scopes)
        }
        None => None,
    };
    let requests_openid = |scopes: &[String]| scopes.iter().any(|scope| scope == "openid");
    if provider.require_open_id && !scopes.as_deref().is_some_and(requests_openid) {
        return request.fail("invalid_scope", "the openid scope is required");
    }
    let scopes = match scopes {
        Some(scopes) => scopes,
        None => {
            let scopes = client.scopes.clone().or_else(|| provider.scopes.clone());
            let scopes = scopes.unwrap_or_default();
            let scope = scopes.join(" ");
            request.query.insert("scope".into(), scope.into());
            scopes
        }
    };

    let claims = request
        .query
        .get("claims")
        .filter(|claims| !claims.is_null());
    if requests_openid(&scopes) {
        if !is_valid_oidc_claims_request(claims) {
            return request.fail(
                "invalid_request",
                "claims must be a valid Claims request object",
            );
        }
        if !can_satisfy_essential_acr_request(claims, LEVEL_0_ACR) {
            return request.fail("access_denied", "essential acr requirement cannot be met");
        }
    } else if claims.is_some() {
        return request.fail(
            "invalid_request",
            "openid scope must be requested when using the claims parameter",
        );
    }
    let requested_claims =
        get_requested_user_info_claims(claims, Some(&get_supported_claims(provider)));

    let resources = to_resource_list(request.query.get("resource"));
    if resources.is_some() {
        let policy = resolve_resource_policy(
            &ctx.context,
            provider,
            resources.as_deref(),
            &client.client_id,
            &scopes,
        );
        if let Err(error) = policy.await {
            let Some(error) = error.as_api_error() else {
                return Err(error);
            };
            return request.fail(
                error_field(error, "error").unwrap_or("invalid_target"),
                error_field(error, "error_description").unwrap_or("requested resource invalid"),
            );
        }
    }
    let resources = resources.unwrap_or_default();

    let challenge = request.param("code_challenge");
    let challenge_method = request.param("code_challenge_method");
    let has_challenge = challenge.is_some() && challenge_method.is_some();
    if !has_challenge {
        if let Some(reason) = is_pkce_required(&client, &scopes, request.param("nonce")) {
            return request.fail("invalid_request", reason);
        }
        if challenge.is_some() || challenge_method.is_some() {
            return request.fail(
                "invalid_request",
                "code_challenge and code_challenge_method must both be provided",
            );
        }
    } else if challenge_method != Some("S256") {
        return request.fail(
            "invalid_request",
            "invalid code_challenge method, only S256 is supported",
        );
    }

    let is_silent = has_prompt("none");
    let session = current_session(ctx).await;
    let max_age = request.query.get("max_age").and_then(Value::as_u64);
    let is_fresh = session.as_ref().is_some_and(|session| {
        max_age.is_none_or(|max_age| is_within_max_age(session.session.created_at, max_age))
    });
    let signup_page = provider
        .signup
        .as_ref()
        .and_then(|signup| signup.page.as_deref())
        .unwrap_or(&provider.login_page);
    let session = match session {
        Some(session) if is_fresh && !has_prompt("login") && !has_prompt("create") => session,
        _ if is_silent => return request.fail("login_required", "authentication required"),
        _ if has_prompt("create") => return request.redirect_to_page(signup_page, None),
        _ => return request.redirect_to_page(&provider.login_page, None),
    };
    // The requirement is met, so a page that resumes the request must not
    // check it again.
    request.query.shift_remove("max_age");

    let interaction = |is_continuation| InteractionInput {
        headers: match &ctx.request {
            Some(request) => request.headers().clone(),
            None => ctx.headers.clone(),
        },
        user: session.user.clone(),
        session: session.session.clone(),
        scopes: scopes.clone(),
        is_continuation,
    };
    let select_account_page = select_account_page.unwrap_or(&provider.login_page);
    if settings.is_authorize {
        if has_prompt("select_account") {
            return request.redirect_to_page(select_account_page, None);
        }
        if let Some(options) = &provider.select_account
            && (options.should_redirect)(interaction(false)).await?
        {
            if is_silent {
                return request.fail(
                    "account_selection_required",
                    "End-User account selection is required",
                );
            }
            return request.redirect_to_page(select_account_page, None);
        }
    }
    let interaction_required =
        || request.fail("interaction_required", "End-User interaction is required");
    if let Some(should_redirect) = provider
        .signup
        .as_ref()
        .and_then(|signup| signup.should_redirect.as_ref())
    {
        let page = match should_redirect(interaction(false)).await? {
            SignupRedirect::No => None,
            SignupRedirect::Page(page) if page.is_empty() => None,
            SignupRedirect::Default => Some(signup_page.to_owned()),
            SignupRedirect::Page(page) => Some(page),
        };
        if let Some(page) = page {
            if is_silent {
                return interaction_required();
            }
            return request.redirect_to_page(&page, None);
        }
    }
    if let Some(post_login) = provider
        .post_login
        .as_ref()
        .filter(|_| !settings.post_login)
        && (post_login.should_redirect)(interaction(settings.is_post_login_continuation)).await?
    {
        if is_silent {
            return interaction_required();
        }
        if post_login.page.is_empty() {
            return Err(ApiError::from_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(json!({ "error_description": "postLogin should have been defined" })),
            )
            .into());
        }
        return request.redirect_to_page(&post_login.page, None);
    }
    if has_prompt("consent") {
        return request.redirect_to_consent(&session);
    }

    let reference_id = get_consent_reference_id(provider, &session, &scopes).await?;
    if client.skip_consent != Some(true) {
        let consent = find_consent(
            ctx,
            &client.client_id,
            &session.user.id,
            reference_id.as_deref(),
        )
        .await?;
        let is_consented = consent.is_some_and(|consent| {
            let covers = |granted: Option<&Vec<String>>, requested: &[String]| {
                requested
                    .iter()
                    .all(|value| granted.is_some_and(|granted| granted.contains(value)))
            };
            covers(Some(&consent.scopes), &scopes)
                && covers(
                    consent.requested_user_info_claims.as_ref(),
                    &requested_claims,
                )
                && covers(consent.resources.as_ref(), &resources)
        });
        if !is_consented {
            if is_silent {
                return request.fail("consent_required", "End-User consent is required");
            }
            return request.redirect_to_consent(&session);
        }
    }
    request
        .redirect_with_code(&session, reference_id, resources)
        .await
}

/// The parameters of a form request. The parsed form only has the last value of
/// a repeated name.
fn get_form_query(ctx: &AuthEndpointContext) -> AuthorizationQuery {
    if let Some(params) = form_params(ctx) {
        return params.to_query();
    }
    let body = ctx.body.as_object().cloned().unwrap_or_default();
    body.into_iter().collect()
}

pub(crate) fn serialize_authorization_query(query: &AuthorizationQuery) -> SearchParams {
    let mut params = SearchParams::default();
    let to_text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    for (name, value) in query {
        match value {
            Value::Null => {}
            Value::Array(values) => {
                for value in values {
                    params.append(name, to_text(value));
                }
            }
            value => params.set(name, to_text(value)),
        }
    }
    params
}

/// Signs the request so that a page can hand it back unchanged.
fn sign_params(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    query: &AuthorizationQuery,
    post_login_cleared_for_session: Option<&str>,
) -> SearchParams {
    let issued_at = Utc::now().timestamp_millis();
    let lifetime = opts
        .signed_query_expires_in
        .or(opts.code_expires_in)
        .unwrap_or(600);
    let exp = issued_at / 1000 + lifetime;
    let mut params = serialize_authorization_query(query);
    params.set("exp", exp.to_string());
    params.set(SIGNED_QUERY_ISSUED_AT_PARAM, issued_at.to_string());
    params.delete("sig");
    params.delete(POST_LOGIN_CLEARED_PARAM);
    if let Some(session_id) = post_login_cleared_for_session {
        params.set(POST_LOGIN_CLEARED_PARAM, session_id);
    }
    set_signed_oauth_query_parameter_names(&mut params);
    let signature = make_signature(
        &canonicalize_oauth_query_params(&params).to_string(),
        ctx.context.secret.0.as_bytes(),
    );
    params.set("sig", signature);
    params
}

/// Resumes an authorization request with its hooks.
///
/// `accepts_json` makes the answer JSON instead of a redirect.
pub(crate) async fn resume_authorization(
    ctx: &SharedContext,
    provider: &Provider,
    query: &SearchParams,
    settings: AuthorizeSettings,
    accepts_json: bool,
) -> Result<Value> {
    let mut input = DispatchInput::new(ctx.context.clone());
    input.method = ctx.method.clone();
    input.headers = ctx.headers.clone();
    input.has_headers = true;
    if accepts_json {
        let json = HeaderValue::from_static("application/json");
        input.headers.insert(ACCEPT, json);
    }
    input.query = query.to_query();
    input.params = ctx.params.clone();
    input.body = ctx.body.clone();
    input.request = ctx.request.clone();
    input.session = ctx.session();
    input.new_session = ctx.new_session();
    let endpoint = crate::oauth::authorize_endpoint_def(provider);
    let run = Box::pin(dispatch_auth_endpoint(&endpoint, input));
    let output = RESUMED.scope(settings, run).await.map_err(|error| {
        let Some(api_error) = error.as_api_error() else {
            return error;
        };
        // Cookies the request set reach the client with the redirect.
        let mut api_error = api_error.clone();
        if let Some(headers) = api_error.response_headers.take() {
            for cookie in headers.get_all(SET_COOKIE) {
                ctx.append_header(SET_COOKIE, cookie.clone());
            }
        }
        api_error.into()
    })?;
    match output.response {
        EndpointResponse::Json(value) => Ok(value),
        EndpointResponse::Response(_) => Err(oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "unexpected authorization response",
        )),
    }
}
