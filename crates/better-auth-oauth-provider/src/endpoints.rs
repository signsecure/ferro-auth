//! The table of endpoints with their schemas.

use std::sync::LazyLock;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointContextPatch, EndpointDef, EndpointResponse,
    EndpointScope, HookEndpointContext, HttpMethod, MiddlewareOutcome,
};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::authorize::authorize_endpoint;
use crate::claims_request::claims_request_parameter_schema;
use crate::consent::consent_endpoint;
use crate::continue_::continue_endpoint;
use crate::error::oauth_error;
use crate::introspect::introspect_endpoint;
use crate::logout::{rp_initiated_logout_confirmation_endpoint, rp_initiated_logout_endpoint};
use crate::oauth::{open_id_metadata, server_metadata};
use crate::oauth_client::endpoints::{
    delete_client_endpoint, get_client_endpoint, get_client_public_endpoint, get_clients_endpoint,
    rotate_client_keys_endpoint, rotate_client_secret_endpoint, update_client_endpoint,
};
use crate::oauth_consent::endpoints::{
    delete_consent_endpoint, get_consent_endpoint, get_consents_endpoint, update_consent_endpoint,
};
use crate::oauth_endpoint::{
    FieldErrorCode, FieldErrorCodes, validate_body, validate_oauth_body, validate_oauth_query,
    validate_query,
};
use crate::oauth_resource::endpoints::{
    create_resource_endpoint, delete_resource_endpoint, get_resource_endpoint,
    link_client_resource_endpoint, list_resources_endpoint, unlink_client_resource_endpoint,
    update_resource_endpoint,
};
use crate::register::{create_oauth_client_endpoint, register_endpoint};
use crate::resources::{JWS_ALGORITHMS, extract_repeated_resource_from_form};
use crate::revoke::revoke_endpoint;
use crate::token::token_endpoint;
use crate::types::zod::{
    client_jwks_schema, client_registration_request_schema, redirect_uri_syntax_schema,
    resource_uri_schema, safe_url_schema,
};
use crate::types::{Provider, SharedContext};
use crate::userinfo::user_info_endpoint;
use crate::utils::params::SearchParams;
use crate::utils::{body_fields, text, verify_oauth_query_params};
use crate::validation::{
    Schema, array, boolean, integer, number, object, one_of, record, string, union,
};

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

fn openapi(key: &str) -> Option<Value> {
    static DOCUMENTS: LazyLock<Map<String, Value>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("openapi.json")).expect("valid OpenAPI document")
    });
    DOCUMENTS.get(key).cloned()
}

/// Describes an endpoint before its handler is known.
struct Route {
    path: &'static str,
    options: EndpointOptions,
}

impl Route {
    fn new(method: HttpMethod, path: &'static str) -> Self {
        let name = match method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Patch => "PATCH",
            _ => "DELETE",
        };
        let mut options = EndpointOptions::new(method);
        options.metadata.openapi = openapi(&format!("{name} {path}")).or_else(|| openapi(path));
        Self { path, options }
    }

    fn get(path: &'static str) -> Self {
        Self::new(HttpMethod::Get, path)
    }

    fn post(path: &'static str) -> Self {
        Self::new(HttpMethod::Post, path)
    }

    fn get_or_post(path: &'static str) -> Self {
        let mut route = Self::get(path);
        route.options.methods.push(HttpMethod::Post);
        route
    }

    fn accepts(mut self, media_types: &[&str]) -> Self {
        self.options.metadata.allowed_media_types =
            media_types.iter().map(|&media| media.to_owned()).collect();
        self
    }

    fn no_store(mut self) -> Self {
        self.options.metadata.no_store = true;
        self
    }

    fn server_only(mut self) -> Self {
        self.options.metadata.server_only = true;
        self
    }

    fn with(mut self, middleware: AuthMiddleware) -> Self {
        self.options.middlewares.push(middleware);
        self
    }

    fn body(self, schema: &'static Schema) -> Self {
        self.with(validate_body(schema))
    }

    fn query(self, schema: &'static Schema) -> Self {
        self.with(validate_query(schema))
    }

    fn oauth_body(self, schema: &'static Schema, codes: FieldErrorCodes) -> Self {
        self.with(validate_oauth_body(schema, codes, "invalid_request"))
    }

    fn session(self) -> Self {
        self.with(session_middleware())
    }

    fn handle<F, Fut, R>(self, provider: &Provider, handler: F) -> EndpointDef
    where
        F: Fn(SharedContext, Provider) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Into<EndpointResponse> + 'static,
    {
        let provider = provider.clone();
        create_auth_endpoint(self.path, self.options, move |ctx| {
            Box::pin(handler(ctx, provider.clone()))
        })
    }
}

/// Defines a schema that is built once.
macro_rules! schema {
    ($name:ident, $schema:expr) => {
        fn $name() -> &'static Schema {
            static SCHEMA: LazyLock<Schema> = LazyLock::new(|| $schema);
            &SCHEMA
        }
    };
}

/// Calls an endpoint function with the context and the provider.
macro_rules! call {
    ($endpoint:ident) => {
        |ctx, provider| async move { $endpoint(&ctx, &provider).await }
    };
    ($endpoint:ident, $extra:expr) => {
        |ctx, provider| async move { $endpoint(&ctx, &provider, $extra).await }
    };
}

fn optional_text() -> Schema {
    string().optional()
}

fn optional_uris() -> Schema {
    array(redirect_uri_syntax_schema()).min(1).optional()
}

fn token_name() -> Schema {
    string().trim().min(1)
}

/// The members clients may have in every management request.
fn client_fields() -> Vec<(&'static str, Schema)> {
    vec![
        ("redirect_uris", optional_uris()),
        ("scope", optional_text()),
        ("client_name", optional_text()),
        ("client_uri", optional_text()),
        ("logo_uri", optional_text()),
        ("contacts", array(string().min(1)).min(1).optional()),
        ("tos_uri", optional_text()),
        ("policy_uri", optional_text()),
        ("software_id", optional_text()),
        ("software_version", optional_text()),
        ("software_statement", optional_text()),
        ("post_logout_redirect_uris", optional_uris()),
        ("backchannel_logout_uri", safe_url_schema().optional()),
        ("backchannel_logout_session_required", boolean().optional()),
        ("application_type", one_of(&["web", "native"]).optional()),
        ("grant_types", array(token_name()).min(1).optional()),
        ("response_types", array(one_of(&["code"])).optional()),
    ]
}

schema!(create_client_body, {
    let mut fields = client_fields();
    fields.extend([
        ("token_endpoint_auth_method", token_name().optional()),
        ("jwks", client_jwks_schema().optional()),
        ("jwks_uri", optional_text()),
        ("dpop_bound_access_tokens", boolean().optional()),
    ]);
    object(fields)
});

schema!(admin_create_client_body, {
    let expires_at = union(vec![string(), number()]);
    create_client_body()
        .clone()
        .field("client_credentials_scopes", array(token_name()).optional())
        .field("resources", array(resource_uri_schema()).optional())
        .field("client_secret_expires_at", expires_at.default_value(0))
        .field("skip_consent", boolean().optional())
        .field("enable_end_session", boolean().optional())
        .field("require_pkce", boolean().optional())
        .field("subject_type", one_of(&["public", "pairwise"]).optional())
        .field("metadata", record().optional())
});

schema!(
    update_client_body,
    object(vec![
        ("client_id", string()),
        ("update", object(client_fields())),
    ])
);

schema!(admin_update_client_body, {
    let mut fields = client_fields();
    fields.extend([
        ("client_credentials_scopes", array(token_name()).optional()),
        (
            "client_secret_expires_at",
            union(vec![string(), number()]).optional(),
        ),
        ("skip_consent", boolean().optional()),
        ("enable_end_session", boolean().optional()),
        ("disabled", boolean().optional()),
        ("dpop_bound_access_tokens", boolean().optional()),
        ("metadata", record().optional()),
    ]);
    object(vec![("client_id", string()), ("update", object(fields))])
});

schema!(client_id_input, object(vec![("client_id", string())]));

schema!(id_input, object(vec![("id", string())]));

schema!(
    prelogin_body,
    object(vec![
        ("client_id", string()),
        ("oauth_query", optional_text()),
    ])
);

schema!(
    rotate_keys_body,
    object(vec![
        ("client_assertion", string()),
        ("client_assertion_type", string()),
        ("jwks", client_jwks_schema()),
    ])
);

schema!(
    update_consent_body,
    object(vec![
        ("id", string()),
        ("update", object(vec![("scopes", array(string()))])),
    ])
);

fn resource_fields(identifier: Schema) -> Schema {
    let ttl = || integer().min(1).nullable().optional();
    object(vec![
        ("identifier", identifier),
        ("name", optional_text()),
        ("accessTokenTtl", ttl()),
        ("refreshTokenTtl", ttl()),
        (
            "signingAlgorithm",
            one_of(&JWS_ALGORITHMS).nullable().optional(),
        ),
        ("signingKeyId", string().nullable().optional()),
        ("allowedScopes", array(string()).nullable().optional()),
        ("customClaims", record().nullable().optional()),
        ("dpopBoundAccessTokensRequired", boolean().optional()),
        ("disabled", boolean().optional()),
        ("metadata", record().nullable().optional()),
    ])
}

schema!(create_resource_body, resource_fields(string().min(1)));
schema!(
    update_resource_body,
    resource_fields(string().min(1).optional())
);

schema!(
    consent_body,
    object(vec![
        ("accept", boolean()),
        ("scope", optional_text()),
        ("claims", claims_request_parameter_schema().optional()),
        ("oauth_query", optional_text()),
    ])
);

schema!(
    continue_body,
    object(vec![
        ("selected", boolean().optional()),
        ("created", boolean().optional()),
        ("postLogin", boolean().optional()),
        ("oauth_query", optional_text()),
    ])
);

schema!(
    token_body,
    object(vec![
        ("grant_type", token_name()),
        ("client_id", optional_text()),
        ("client_secret", optional_text()),
        ("client_assertion", optional_text()),
        ("client_assertion_type", optional_text()),
        ("code", optional_text()),
        ("code_verifier", optional_text()),
        ("redirect_uri", redirect_uri_syntax_schema().optional()),
        ("refresh_token", optional_text()),
        (
            "resource",
            union(vec![
                resource_uri_schema(),
                array(resource_uri_schema()).min(1),
            ])
            .optional(),
        ),
        ("scope", optional_text()),
    ])
    .loose()
);

schema!(
    token_request_body,
    object(vec![
        ("client_id", optional_text()),
        ("client_secret", optional_text()),
        ("client_assertion", optional_text()),
        ("client_assertion_type", optional_text()),
        ("token", string()),
        ("token_type_hint", optional_text()),
    ])
);

schema!(
    user_info_body,
    object(vec![("access_token", optional_text())]).loose()
);

schema!(
    logout_input,
    object(vec![
        ("id_token_hint", optional_text()),
        ("client_id", optional_text()),
        (
            "post_logout_redirect_uri",
            redirect_uri_syntax_schema().optional(),
        ),
        ("state", optional_text()),
    ])
);

schema!(
    logout_confirmation_body,
    object(vec![("action", one_of(&["confirm"]))])
);

const TOKEN_ERRORS: FieldErrorCodes = &[
    (
        "grant_type",
        FieldErrorCode::By {
            missing: Some("invalid_request"),
            invalid: Some("unsupported_grant_type"),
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

const REGISTRATION_ERRORS: FieldErrorCodes = &[
    (
        "redirect_uris",
        FieldErrorCode::Always("invalid_redirect_uri"),
    ),
    (
        "post_logout_redirect_uris",
        FieldErrorCode::Always("invalid_redirect_uri"),
    ),
    (
        "software_statement",
        FieldErrorCode::Always("invalid_software_statement"),
    ),
    ("resources", FieldErrorCode::Always("invalid_target")),
];

const ROTATE_KEYS_ERRORS: FieldErrorCodes = &[
    ("client_assertion", FieldErrorCode::Always("invalid_client")),
    (
        "client_assertion_type",
        FieldErrorCode::Always("invalid_client"),
    ),
    ("jwks", FieldErrorCode::Always("invalid_client_metadata")),
];

/// Reads every `resource` of a token request, of which the parsed form only
/// has the last one.
fn merge_repeated_resources() -> AuthMiddleware {
    AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
        let resources = extract_repeated_resource_from_form(&ctx.endpoint);
        let Some(resources) = resources.filter(|resources| resources.len() > 1) else {
            return Ok(MiddlewareOutcome::Continue);
        };
        let mut body = body_fields(&ctx.endpoint);
        body.insert("resource".into(), resources.into());
        Ok(MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
            body: Some(Value::Object(body)),
            ..EndpointContextPatch::default()
        })))
    })
}

/// Lets pages before the login see the client of a signed request.
fn public_session_middleware(provider: &Provider) -> AuthMiddleware {
    let is_allowed = provider.allow_public_client_prelogin;
    AsyncCallback::from_async(move |ctx: HookEndpointContext| async move {
        if !is_allowed {
            return Err(ApiError::from_status(StatusCode::BAD_REQUEST, None).into());
        }
        let ctx = &ctx.endpoint;
        let body = body_fields(ctx);
        let query = text(&body, "oauth_query").unwrap_or_default();
        let unauthorized = |body: Value| -> Error {
            ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body)).into()
        };
        if !verify_oauth_query_params(query, &ctx.context.secret.0) {
            return Err(unauthorized(
                serde_json::json!({ "error": "invalid_signature" }),
            ));
        }
        if SearchParams::parse(query).get("client_id") != text(&body, "client_id") {
            return Err(oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client_id does not match the signed oauth_query",
            ));
        }
        Ok(MiddlewareOutcome::Continue)
    })
}

/// The authorization endpoint, which other endpoints resume.
pub(crate) fn authorize_endpoint_def(provider: &Provider) -> EndpointDef {
    Route::get_or_post("/oauth2/authorize")
        .accepts(&[FORM])
        .handle(provider, call!(authorize_endpoint))
}

fn protocol_endpoints(provider: &Provider) -> Vec<(&'static str, EndpointDef)> {
    let mut confirmation = Route::post("/oauth2/end-session/confirm")
        .no_store()
        .accepts(&[FORM])
        .oauth_body(logout_confirmation_body(), &[]);
    confirmation.options.metadata.scope = Some(EndpointScope::Http);
    vec![
        (
            "getOAuthServerConfig",
            Route::get("/.well-known/oauth-authorization-server")
                .server_only()
                .handle(provider, |ctx, provider| async move {
                    server_metadata(&ctx, &provider)
                }),
        ),
        (
            "getOpenIdConfig",
            Route::get("/.well-known/openid-configuration")
                .server_only()
                .handle(provider, |ctx, provider| async move {
                    open_id_metadata(&ctx, &provider)
                }),
        ),
        ("oauth2Authorize", authorize_endpoint_def(provider)),
        (
            "oauth2Consent",
            Route::post("/oauth2/consent")
                .body(consent_body())
                .session()
                .handle(provider, call!(consent_endpoint)),
        ),
        (
            "oauth2Continue",
            Route::post("/oauth2/continue")
                .body(continue_body())
                .session()
                .handle(provider, call!(continue_endpoint)),
        ),
        (
            "oauth2Token",
            Route::post("/oauth2/token")
                .no_store()
                .accepts(&[FORM])
                .with(merge_repeated_resources())
                .oauth_body(token_body(), TOKEN_ERRORS)
                .handle(provider, call!(token_endpoint)),
        ),
        (
            "oauth2Introspect",
            Route::post("/oauth2/introspect")
                .no_store()
                .accepts(&[FORM])
                .oauth_body(token_request_body(), &[])
                .handle(provider, call!(introspect_endpoint)),
        ),
        (
            "oauth2Revoke",
            Route::post("/oauth2/revoke")
                .no_store()
                .accepts(&[FORM])
                .oauth_body(token_request_body(), &[])
                .handle(provider, call!(revoke_endpoint)),
        ),
        (
            "oauth2UserInfo",
            Route::get_or_post("/oauth2/userinfo")
                .no_store()
                .accepts(&[FORM])
                .body(user_info_body())
                .handle(provider, call!(user_info_endpoint)),
        ),
        (
            "oauth2EndSession",
            Route::get_or_post("/oauth2/end-session")
                .no_store()
                .accepts(&[FORM, JSON])
                .oauth_body(logout_input(), &[])
                .with(validate_oauth_query(logout_input()))
                .handle(provider, call!(rp_initiated_logout_endpoint)),
        ),
        (
            "oauth2EndSessionConfirmation",
            confirmation.handle(provider, call!(rp_initiated_logout_confirmation_endpoint)),
        ),
        (
            "registerOAuthClient",
            Route::post("/oauth2/register")
                .no_store()
                .with(validate_oauth_body(
                    client_registration_request_schema(),
                    REGISTRATION_ERRORS,
                    "invalid_client_metadata",
                ))
                .handle(provider, call!(register_endpoint)),
        ),
    ]
}

fn client_endpoints(provider: &Provider) -> Vec<(&'static str, EndpointDef)> {
    vec![
        (
            "adminCreateOAuthClient",
            Route::post("/admin/oauth2/create-client")
                .no_store()
                .server_only()
                .body(admin_create_client_body())
                .handle(provider, call!(create_oauth_client_endpoint, true)),
        ),
        (
            "createOAuthClient",
            Route::post("/oauth2/create-client")
                .no_store()
                .body(create_client_body())
                .session()
                .handle(provider, call!(create_oauth_client_endpoint, false)),
        ),
        (
            "getOAuthClient",
            Route::get("/oauth2/get-client")
                .query(client_id_input())
                .session()
                .handle(provider, call!(get_client_endpoint)),
        ),
        (
            "getOAuthClientPublic",
            Route::get("/oauth2/public-client")
                .query(client_id_input())
                .session()
                .handle(provider, |ctx, provider| async move {
                    let client_id = ctx.query.get("client_id").and_then(Value::as_str);
                    get_client_public_endpoint(&ctx, &provider, client_id.unwrap_or_default()).await
                }),
        ),
        (
            "getOAuthClientPublicPrelogin",
            Route::post("/oauth2/public-client-prelogin")
                .body(prelogin_body())
                .with(public_session_middleware(provider))
                .handle(provider, |ctx, provider| async move {
                    let client_id = ctx.body.get("client_id").and_then(Value::as_str);
                    get_client_public_endpoint(&ctx, &provider, client_id.unwrap_or_default()).await
                }),
        ),
        (
            "getOAuthClients",
            Route::get("/oauth2/get-clients")
                .session()
                .handle(provider, call!(get_clients_endpoint)),
        ),
        (
            "adminUpdateOAuthClient",
            Route::new(HttpMethod::Patch, "/admin/oauth2/update-client")
                .server_only()
                .body(admin_update_client_body())
                .handle(provider, call!(update_client_endpoint, true)),
        ),
        (
            "updateOAuthClient",
            Route::post("/oauth2/update-client")
                .body(update_client_body())
                .session()
                .handle(provider, call!(update_client_endpoint, false)),
        ),
        (
            "rotateClientSecret",
            Route::post("/oauth2/client/rotate-secret")
                .no_store()
                .body(client_id_input())
                .session()
                .handle(provider, call!(rotate_client_secret_endpoint)),
        ),
        (
            "rotateClientKeys",
            Route::post("/oauth2/client/rotate-keys")
                .no_store()
                .oauth_body(rotate_keys_body(), ROTATE_KEYS_ERRORS)
                .handle(provider, call!(rotate_client_keys_endpoint)),
        ),
        (
            "deleteOAuthClient",
            Route::post("/oauth2/delete-client")
                .body(client_id_input())
                .session()
                .handle(provider, call!(delete_client_endpoint)),
        ),
    ]
}

fn consent_endpoints(provider: &Provider) -> Vec<(&'static str, EndpointDef)> {
    vec![
        (
            "getOAuthConsent",
            Route::get("/oauth2/get-consent")
                .query(id_input())
                .session()
                .handle(provider, |ctx, _| async move {
                    get_consent_endpoint(&ctx).await
                }),
        ),
        (
            "getOAuthConsents",
            Route::get("/oauth2/get-consents")
                .session()
                .handle(provider, |ctx, _| async move {
                    get_consents_endpoint(&ctx).await
                }),
        ),
        (
            "updateOAuthConsent",
            Route::post("/oauth2/update-consent")
                .body(update_consent_body())
                .session()
                .handle(provider, call!(update_consent_endpoint)),
        ),
        (
            "deleteOAuthConsent",
            Route::post("/oauth2/delete-consent")
                .body(id_input())
                .session()
                .handle(provider, |ctx, _| async move {
                    delete_consent_endpoint(&ctx).await
                }),
        ),
    ]
}

fn resource_endpoints(provider: &Provider) -> Vec<(&'static str, EndpointDef)> {
    const RESOURCES: &str = "/admin/oauth2/resources";
    const RESOURCE: &str = "/admin/oauth2/resources/:identifier";
    const LINK: &str = "/admin/oauth2/resources/:identifier/clients/:client_id";
    vec![
        (
            "adminCreateOAuthResource",
            Route::post(RESOURCES)
                .server_only()
                .body(create_resource_body())
                .handle(provider, call!(create_resource_endpoint)),
        ),
        (
            "adminListOAuthResources",
            Route::get(RESOURCES)
                .server_only()
                .handle(provider, call!(list_resources_endpoint)),
        ),
        (
            "adminGetOAuthResource",
            Route::get(RESOURCE)
                .server_only()
                .handle(provider, call!(get_resource_endpoint)),
        ),
        (
            "adminUpdateOAuthResource",
            Route::new(HttpMethod::Patch, RESOURCE)
                .server_only()
                .body(update_resource_body())
                .handle(provider, call!(update_resource_endpoint)),
        ),
        (
            "adminDeleteOAuthResource",
            Route::new(HttpMethod::Delete, RESOURCE)
                .server_only()
                .handle(provider, call!(delete_resource_endpoint)),
        ),
        (
            "adminLinkClientResource",
            Route::post(LINK)
                .server_only()
                .handle(provider, call!(link_client_resource_endpoint)),
        ),
        (
            "adminUnlinkClientResource",
            Route::new(HttpMethod::Delete, LINK)
                .server_only()
                .handle(provider, call!(unlink_client_resource_endpoint)),
        ),
    ]
}

/// Every endpoint by its API name.
pub(crate) fn endpoints(provider: &Provider) -> IndexMap<String, EndpointDef> {
    [
        protocol_endpoints(provider),
        client_endpoints(provider),
        consent_endpoints(provider),
        resource_endpoints(provider),
    ]
    .into_iter()
    .flatten()
    .map(|(name, endpoint)| (name.to_owned(), endpoint))
    .collect()
}
