//! The device authorization grant (RFC 8628) for OAuth clients.

use std::sync::{Arc, LazyLock};

use better_auth_core::context::{AuthEndpointContext, try_current_endpoint_context};
use better_auth_core::db::adapter::{UpdateArgs, Where, WhereArgs};
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, DBFieldType};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{BetterAuthError, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthContext, Callback, EndpointDef, EndpointResponse, Plugin, PluginInit,
    PluginRateLimitRule,
};
use better_auth_plugins_web::device_authorization::{
    DeviceAuthorizationGrant, DeviceAuthorizationGrantAuthorization, DeviceAuthorizationOptions,
    DeviceAuthorizationPlugin, DeviceCodeRedemptionAuthorization, redeem_device_code,
};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::error::{BASIC_CHALLENGE, bad_request};
use crate::extensions::extend_oauth_provider;
use crate::oauth::OAuthProviderPlugin;
use crate::resources::{extract_repeated_resource_from_form, resolve_resource_policy};
use crate::token::{check_dpop_proof_before_consume, get_oauth_provider_api};
use crate::types::zod::resource_uri_schema;
use crate::types::{
    OAuthClientAuthenticationRequest, OAuthExtensionGrantHandlerInput, OAuthProviderExtension,
    OAuthTokenIssueParams, OAuthTokenResponse,
};
use crate::utils::{
    body_fields, get_auth_endpoint_url, get_client, non_empty,
    normalize_client_authentication_parameters, text, to_audience_claim, to_resource_list,
    validate_client_scopes,
};
use crate::validation::{Schema, array, union};

/// The grant type of RFC 8628.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

const DEVICE_AUTHORIZATION_PATH: &str = "/device/code";
const REQUEST_FIELDS: [&str; 4] = [
    "client_secret",
    "client_assertion",
    "client_assertion_type",
    "resource",
];

fn parse_scopes(scope: Option<&str>) -> Vec<String> {
    scope
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn invalid_grant(description: &str) -> Error {
    bad_request("invalid_grant", description)
}

fn invalid_resource() -> Error {
    bad_request("invalid_target", "Invalid resource indicator")
}

fn is_valid_resource(value: &Value) -> bool {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        union(vec![
            resource_uri_schema(),
            array(resource_uri_schema()).min(1),
        ])
    });
    value.as_str() == Some("") || SCHEMA.accepts(value)
}

fn record_text<'a>(record: &'a DbRecord, name: &str) -> Option<&'a str> {
    record
        .get(name)
        .and_then(DbValue::as_str)
        .filter(|text| !text.is_empty())
}

fn record_resources(record: &DbRecord) -> Option<Vec<String>> {
    let resources = match record.get("resources")? {
        DbValue::Array(resources) => resources
            .iter()
            .map(|resource| resource.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?,
        // Databases without arrays store them as JSON text.
        DbValue::String(text) => serde_json::from_str(text).ok()?,
        _ => return None,
    };
    Some(resources)
}

async fn exchange_device_code(
    input: OAuthExtensionGrantHandlerInput,
) -> Result<OAuthTokenResponse> {
    let OAuthExtensionGrantHandlerInput {
        ctx,
        opts: provider,
        provider: api,
        ..
    } = input;
    let body = body_fields(&ctx);
    let device_code = text(&body, "device_code")
        .filter(|code| !code.is_empty())
        .ok_or_else(|| bad_request("invalid_request", "device_code is required"))?;
    let authentication = api
        .authenticate_client(OAuthClientAuthenticationRequest {
            require_credentials: Some(false),
            ..OAuthClientAuthenticationRequest::default()
        })
        .await?;
    let authentication = &authentication;
    let requested_client = text(&body, "client_id").filter(|id| !id.is_empty());
    let authorize = |record: &DbRecord| {
        let owner = record_text(record, "oauthClientId").map(str::to_owned);
        let scopes = parse_scopes(record_text(record, "scope"));
        async move {
            let owner = owner.ok_or_else(|| invalid_grant("invalid device code"))?;
            if requested_client.is_some_and(|client_id| client_id != owner)
                || authentication.client.client_id != owner
            {
                return Err(invalid_grant("Client ID mismatch"));
            }
            validate_client_scopes(&authentication.client, &scopes)?;
            Ok(DeviceCodeRedemptionAuthorization {
                ownership_where: Where::eq("oauthClientId", owner),
                context: scopes,
            })
        }
    };
    let requested = to_resource_list(body.get("resource"));
    let requested = requested.filter(|resources| resources.iter().any(|r| !r.is_empty()));
    let (ctx, provider) = (&ctx, &provider);
    let prepare = |record: &DbRecord, scopes: &Vec<String>| {
        let bound = record_resources(record);
        let scopes = scopes.clone();
        async move {
            if let Some(requested) = &requested {
                let is_bound = |resource| bound.as_ref().is_some_and(|b| b.contains(resource));
                if !requested.iter().all(is_bound) {
                    return Err(bad_request(
                        "invalid_target",
                        "Requested resource was not authorized by the user",
                    ));
                }
            }
            let resources = requested.or(bound);
            let client = &authentication.client;
            let policy = resolve_resource_policy(
                &ctx.context,
                provider,
                resources.as_deref(),
                &client.client_id,
                &scopes,
            )
            .await?;
            if authentication.confirmation.is_some() {
                return Ok((resources, None));
            }
            let proof =
                check_dpop_proof_before_consume(ctx, provider, client, &policy, None).await?;
            Ok((resources, Some(proof)))
        }
    };
    let redemption = Box::pin(redeem_device_code(ctx, device_code, authorize, prepare)).await?;
    let (resources, proof) = redemption.redemption_context;
    let confirmation = match proof {
        Some(proof) => {
            proof.record_replay(ctx).await?;
            proof.confirmation
        }
        None => authentication.confirmation.clone(),
    };
    api.issue_tokens(OAuthTokenIssueParams {
        client: authentication.client.clone(),
        scopes: redemption.authorization_context,
        user: Some(redemption.user),
        resources,
        original_resources: record_resources(&redemption.claimed_device_code),
        confirmation,
        ..OAuthTokenIssueParams::default()
    })
    .await
}

/// Binds device codes to registered OAuth clients.
struct OAuthDeviceGrant;

#[async_trait::async_trait]
impl DeviceAuthorizationGrant for OAuthDeviceGrant {
    fn request_field_names(&self) -> Vec<String> {
        REQUEST_FIELDS.map(str::to_owned).to_vec()
    }

    fn request_error_codes(&self) -> Vec<String> {
        vec!["invalid_target".to_owned()]
    }

    fn request_openapi_responses(&self) -> IndexMap<String, Value> {
        let response = json!({
            "description": "Invalid Basic client authentication",
            "headers": {
                "WWW-Authenticate": {
                    "description": "Basic client authentication challenge",
                    "schema": { "type": "string", "example": BASIC_CHALLENGE },
                },
            },
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "error": { "type": "string", "enum": ["invalid_client"] },
                            "error_description": { "type": "string" },
                        },
                        "required": ["error"],
                    },
                },
            },
        });
        IndexMap::from([("401".to_owned(), response)])
    }

    fn validate_request_fields(&self, body: &Value) -> Result<()> {
        for name in ["client_id", "scope", "user_id"]
            .iter()
            .chain(&REQUEST_FIELDS[..3])
        {
            if !matches!(body.get(name), None | Some(Value::String(_))) {
                return Err(bad_request(
                    "invalid_request",
                    format!("{name} must be a string"),
                ));
            }
        }
        match body.get("resource") {
            Some(resource) if !is_valid_resource(resource) => Err(invalid_resource()),
            _ => Ok(()),
        }
    }

    fn device_code_schema_fields(&self) -> IndexMap<String, DBFieldAttribute> {
        IndexMap::from([
            (
                "resources".to_owned(),
                DBFieldAttribute::new(DBFieldType::StringArray).required(false),
            ),
            (
                "oauthClientId".to_owned(),
                DBFieldAttribute::string().required(false),
            ),
        ])
    }

    async fn authorize_request(
        &self,
        ctx: &AuthEndpointContext,
        body: &Value,
    ) -> Result<Option<DeviceAuthorizationGrantAuthorization>> {
        let mut fields = body_fields(ctx);
        let has_authentication = normalize_client_authentication_parameters(ctx, &mut fields)?;
        let mut resource = body.get("resource").cloned();
        if let Some(mut resources) = extract_repeated_resource_from_form(ctx) {
            let value = match resources.len() {
                1 => Value::String(resources.remove(0)),
                _ => resources.into(),
            };
            if !is_valid_resource(&value) {
                return Err(invalid_resource());
            }
            resource = Some(value);
        }
        let resources = resource
            .filter(|resource| resource.as_str() != Some(""))
            .and_then(|resource| to_resource_list(Some(&resource)));
        let Some(plugin) = ctx.context.get_plugin_as::<OAuthProviderPlugin>() else {
            return Ok(None);
        };
        let provider = plugin.provider();
        // The handler only lends the context that the operations share.
        let shared = try_current_endpoint_context()
            .ok_or_else(|| Error::msg("Device authorization requires an endpoint context"))?;
        let scopes = parse_scopes(body.get("scope").and_then(Value::as_str));
        let client_id = body
            .get("client_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        if !has_authentication {
            let Some(client_id) = client_id else {
                return Err(bad_request("invalid_request", "client_id is required"));
            };
            if get_client(&shared, provider, client_id).await?.is_none() {
                return Ok(None);
            }
        }
        let authenticated = get_oauth_provider_api(&shared, provider, Some(DEVICE_CODE_GRANT_TYPE))
            .authenticate_client(OAuthClientAuthenticationRequest {
                scopes: Some(scopes.clone()),
                require_credentials: Some(false),
            })
            .await?;
        if client_id.is_some_and(|client_id| client_id != authenticated.client_id) {
            return Err(bad_request("invalid_client", "Client ID mismatch"));
        }
        resolve_resource_policy(
            &ctx.context,
            provider,
            resources.as_deref(),
            &authenticated.client_id,
            &scopes,
        )
        .await?;
        let mut fields = record! { "oauthClientId" => authenticated.client_id.as_str() };
        if let Some(resources) = resources.and_then(non_empty) {
            fields.insert("resources".to_owned(), resources.into());
        }
        Ok(Some(DeviceAuthorizationGrantAuthorization {
            client_id: authenticated.client_id,
            device_code_fields: fields,
        }))
    }

    async fn assert_session_redemption(
        &self,
        _ctx: &AuthEndpointContext,
        device_code: &DbRecord,
    ) -> Result<()> {
        let is_owned = matches!(device_code.get("oauthClientId"), Some(DbValue::String(_)));
        if !is_owned {
            return Ok(());
        }
        Err(invalid_grant(
            "This device code must be exchanged at the OAuth token endpoint (/oauth2/token).",
        ))
    }

    fn get_verification_context(&self, device_code: &DbRecord) -> Option<Map<String, Value>> {
        if !matches!(device_code.get("oauthClientId"), Some(DbValue::String(_))) {
            return None;
        }
        let resource = to_audience_claim(&record_resources(device_code)?)?;
        Some(Map::from_iter([("resource".to_owned(), resource)]))
    }

    fn verification_openapi_properties(&self) -> IndexMap<String, Value> {
        let resource = json!({
            "oneOf": [
                { "type": "string" },
                { "type": "array", "items": { "type": "string" } },
            ],
            "description": "The requested resource indicators, returned only to the authenticated user who owns this request",
        });
        IndexMap::from([("resource".to_owned(), resource)])
    }
}

/// Lets OAuth clients use the device authorization grant.
#[derive(Clone)]
pub struct OAuthDeviceAuthorizationPlugin {
    inner: DeviceAuthorizationPlugin,
    extension: Arc<OAuthProviderExtension>,
}

/// Lets OAuth clients use the device authorization grant. Requires the
/// provider plugin and replaces the plain device authorization plugin.
///
/// The `grant` option is ignored.
///
/// # Errors
///
/// Fails when the options are invalid.
pub fn oauth_device_authorization(
    mut options: DeviceAuthorizationOptions,
) -> Result<OAuthDeviceAuthorizationPlugin> {
    options.grant = Some(Arc::new(OAuthDeviceGrant));
    // The hook sees the scopes in the form they are stored in.
    options.on_device_auth_request = options.on_device_auth_request.map(|hook| {
        AsyncCallback::from_async(move |(client_id, scope): (String, Option<String>)| {
            let scope = scope.map(|scope| parse_scopes(Some(&scope)).join(" "));
            hook((client_id, scope))
        })
    });
    let exchange = AsyncCallback::from_async(|input| Box::pin(exchange_device_code(input)));
    let extension = OAuthProviderExtension {
        grants: IndexMap::from([(DEVICE_CODE_GRANT_TYPE.to_owned(), exchange)]),
        metadata: Some(Callback(Arc::new(
            |input: &crate::types::OAuthMetadataExtensionInput<'_>| {
                let endpoint = get_auth_endpoint_url(&input.ctx.context, DEVICE_AUTHORIZATION_PATH);
                Map::from_iter([("device_authorization_endpoint".to_owned(), endpoint.into())])
            },
        ))),
        ..OAuthProviderExtension::default()
    };
    Ok(OAuthDeviceAuthorizationPlugin {
        inner: DeviceAuthorizationPlugin::try_new(options)?,
        extension: Arc::new(extension),
    })
}

/// Stores the scopes of a new device code separated by single spaces.
///
/// The code is not known to anyone until the response is sent.
async fn normalize_stored_scope(
    ctx: &AuthEndpointContext,
    response: &EndpointResponse,
) -> Result<()> {
    let EndpointResponse::Json(response) = response else {
        return Ok(());
    };
    let (Some(scope), Some(code)) = (
        ctx.body.get("scope").and_then(Value::as_str),
        response.get("device_code").and_then(Value::as_str),
    ) else {
        return Ok(());
    };
    let normalized = parse_scopes(Some(scope)).join(" ");
    if normalized != scope {
        let update = record! { "scope" => normalized };
        let filter = [Where::eq("deviceCode", code)];
        let args = UpdateArgs::new("deviceCode", filter.clone(), update);
        if let Err(error) = ctx.context.adapter.update(args).await {
            // The client never sees the code, so nobody can use the row.
            let args = WhereArgs::new("deviceCode", filter);
            if let Err(error) = ctx.context.adapter.delete(args).await {
                ctx.context.logger.error(
                    "oauth-provider: unable to remove a device code after a failure",
                    &[error.into()],
                );
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Adds the fields of OAuth clients to the documented request.
fn document_request_fields(endpoint: &mut EndpointDef) {
    const PROPERTIES: &str = "/requestBody/content/application~1json/schema/properties";
    let document = endpoint.metadata.openapi.as_mut();
    let properties = document.and_then(|document| document.pointer_mut(PROPERTIES));
    let Some(Value::Object(properties)) = properties else {
        return;
    };
    for (name, description) in [
        ("client_secret", "OAuth client secret"),
        ("client_assertion", "OAuth client assertion"),
        ("client_assertion_type", "OAuth client assertion type"),
    ] {
        let property = json!({ "type": "string", "description": description });
        properties.insert(name.to_owned(), property);
    }
    let resource = json!({
        "oneOf": [
            { "type": "string" },
            { "type": "array", "items": { "type": "string" } },
        ],
        "description": "RFC 8707 resource indicator(s) to bind to this authorization request",
    });
    properties.insert("resource".to_owned(), resource);
}

#[async_trait::async_trait]
impl Plugin for OAuthDeviceAuthorizationPlugin {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn version(&self) -> Option<&str> {
        self.inner.version()
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        let plugins = ctx.options.plugins.iter();
        if plugins.filter(|plugin| plugin.id() == self.id()).count() > 1 {
            return Err(BetterAuthError::new(
                "oauthDeviceAuthorization() cannot be combined with another Device Authorization plugin.",
            )
            .into());
        }
        if ctx.get_plugin_as::<OAuthProviderPlugin>().is_none() {
            return Err(BetterAuthError::new(
                "oauthDeviceAuthorization() requires oauthProvider() or mcp().",
            )
            .into());
        }
        extend_oauth_provider(ctx, self.extension.clone())?;
        self.inner.init(ctx).await
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = self.inner.endpoints();
        if let Some(endpoint) = endpoints.get_mut("deviceCode") {
            document_request_fields(endpoint);
            let handler = endpoint.handler.clone();
            endpoint.handler = AsyncCallback::from_async(move |ctx: Arc<AuthEndpointContext>| {
                let response = handler(ctx.clone());
                Box::pin(async move {
                    let response = response.await?;
                    normalize_stored_scope(&ctx, &response).await?;
                    Ok(response)
                })
            });
        }
        endpoints
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        self.inner.schema()
    }

    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        self.inner.rate_limit()
    }

    fn error_codes(&self) -> &[better_auth_core::error::RawError] {
        self.inner.error_codes()
    }
}

impl std::fmt::Debug for OAuthDeviceAuthorizationPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OAuthDeviceAuthorizationPlugin")
            .field(&self.inner)
            .finish()
    }
}
