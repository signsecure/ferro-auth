//! SCIM 2.0 directory provisioning for Better Auth.
mod auth;
mod directory;
mod linking;
mod organization;
mod profile;
mod query;
pub use linking::ScimSsoLink;
pub use organization::OrganizationProjection;
#[cfg(test)]
mod tests;
use async_trait::async_trait;
pub use auth::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use better_auth::api::{EndpointOptions, create_auth_endpoint, create_server_only_endpoint};
use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::{
    context::{AuthEndpointContext, current_adapter, run_with_transaction},
    db::{
        DbRecord, DbValue,
        adapter::*,
        schema::{BetterAuthPluginDBSchema, DBFieldAttribute as F, OnDelete, PluginTableSchema},
    },
    error::{ApiError, Error, Result},
    types::*,
};
use chrono::Utc;
use http::{StatusCode, header};
use indexmap::IndexMap;
pub use profile::{normalize, patch};
pub use query::{Projection, filters};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    sync::{Arc, LazyLock},
};

pub const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const MEDIA_TYPE: &str = "application/scim+json";
pub const MAX_GROUP_MEMBERS: usize = 1000;
static SCHEMAS: LazyLock<Vec<Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("schemas.json")).expect("SCIM schema definitions")
});
type Ctx = Arc<AuthEndpointContext>;
fn db(ctx: &Ctx) -> Arc<dyn DbAdapter> {
    current_adapter(&ctx.context.adapter)
}
fn record(v: Value) -> DbRecord {
    match DbValue::from(v) {
        DbValue::Object(r) => r,
        _ => DbRecord::new(),
    }
}
fn value(r: DbRecord) -> Value {
    DbValue::Object(r).into()
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(invalid)
}
pub fn scoped_key(parts: &[&str]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(json!(parts).to_string()))
}
fn fail(status: u16, kind: &str, detail: &str) -> Error {
    let mut body = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":status.to_string(),"detail":detail});
    if !kind.is_empty() {
        body["scimType"] = kind.into()
    }
    ApiError::from_status(StatusCode::from_u16(status).unwrap(), Some(body)).into()
}
fn invalid() -> Error {
    fail(400, "invalidValue", "Invalid SCIM attribute value")
}
fn syntax() -> Error {
    fail(400, "invalidSyntax", "Malformed SCIM request")
}
fn missing() -> Error {
    fail(404, "", "Resource not found")
}
fn conflict() -> Error {
    fail(409, "uniqueness", "Resource already exists")
}
fn concurrent() -> Error {
    fail(409, "", "Concurrent modification")
}
fn list(resources: Vec<Value>, total: u64, start: u64) -> Value {
    json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"startIndex":start,"itemsPerPage":resources.len(),"totalResults":total,"Resources":resources})
}
fn discovery(ctx: &Ctx, name: &str) -> Result<Value> {
    let base = &ctx.context.base_url;
    if name == "getSCIMServiceProviderConfig" {
        return Ok(
            json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],"patch":{"supported":true},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},"filter":{"supported":true,"maxResults":100},"changePassword":{"supported":false},"sort":{"supported":false},"etag":{"supported":true},"authenticationSchemes":[{"name":"OAuth Bearer Token","description":"Authentication using a bearer token in the Authorization header.","specUri":"https://www.rfc-editor.org/info/rfc6750","type":"oauthbearertoken","primary":true}],"meta":{"resourceType":"ServiceProviderConfig","location":format!("{base}/scim/v2/ServiceProviderConfig")}}),
        );
    }
    let mut items = if name.contains("Schema") {
        SCHEMAS.clone()
    } else {
        ["User","Group"].map(|kind|{
 let mut v=json!({"id":kind,"name":kind,"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"description":if kind=="User"{"User Account"}else{"Group"},"endpoint":format!("/{kind}s"),"schema":if kind=="User"{USER}else{GROUP},"meta":{"resourceType":"ResourceType","location":format!("/scim/v2/ResourceTypes/{kind}")}});
 if kind=="User"{v["schemaExtensions"]=json!([{"schema":ENTERPRISE,"required":false}])}v
 }).to_vec()
    };
    for item in &mut items {
        item["meta"]["location"] = format!("{base}{}", text(&item["meta"], "location")?).into()
    }
    if let Some(id) = ctx.params.values().next() {
        let id = percent_encoding::percent_decode_str(id)
            .decode_utf8()
            .map_err(|_| missing())?;
        return items
            .into_iter()
            .find(|v| v["id"] == id.as_ref())
            .ok_or_else(missing);
    }
    let n = items.len();
    Ok(list(items, n as u64, 1))
}
#[async_trait]
pub trait IdentityHooks: Send + Sync {
    /// Return an existing user id to link without transferring profile ownership.
    async fn resolve(
        &self,
        _ctx: &AuthEndpointContext,
        _principal: &Principal,
        _profile: &Value,
    ) -> Result<Option<String>> {
        Ok(None)
    }
    /// Called inside the provisioning transaction. Errors roll back the write.
    async fn project(
        &self,
        _ctx: &AuthEndpointContext,
        _principal: &Principal,
        _kind: &str,
        _before: Option<&Value>,
        _after: Option<&Value>,
    ) -> Result<()> {
        Ok(())
    }
}
#[derive(Default, Clone)]
pub struct ScimOptions {
    pub connections: Vec<Connection>,
    pub authentication: Option<Arc<dyn BearerVerifier>>,
    pub managed_secret: Option<String>,
    pub identity: Option<Arc<dyn IdentityHooks>>,
    /// Explicit projection rules, keyed by immutable connection id.
    pub organizations: IndexMap<String, OrganizationProjection>,
    pub schema: IndexMap<String, ModelOptions>,
    pub accept_legacy_group_schema: bool,
}
pub struct ScimPlugin(Arc<ScimOptions>);
pub fn scim(options: ScimOptions) -> Result<Arc<ScimPlugin>> {
    auth::validate_options(&options)?;
    Ok(Arc::new(ScimPlugin(Arc::new(options))))
}
#[async_trait]
impl Plugin for ScimPlugin {
    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        if ctx
            .adapter
            .options()
            .is_none_or(|x| x.adapter_config.transaction.is_none())
        {
            return Err(fail(501, "", "SCIM requires native database transactions"));
        }
        Ok(PluginInit::default())
    }
    async fn on_request(
        &self,
        request: AuthRequest,
        context: &AuthContext,
    ) -> Result<RequestOutcome> {
        if !request.uri().path().contains("/scim/v2/") {
            return Ok(RequestOutcome::Continue(request));
        }
        // These failures otherwise happen in the core's JSON decoder, before
        // the endpoint has an opportunity to produce the SCIM error envelope.
        let base = url::Url::parse(&context.base_url).map_err(|_| invalid())?;
        let prefix = format!("{}/scim/v2/", base.path().trim_end_matches('/'));
        if request.uri().path().starts_with(&prefix) && !request.body().is_empty() {
            let mime = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .unwrap_or("")
                .trim();
            let error = if ![MEDIA_TYPE, "application/json"]
                .iter()
                .any(|t| t.eq_ignore_ascii_case(mime))
            {
                Some(fail(415, "", "Unsupported media type"))
            } else if serde_json::from_slice::<Value>(request.body()).is_err() {
                Some(syntax())
            } else {
                None
            };
            if let Some(e) = error
                && let EndpointResponse::Response(r) = response(Err(e), HttpMethod::Post)?
            {
                return Ok(RequestOutcome::Respond(r));
            }
        }
        Ok(RequestOutcome::Continue(request))
    }
    fn id(&self) -> &str {
        "scim"
    }
    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }
    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        let s = || F::string().required(true);
        let rev = || F::number().default_value(0);
        let mut tables = IndexMap::new();
        tables.insert(
            "scimManagedConnectionEvent".into(),
            PluginTableSchema::new([
                ("connectionId", s().index()),
                ("eventKey", s().unique()),
                ("sequence", F::number().required(true)),
                ("actorId", s()),
                ("type", s()),
                ("credentialId", F::string().required(false)),
                ("createdAt", F::date().required(true)),
            ]),
        );
        tables.insert(
            "scimProjectionGrant".into(),
            PluginTableSchema::new([
                ("sourceKey", s().unique()),
                ("memberId", s().unique()),
                ("role", s()),
            ]),
        );
        tables.insert(
            "scimIdentityTombstone".into(),
            PluginTableSchema::new([
                ("externalIdKey", s().unique()),
                ("userId", s().references("user", "id", OnDelete::Cascade)),
                ("managesProfile", F::boolean().required(true)),
            ]),
        );
        tables.insert(
            "scimConnection".into(),
            PluginTableSchema::new([
                ("connectionId", s().unique()),
                ("provisioningDomainId", s().index()),
                ("active", F::boolean().default_value(true)),
                ("revision", rev()),
                ("decommissioned", F::boolean().default_value(false)),
                ("processedUsers", rev()),
                ("creationRequestId", F::string().required(false).unique()),
            ]),
        );
        tables.insert(
            "scimProvider".into(),
            PluginTableSchema::new([
                ("connectionId", s().index()),
                ("credentialId", s().unique()),
                ("tokenDigest", s().unique()),
                ("scopes", s()),
                ("expiresAt", F::number().required(false)),
                ("revoked", F::boolean().default_value(false)),
            ]),
        );
        for kind in ["User", "Group"] {
            let mut table = PluginTableSchema::new([
                ("connectionId", s().index()),
                ("provisioningDomainId", s().index()),
                ("nameKey", s().unique()),
                ("externalIdKey", F::string().required(false).unique()),
                ("serializedAttributes", s()),
                ("revision", rev()),
                ("orderKey", s().unique()),
            ]);
            if kind == "User" {
                table.fields.extend(
                    PluginTableSchema::new([
                        (
                            "userId",
                            s().index().references("user", "id", OnDelete::Cascade),
                        ),
                        ("linkKey", s().unique()),
                        ("managesProfile", F::boolean().required(true)),
                        ("active", F::boolean().required(true)),
                        ("emailIndex", s()),
                    ])
                    .fields,
                )
            }
            tables.insert(format!("scim{kind}"), table);
        }
        Some(merge_schema(&tables, &self.0.schema))
    }
    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        use HttpMethod::*;
        let mut endpoints = IndexMap::new();
        for (name, path) in [
            ("getSCIMServiceProviderConfig", "ServiceProviderConfig"),
            ("getSCIMSchemas", "Schemas"),
            ("getSCIMSchema", "Schemas/:schemaId"),
            ("getSCIMResourceTypes", "ResourceTypes"),
            ("getSCIMResourceType", "ResourceTypes/:resourceTypeId"),
        ] {
            endpoints.insert(
                name.into(),
                create_auth_endpoint(
                    format!("/scim/v2/{path}"),
                    options(Get),
                    move |ctx| async move { response(discovery(&ctx, name), Get) },
                ),
            );
        }
        for kind in ["User", "Group"] {
            for (op, method, item) in [
                ("create", Post, false),
                ("list", Get, false),
                ("get", Get, true),
                ("replace", Put, true),
                ("patch", Patch, true),
                ("delete", Delete, true),
            ] {
                let mut path = format!("/scim/v2/{kind}s");
                if item {
                    path.push_str(if kind == "User" {
                        "/:userId"
                    } else {
                        "/:groupId"
                    })
                }
                let o = self.0.clone();
                endpoints.insert(
                    format!("{op}SCIM{kind}{}", if op == "list" { "s" } else { "" }),
                    create_auth_endpoint(path, options(method), move |ctx| {
                        let o = o.clone();
                        Box::pin(async move {
                            let result = Box::pin(directory::handle(&ctx, &o, kind, method)).await;
                            response(result, method)
                        })
                    }),
                );
            }
        }
        for name in [
            "createSCIMManagedConnection",
            "listSCIMManagedConnections",
            "getSCIMManagedConnection",
            "listSCIMManagedConnectionEvents",
            "rotateSCIMManagedCredential",
            "revokeSCIMManagedCredential",
            "decommissionSCIMManagedConnection",
            "decommissionSCIMConnection",
        ] {
            if self.0.managed_secret.is_none() && name != "decommissionSCIMConnection" {
                continue;
            }
            let o = self.0.clone();
            endpoints.insert(
                name.into(),
                create_server_only_endpoint(options(Post), move |ctx| {
                    let o = o.clone();
                    Box::pin(async move {
                        if name.starts_with("decommission") {
                            return Box::pin(auth::decommission(
                                &ctx,
                                &o,
                                name == "decommissionSCIMManagedConnection",
                            ))
                            .await;
                        }
                        run_with_transaction(&ctx.context.adapter, || {
                            Box::pin(auth::managed(&ctx, &o, name))
                        })
                        .await
                    })
                }),
            );
        }
        endpoints
    }
}
fn options(method: HttpMethod) -> EndpointOptions {
    let mut o = EndpointOptions::new(method);
    o.metadata.allowed_media_types = vec![MEDIA_TYPE.into(), "application/json".into()];
    o.metadata.no_store = true;
    o
}
fn response(result: Result<Value>, method: HttpMethod) -> Result<EndpointResponse> {
    let (status, body) = match result {
        Ok(v) => (
            match method {
                HttpMethod::Post => 201,
                HttpMethod::Delete => 204,
                _ => 200,
            },
            v,
        ),
        Err(e) => {
            if let Some(a) = e.as_api_error()
                && let Some(v) = a.body.as_ref()
                && v["schemas"].is_array()
            {
                (a.status.as_u16(), v.clone())
            } else {
                (
                    500,
                    json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"500","detail":"SCIM request failed"}),
                )
            }
        }
    };
    let mut builder = http::Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if status == 401 {
        builder = builder.header(header::WWW_AUTHENTICATE, r#"Bearer realm="SCIM""#)
    }
    if status != 204 {
        builder = builder.header(header::CONTENT_TYPE, MEDIA_TYPE)
    }
    if matches!(status, 200 | 201)
        && let Some(loc) = body["meta"]["location"].as_str()
    {
        builder = builder
            .header(header::LOCATION, loc)
            .header(header::CONTENT_LOCATION, loc)
    }
    if let Some(tag) = body["meta"]["version"].as_str() {
        builder = builder.header(header::ETAG, tag)
    }
    Ok(EndpointResponse::Response(
        builder
            .body(if status == 204 {
                Default::default()
            } else {
                body.to_string().into()
            })
            .map_err(|_| invalid())?,
    ))
}
