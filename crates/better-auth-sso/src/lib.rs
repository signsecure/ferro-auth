//! Better Auth enterprise SSO.
mod login;
pub mod oidc;
mod providers;
pub mod saml;
#[cfg(test)]
mod tests;
mod xml;
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use better_auth::api::{
    EndpointOptions, create_auth_endpoint, routes::session::session_middleware,
};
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
use chrono::{Duration, Utc};
use http::StatusCode;
use indexmap::IndexMap;
pub use providers::{
    domain_matches, find_provider, lock_provider, parse_provider_domains, provider_reference,
    validate_email_domain,
};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

type Ctx = Arc<AuthEndpointContext>;
const TABLE: &str = "ssoProvider";
#[async_trait]
pub trait DnsTxtResolver: Send + Sync {
    /// One entry per TXT record, with chunks concatenated.
    async fn resolve_txt(&self, host: &str) -> Result<Vec<String>>;
}
/// Resolve only keys authorized for this provider, issuer and endpoint.
/// The key is never taken from the provider registration request.
#[async_trait]
pub trait PrivateKeyResolver: Send + Sync {
    async fn resolve(
        &self,
        provider_id: &str,
        issuer: &str,
        token_endpoint: &str,
        key_id: Option<&str>,
    ) -> Result<String>;
}
#[async_trait]
pub trait UserHooks: Send + Sync {
    /// Return an existing local user id to link, or None for normal resolution.
    async fn resolve_user(
        &self,
        _ctx: &AuthEndpointContext,
        _provider: &Value,
        _claims: &Value,
    ) -> Result<Option<String>> {
        Ok(None)
    }
    async fn provision_user(
        &self,
        _ctx: &AuthEndpointContext,
        _user: &User,
        _provider: &Value,
        _claims: &Value,
    ) -> Result<()> {
        Ok(())
    }
    async fn before_mutation(
        &self,
        _ctx: &AuthEndpointContext,
        _provider: &Value,
        _replacement: Option<&Value>,
    ) -> Result<()> {
        Ok(())
    }
}
#[derive(Clone)]
pub struct SsoOptions {
    pub schema: IndexMap<String, ModelOptions>,
    pub domain_verification: Option<Arc<dyn DnsTxtResolver>>,
    pub private_key_resolver: Option<Arc<dyn PrivateKeyResolver>>,
    pub token_prefix: String,
    pub default_providers: Vec<Value>,
    pub provider_limit: u64,
    pub disable_implicit_sign_up: bool,
    pub trust_email_verified: bool,
    pub disable_organization_provisioning: bool,
    pub provision_user_on_every_login: bool,
    pub hooks: Option<Arc<dyn UserHooks>>,
    pub clock_skew_ms: i64,
    pub allow_idp_initiated: bool,
}
impl Default for SsoOptions {
    fn default() -> Self {
        Self {
            schema: Default::default(),
            domain_verification: None,
            private_key_resolver: None,
            token_prefix: "better-auth-token".into(),
            default_providers: vec![],
            provider_limit: 10,
            disable_implicit_sign_up: false,
            trust_email_verified: false,
            disable_organization_provisioning: false,
            provision_user_on_every_login: false,
            hooks: None,
            clock_skew_ms: 300000,
            allow_idp_initiated: false,
        }
    }
}
pub struct SsoPlugin(Arc<SsoOptions>);
pub fn sso(options: SsoOptions) -> Arc<SsoPlugin> {
    Arc::new(SsoPlugin(Arc::new(options)))
}
pub struct SsoClient;
impl better_auth_client::BetterAuthClientPlugin for SsoClient {
    fn id(&self) -> &str {
        "sso-client"
    }
    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }
    fn path_methods(&self) -> IndexMap<String, http::Method> {
        ["/sso/providers", "/sso/get-provider"]
            .into_iter()
            .map(|path| (path.into(), http::Method::GET))
            .collect()
    }
}
pub fn sso_client() -> Arc<SsoClient> {
    Arc::new(SsoClient)
}
#[async_trait]
impl Plugin for SsoPlugin {
    async fn init(&self, _: &AuthContext) -> Result<PluginInit> {
        Ok(PluginInit {
            context: Some(Box::new(|ctx| {
                // A cross-site POST is inherent to the SAML browser binding. The
                // signed assertion, request id and browser cookie protect the ACS.
                let paths = match &mut ctx.skip_origin_check {
                    SkipOriginCheck::All(true) => return,
                    SkipOriginCheck::All(false) => {
                        ctx.skip_origin_check = SkipOriginCheck::Paths(vec![]);
                        let SkipOriginCheck::Paths(ref mut paths) = ctx.skip_origin_check else {
                            unreachable!()
                        };
                        paths
                    }
                    SkipOriginCheck::Paths(paths) => paths,
                };
                paths.extend(["/sso/saml2/sp/acs".into(), "/sso/saml2/callback".into()]);
            })),
            options: None,
        })
    }
    fn hooks(&self) -> PluginHooks {
        if self.0.domain_verification.is_none() || self.0.disable_organization_provisioning {
            return PluginHooks::default();
        }
        PluginHooks {
            before: vec![],
            after: vec![PluginHook {
                matcher: Callback(Arc::new(|ctx| ctx.path.starts_with("/callback/"))),
                handler: AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
                    run_with_transaction(&ctx.context.adapter, || {
                        Box::pin(login::by_domain(&ctx.endpoint))
                    })
                    .await?;
                    Ok(MiddlewareOutcome::Continue)
                }),
            }],
        }
    }
    fn id(&self) -> &str {
        "sso"
    }
    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }
    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        let mut t = PluginTableSchema::new([
            ("providerId", F::string().unique().required(true)),
            ("issuer", F::string().required(true)),
            ("domain", F::string().required(true).index()),
            (
                "userId",
                F::string()
                    .references("user", "id", OnDelete::Cascade)
                    .required(true),
            ),
            ("organizationId", F::string().required(false).index()),
            ("samlConfig", F::string().required(false)),
            ("oidcConfig", F::string().required(false)),
            ("domainVerified", F::boolean().default_value(false)),
            ("revision", F::number().default_value(0)),
            ("domainVerificationToken", F::string().required(false)),
            ("tokenExpires", F::number().required(false)),
        ]);
        if let Some(m) = self.0.schema.get(TABLE) {
            for (k, f) in &m.additional_fields {
                t.fields.entry(k.clone()).or_insert(f.clone());
            }
        }
        Some(merge_schema(
            &IndexMap::from([(TABLE.into(), t)]),
            &self.0.schema,
        ))
    }
    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        use HttpMethod::*;
        let mut out = IndexMap::new();
        for (name, path, method, auth) in [
            ("registerSSOProvider", "/sso/register", Post, true),
            ("listSSOProviders", "/sso/providers", Get, true),
            ("getSSOProvider", "/sso/get-provider", Get, true),
            ("updateSSOProvider", "/sso/update-provider", Post, true),
            ("deleteSSOProvider", "/sso/delete-provider", Post, true),
            (
                "requestDomainVerification",
                "/sso/request-domain-verification",
                Post,
                true,
            ),
            ("verifyDomain", "/sso/verify-domain", Post, true),
            ("signInSSO", "/sign-in/sso", Post, false),
            ("callbackSSO", "/sso/callback/:providerId", Get, false),
            ("callbackSSOShared", "/sso/callback", Get, false),
            ("spMetadata", "/sso/saml2/sp/metadata", Get, false),
            ("acsEndpoint", "/sso/saml2/sp/acs/:providerId", Post, false),
            (
                "samlCallback",
                "/sso/saml2/callback/:providerId",
                Post,
                false,
            ),
        ] {
            if matches!(name, "requestDomainVerification" | "verifyDomain")
                && self.0.domain_verification.is_none()
            {
                continue;
            }
            let mut opts = EndpointOptions::new(method);
            opts.metadata.no_store = true;
            if auth {
                opts.middlewares.push(session_middleware())
            }
            if matches!(name, "acsEndpoint" | "samlCallback") {
                opts.metadata.allowed_media_types = vec![
                    "application/x-www-form-urlencoded".into(),
                    "application/json".into(),
                ]
            }
            let settings = self.0.clone();
            out.insert(
                name.into(),
                create_auth_endpoint(path, opts, move |ctx| {
                    let o = settings.clone();
                    Box::pin(async move {
                        if auth {
                            Ok(EndpointResponse::Json(
                                Box::pin(providers::manage(&ctx, &o, name)).await?,
                            ))
                        } else {
                            Box::pin(login::dispatch(&ctx, &o, name)).await
                        }
                    })
                }),
            );
        }
        out
    }
}
fn error(status: StatusCode, code: &str) -> Error {
    ApiError::from_status(
        status,
        Some(json!({"code":code,"message":code.replace('_'," ")})),
    )
    .into()
}
fn bad(code: &str) -> Error {
    error(StatusCode::BAD_REQUEST, code)
}
fn forbidden() -> Error {
    error(StatusCode::FORBIDDEN, "FORBIDDEN")
}
fn conflict() -> Error {
    error(StatusCode::CONFLICT, "PROVIDER_CHANGED")
}
fn string<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v[k].as_str().filter(|s| !s.trim().is_empty())
}
fn required<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    string(v, k).ok_or_else(|| bad("MISSING_FIELD"))
}
fn db(ctx: &Ctx) -> Arc<dyn DbAdapter> {
    current_adapter(&ctx.context.adapter)
}
fn record(value: Value) -> DbRecord {
    match DbValue::from(value) {
        DbValue::Object(r) => r,
        _ => DbRecord::new(),
    }
}
fn hash(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s))
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
