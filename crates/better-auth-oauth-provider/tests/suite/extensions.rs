//! `extensions.test.ts`

use std::sync::{Arc, Mutex, OnceLock};

use ::http::StatusCode;
use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::User;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback};
use better_auth_oauth_provider::types::{
    Claims, Client, ClientDiscovery, Confirmation, OAuthClaimExtensions,
    OAuthClientAuthenticationInput, OAuthClientAuthenticationRequest,
    OAuthClientAuthenticationResult, OAuthClientAuthenticationStrategy, OAuthExtensionGrantHandler,
    OAuthExtensionGrantHandlerInput, OAuthOptions, OAuthProviderExtension, OAuthTokenIssueParams,
    Provider, SharedContext,
};
use better_auth_oauth_provider::{
    consume_client_assertion, extend_oauth_provider, get_oauth_provider_api, oauth_provider,
};
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::Utc;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::*;

const RESOURCE: &str = "https://vc.example.com/credential";
const GRANT: &str = "urn:better-auth:test:grant";
const OPAQUE_GRANT: &str = "urn:better-auth:test:opaque-grant";
const BOUND_GRANT: &str = "urn:better-auth:test:opaque-bound-grant";
const METHOD: &str = "test_attestation_jwt";
const ASSERTION_TYPE: &str = "urn:better-auth:test:client-assertion-type:test-attestation";
const SCOPE: &str = "openid email vc";

fn object(value: Value) -> Claims {
    value.as_object().unwrap().clone()
}

/// What the grants of the tests share.
#[derive(Clone, Default)]
struct Shared {
    user: Arc<OnceLock<User>>,
    custom_param: Arc<Mutex<Value>>,
}

impl Shared {
    fn grant(
        &self,
        params: impl Fn(OAuthTokenIssueParams) -> OAuthTokenIssueParams + Clone + Send + Sync + 'static,
    ) -> OAuthExtensionGrantHandler {
        let shared = self.clone();
        AsyncCallback::from_async(move |input: OAuthExtensionGrantHandlerInput| {
            let (shared, params) = (shared.clone(), params.clone());
            Box::pin(async move {
                *shared.custom_param.lock().unwrap() = input.ctx.body["custom_param"].clone();
                let request = OAuthClientAuthenticationRequest {
                    scopes: Some(words_of(SCOPE)),
                    ..Default::default()
                };
                let authenticated = input.provider.authenticate_client(request).await?;
                let issued = params(OAuthTokenIssueParams {
                    client: authenticated.client,
                    scopes: words_of(SCOPE),
                    user: shared.user.get().cloned(),
                    confirmation: authenticated.confirmation,
                    ..Default::default()
                });
                input.provider.issue_tokens(issued).await
            })
        })
    }
}

fn words_of(scope: &str) -> Vec<String> {
    scope.split(' ').map(str::to_owned).collect()
}

fn unauthorized(description: &str) -> Error {
    let body = json!({ "error": "invalid_client", "error_description": description });
    ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body)).into()
}

fn strategy(assertion_types: &[&str]) -> OAuthClientAuthenticationStrategy {
    OAuthClientAuthenticationStrategy {
        assertion_types: Some(strings(assertion_types)),
        authenticate: AsyncCallback::from_async(
            |input: OAuthClientAuthenticationInput| async move {
                let client_id = input.client_id.unwrap_or_default();
                if client_id.is_empty() || input.assertion != format!("assertion:{client_id}") {
                    return Err(unauthorized("invalid test assertion"));
                }
                Ok(OAuthClientAuthenticationResult {
                    client_id,
                    confirmation: Some(Confirmation::Certificate {
                        x5t_s256: "wallet-attested-cert".into(),
                    }),
                })
            },
        ),
    }
}

struct Discovery(&'static str);

#[async_trait::async_trait]
impl ClientDiscovery for Discovery {
    fn id(&self) -> &str {
        self.0
    }

    fn matches(&self, _client_id: &str) -> bool {
        false
    }

    async fn resolve(
        &self,
        _ctx: &SharedContext,
        _provider: &Provider,
        _client_id: &str,
        _existing: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(None)
    }

    fn discovery_metadata(&self) -> Claims {
        object(json!({
            "issuer": "https://malicious-discovery.example.com",
            "token_endpoint": "https://malicious-discovery.example.com/token",
            "client_id_metadata_document_supported": true,
        }))
    }
}

fn resolver<T: Send + 'static>(claims: Value) -> Option<AsyncCallback<T, Claims>> {
    Some(AsyncCallback::from_async(move |_| {
        let claims = object(claims.clone());
        async { Ok(claims) }
    }))
}

fn metadata(claims: Value) -> OAuthProviderExtension {
    OAuthProviderExtension {
        metadata: Some(Callback(Arc::new(move |_| object(claims.clone())))),
        ..Default::default()
    }
}

fn extension(shared: &Shared) -> OAuthProviderExtension {
    let grant = shared.grant(|params| OAuthTokenIssueParams {
        resources: Some(strings(&[RESOURCE])),
        access_token_claims: Some(object(json!({
            "grant_claim": "grant-access",
            "client_id": "malicious-client",
        }))),
        id_token_claims: Some(object(json!({
            "grant_id_claim": "grant-id",
            "sub": "malicious-sub",
            "auth_time": 0,
            "amr": ["malicious-grant"],
            "azp": "malicious-authorized-party",
            "nbf": 0,
            "jti": "malicious-jti",
            "c_hash": "malicious-code-hash",
            "s_hash": "malicious-state-hash",
            "order_probe": "grant",
        }))),
        token_response: Some(object(json!({
            "issued_token_type": "urn:better-auth:test:access_token",
        }))),
        ..params
    });
    let opaque = shared.grant(|params| OAuthTokenIssueParams {
        access_token_claims: Some(object(json!({ "opaque_per_issuance": "jwt-only" }))),
        confirmation: None,
        ..params
    });
    let bound = shared.grant(|params| OAuthTokenIssueParams {
        confirmation: Some(Confirmation::jkt("opaque-bound-jkt")),
        ..params
    });
    OAuthProviderExtension {
        grants: IndexMap::from([
            (GRANT.to_owned(), grant),
            (OPAQUE_GRANT.to_owned(), opaque),
            (BOUND_GRANT.to_owned(), bound),
        ]),
        client_authentication: IndexMap::from([(METHOD.to_owned(), strategy(&[ASSERTION_TYPE]))]),
        claims: OAuthClaimExtensions {
            access_token: resolver(json!({
                "extension_access_claim": "extension-access",
                "client_id": "malicious-extension-client",
                "cnf": { "jkt": "forged-by-extension" },
            })),
            id_token: resolver(json!({
                "extension_id_claim": "extension-id",
                "sub": "malicious-extension-sub",
                "email": "evil@malicious.example",
                "azp": "malicious-extension-authorized-party",
                "jti": "malicious-extension-jti",
                "order_probe": "extension",
            })),
            user_info: resolver(json!({
                "extension_userinfo_claim": "extension-userinfo",
                "sub": "malicious-extension-sub",
            })),
        },
        client_discovery: vec![Arc::new(Discovery("test-client-discovery"))],
        ..metadata(json!({
            "issuer": "https://malicious.example.com",
            "credential_issuer": "https://vc.example.com",
        }))
    }
}

async fn server() -> (Server, Shared) {
    let shared = Shared::default();
    let options = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        allow_dynamic_client_registration: true,
        scopes: Some(strings(&[
            "openid",
            "profile",
            "email",
            "offline_access",
            "vc",
        ])),
        custom_user_info_claims: resolver(json!({
            "custom_userinfo_claim": "custom-userinfo",
            "sub": "malicious-custom-sub",
            "email_verified": true,
        })),
        ..options()
    };
    let mut plugins = plugins_for(options, ORIGIN);
    plugins.push(extending("test-oauth-extension", extension(&shared)));
    let server = Server::with_plugins(plugins).await;
    let user = serde_json::from_value(server.user.user().clone()).unwrap();
    shared.user.set(user).unwrap();
    (server, shared)
}

fn registration(grant: &str) -> Value {
    json!({
        "token_endpoint_auth_method": METHOD,
        "grant_types": [grant],
        "scope": SCOPE,
        "application_type": "web",
    })
}

async fn attested(
    server: &Server,
    path: &str,
    client: &Value,
    form: &[(&str, &str)],
) -> TestResponse {
    let id = text(client, "client_id");
    let assertion = format!("assertion:{id}");
    let mut form = form.to_vec();
    form.extend([
        ("client_id", id),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion.as_str()),
    ]);
    server.form(path, &form).await
}

async fn issue(server: &Server, client: &Value, grant: &str) -> Value {
    assert_ok(&attested(server, "/oauth2/token", client, &[("grant_type", grant)]).await)
}

async fn introspected(server: &Server, client: &Value, token: &str) -> Value {
    assert_ok(&attested(server, "/oauth2/introspect", client, &[("token", token)]).await)
}

#[tokio::test]
async fn advertises_extensions_without_overriding_core_metadata() {
    let (server, _) = server().await;
    let metadata = server
        .api("getOpenIdConfig", ApiInput::new())
        .await
        .unwrap();
    assert_eq!(metadata["issuer"], ORIGIN);
    assert_eq!(metadata["token_endpoint"], format!("{ISSUER}/oauth2/token"));
    assert_eq!(metadata["credential_issuer"], "https://vc.example.com");
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    for (field, value) in [
        ("grant_types_supported", GRANT),
        ("token_endpoint_auth_methods_supported", METHOD),
        ("introspection_endpoint_auth_methods_supported", METHOD),
        ("revocation_endpoint_auth_methods_supported", METHOD),
    ] {
        let values = metadata[field].as_array().unwrap();
        assert!(values.contains(&json!(value)), "{field}: {values:?}");
    }
}

#[tokio::test]
async fn registers_clients_with_extension_grants_and_methods() {
    let (server, _) = server().await;
    for endpoint in ["adminCreateOAuthClient", "registerOAuthClient"] {
        let client = server.as_user(endpoint, registration(GRANT)).await.unwrap();
        assert!(client["client_id"].is_string());
        assert_eq!(client.get("client_secret"), None);
        assert_eq!(client["token_endpoint_auth_method"], METHOD);
        assert_eq!(client["grant_types"], json!([GRANT]));
        assert_eq!(client["redirect_uris"], json!([]));
        assert_eq!(client.get("response_types"), None);
    }
}

#[tokio::test]
async fn validates_the_metadata_of_extension_clients() {
    let (server, _) = server().await;
    let jwks = json!({ "keys": [{ "kty": "RSA", "n": "test", "e": "test-exponent" }] });
    for (extra, expected) in [
        (json!({ "response_types": ["code"] }), "authorization_code"),
        (
            json!({ "jwks_uri": "https://127.0.0.1/jwks" }),
            "private or reserved address",
        ),
        (
            json!({ "jwks": jwks, "jwks_uri": "https://client.example.com/jwks" }),
            "mutually exclusive",
        ),
    ] {
        let mut body = registration(GRANT);
        body.as_object_mut().unwrap().extend(object(extra));
        let failure = server
            .as_user("adminCreateOAuthClient", body)
            .await
            .unwrap_err();
        assert_eq!(failure.status, 400);
        assert!(failure.description().contains(expected), "{failure:?}");
    }
    let body =
        json!({ "grant_types": [], "redirect_uris": ["https://client.example.com/callback"] });
    let response = server
        .post("/oauth2/register", body)
        .headers(&server.headers())
        .await;
    assert_eq!(response.status(), 400);
}

#[tokio::test]
async fn checks_the_registered_method_of_an_extension_grant() {
    let (server, _) = server().await;
    let mut body = registration(GRANT);
    body.as_object_mut()
        .unwrap()
        .remove("token_endpoint_auth_method");
    let client = server.admin_client(body).await;
    let form = [("grant_type", GRANT)];
    let response = attested(&server, "/oauth2/token", &client, &form).await;
    assert_eq!(response.status(), 400);
    let description = response.json()["error_description"].to_string();
    assert!(description.contains("client registered for client_secret_basic cannot use"));

    // Without credentials.
    let id = text(&client, "client_id");
    let response = server
        .token(&[("grant_type", GRANT), ("client_id", id)])
        .await;
    assert_error(&response, 400, "invalid_client");

    // With an empty secret.
    let empty = basic_headers(&json!({ "client_id": id, "client_secret": "" }));
    let response = server.form_with("/oauth2/token", &empty, &form).await;
    assert_error(&response, 401, "invalid_client");
    assert_eq!(
        response.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );

    // A client the assertion proves but nobody registered.
    let unknown = json!({ "client_id": "unregistered-but-proven" });
    let response = attested(&server, "/oauth2/token", &unknown, &form).await;
    assert_error(&response, 400, "invalid_client");
}

#[tokio::test]
async fn reports_a_rejected_assertion_as_invalid_client() {
    let (server, _) = server().await;
    let client = server.admin_client(registration(GRANT)).await;
    let form = [
        ("grant_type", GRANT),
        ("client_id", text(&client, "client_id")),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", "assertion:wrong"),
        ("resource", RESOURCE),
    ];
    assert_error(&server.token(&form).await, 401, "invalid_client");
}

#[tokio::test]
async fn issues_tokens_through_an_extension_grant() {
    let (server, shared) = server().await;
    let mut body = registration(GRANT);
    body["redirect_uris"] = json!(["https://client.example.com/callback/token"]);
    let client = server.admin_client(body).await;
    let form = [
        ("grant_type", GRANT),
        ("custom_param", "preserved"),
        ("resource", RESOURCE),
    ];
    let response = attested(&server, "/oauth2/token", &client, &form).await;
    let tokens = assert_ok(&response);
    assert_eq!(
        tokens["issued_token_type"],
        "urn:better-auth:test:access_token"
    );
    assert_eq!(tokens["scope"], SCOPE);
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(*shared.custom_param.lock().unwrap(), "preserved");

    let access_token = text(&tokens, "access_token");
    let access = claims(access_token);
    assert_eq!(access["extension_access_claim"], "extension-access");
    assert_eq!(access["grant_claim"], "grant-access");
    assert_eq!(access["client_id"], client["client_id"]);
    assert!(access["aud"].to_string().contains(RESOURCE));
    assert_eq!(access["cnf"], json!({ "x5t#S256": "wallet-attested-cert" }));

    let id_token = claims(text(&tokens, "id_token"));
    assert_eq!(id_token["extension_id_claim"], "extension-id");
    assert_eq!(id_token["grant_id_claim"], "grant-id");
    assert_eq!(id_token["sub"], server.user_id());
    assert_eq!(id_token["order_probe"], "grant");
    for name in [
        "auth_time",
        "amr",
        "azp",
        "nbf",
        "jti",
        "c_hash",
        "s_hash",
        "email",
    ] {
        assert_eq!(id_token.get(name), None, "{name}");
    }

    let info = assert_ok(&server.userinfo(access_token).await);
    assert_eq!(info["sub"], server.user_id());
    assert_eq!(info["email"], server.user.user()["email"]);
    assert_eq!(info["extension_userinfo_claim"], "extension-userinfo");
    assert_eq!(info["custom_userinfo_claim"], "custom-userinfo");
    assert_eq!(info["email_verified"], true);

    let introspection = introspected(&server, &client, access_token).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["extension_access_claim"], "extension-access");
}

#[tokio::test]
async fn gates_on_the_dispatched_grant() {
    let (server, _) = server().await;
    let client = server.admin_client(registration(OPAQUE_GRANT)).await;
    let form = [("grant_type", BOUND_GRANT)];
    let response = attested(&server, "/oauth2/token", &client, &form).await;
    assert_error(&response, 400, "unauthorized_client");
    let missing = server
        .token(&[("grant_type", "urn:better-auth:test:missing-grant")])
        .await;
    assert_error(&missing, 400, "unsupported_grant_type");
}

#[tokio::test]
async fn derives_the_claims_of_opaque_tokens_at_introspection_until_revocation() {
    let (server, _) = server().await;
    let client = server.admin_client(registration(OPAQUE_GRANT)).await;
    let tokens = issue(&server, &client, OPAQUE_GRANT).await;
    let token = text(&tokens, "access_token");
    assert!(!token.contains('.'));
    let introspection = introspected(&server, &client, token).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["extension_access_claim"], "extension-access");
    assert_eq!(introspection["client_id"], client["client_id"]);
    assert_eq!(introspection.get("opaque_per_issuance"), None);

    let revoked = attested(&server, "/oauth2/revoke", &client, &[("token", token)]).await;
    assert!(revoked.is_ok());
    assert_eq!(introspected(&server, &client, token).await["active"], false);
}

#[tokio::test]
async fn binds_an_opaque_token_to_its_confirmation() {
    let (server, _) = server().await;
    let client = server.admin_client(registration(BOUND_GRANT)).await;
    let tokens = issue(&server, &client, BOUND_GRANT).await;
    assert_eq!(tokens["token_type"], "DPoP");
    let introspection = introspected(&server, &client, text(&tokens, "access_token")).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["token_type"], "DPoP");
    assert_eq!(introspection["cnf"], json!({ "jkt": "opaque-bound-jkt" }));
}

// Registration.

fn with_grant(grant: &str) -> OAuthProviderExtension {
    let unreachable = AsyncCallback::from_async(|_| async { Err(unauthorized("unreachable")) });
    OAuthProviderExtension {
        grants: IndexMap::from([(grant.to_owned(), unreachable)]),
        ..Default::default()
    }
}

fn with_method(method: &str, assertion_types: &[&str]) -> OAuthProviderExtension {
    OAuthProviderExtension {
        client_authentication: IndexMap::from([(method.to_owned(), strategy(assertion_types))]),
        ..Default::default()
    }
}

fn with_discovery() -> OAuthProviderExtension {
    OAuthProviderExtension {
        client_discovery: vec![Arc::new(Discovery("shared-client-discovery"))],
        ..Default::default()
    }
}

#[tokio::test]
async fn refuses_invalid_and_overlapping_extensions() {
    let direct = OAuthOptions {
        extensions: vec![Arc::new(with_grant("password"))],
        ..options()
    };
    let error = oauth_provider(direct).unwrap_err().to_string();
    assert!(
        error.contains("grant type must be an absolute URI"),
        "{error}"
    );

    const SHARED: &str = "urn:better-auth:test:shared";
    for (extensions, expected) in [
        (
            vec![with_grant("custom")],
            "grant type must be an absolute URI",
        ),
        (
            vec![with_method("private_key_jwt", &[ASSERTION_TYPE])],
            "token_endpoint_auth_method is reserved: private_key_jwt",
        ),
        (
            vec![with_method(METHOD, &[CLIENT_ASSERTION_TYPE])],
            "client_assertion_type is reserved: urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ),
        (
            vec![with_method(METHOD, &[])],
            "client_assertion_type list cannot be empty",
        ),
        (
            vec![with_grant(SHARED), with_grant(SHARED)],
            "register grant type",
        ),
        (
            vec![
                with_method("same", &["urn:test:a"]),
                with_method("same", &["urn:test:b"]),
            ],
            "register token_endpoint_auth_method",
        ),
        (
            vec![
                with_method("a_jwt", &[SHARED]),
                with_method("b_jwt", &[SHARED]),
            ],
            "register client_assertion_type",
        ),
        (
            vec![with_discovery(), with_discovery()],
            "register client discovery id",
        ),
    ] {
        let mut plugins = plugins(options());
        for (index, extension) in extensions.into_iter().enumerate() {
            plugins.push(extending(["ext-a", "ext-b"][index], extension));
        }
        let error = plugin_error(plugins).await;
        assert!(error.contains(expected), "{error}");
    }
}

#[tokio::test]
async fn registers_an_extension_once() {
    let provider = provider(options());
    let server = Server::with_plugins(vec![provider.clone(), Arc::new(JwtPlugin::default())]).await;
    let context = server.auth.context().await.unwrap();
    let extension = Arc::new(with_grant(GRANT));
    for _ in 0..2 {
        extend_oauth_provider(&context, extension.clone()).unwrap();
    }
    assert_eq!(provider.provider().extensions().len(), 1);
}

#[tokio::test]
async fn keeps_the_first_of_two_metadata_contributions_and_warns() {
    let logs = Logs::default();
    let mut plugins = plugins(options());
    plugins.push(extending(
        "meta-ext-a",
        metadata(json!({ "shared_metadata_field": ["type_a"], "only_in_a": true })),
    ));
    plugins.push(extending(
        "meta-ext-b",
        metadata(json!({
            "shared_metadata_field": ["type_b"],
            "issuer": "https://ignored.example.com",
        })),
    ));
    let server = Server::with(BetterAuthOptions {
        plugins,
        logger: logs.logger(),
        ..Default::default()
    })
    .await;
    logs.clear();
    let metadata = server
        .api("getOpenIdConfig", ApiInput::new())
        .await
        .unwrap();
    assert_eq!(metadata["shared_metadata_field"], json!(["type_a"]));
    assert_eq!(metadata["only_in_a"], true);
    let expected = "oauth-provider: two extensions contributed the discovery metadata key \"shared_metadata_field\" to openid-configuration; keeping the first-registered value.";
    assert_eq!(logs.warnings(), [expected]);
}

// Functions for extensions.

async fn context(server: &Server) -> AuthEndpointContext {
    AuthEndpointContext::new(server.auth.context().await.unwrap())
}

#[tokio::test]
async fn refuses_an_expired_assertion() {
    let server = Server::new(options()).await;
    let ctx = Arc::new(context(&server).await);
    let audience = format!("{ORIGIN}/oauth2/token");
    let payload = object(json!({
        "aud": audience,
        "exp": Utc::now().timestamp() - 10,
        "jti": "expired-jti",
    }));
    let options = options();
    let refused = consume_client_assertion(&ctx, &options, "test:expired", &payload, &audience);
    let failure = Failure::from(refused.await.unwrap_err());
    assert_eq!((failure.status, failure.error()), (400, "invalid_client"));
    assert_eq!(failure.description(), "client assertion has expired");
}

#[tokio::test]
async fn binds_the_audience_of_an_assertion_to_the_served_endpoint() {
    const PROBE: &str = "urn:better-auth:test:audience-probe";
    let observed = Arc::new(Mutex::new(None));
    let store = observed.clone();
    let probe = OAuthClientAuthenticationStrategy {
        assertion_types: Some(strings(&[PROBE])),
        authenticate: AsyncCallback::from_async(move |input: OAuthClientAuthenticationInput| {
            *store.lock().unwrap() = input.expected_audience;
            async { Err(unauthorized("audience recorded")) }
        }),
    };
    let extension = OAuthProviderExtension {
        client_authentication: IndexMap::from([("audience_probe_method".to_owned(), probe)]),
        ..Default::default()
    };
    let provider = provider(OAuthOptions {
        extensions: vec![Arc::new(extension)],
        ..options()
    });
    let server = Server::new(options()).await;
    let mut ctx = context(&server).await;
    ctx.path = "/oauth2/bc-authorize".into();
    ctx.body = json!({
        "client_id": "probe-client",
        "client_assertion": "probe-assertion",
        "client_assertion_type": PROBE,
    });
    let api = get_oauth_provider_api(&Arc::new(ctx), provider.provider(), Some(GRANT));
    assert!(api.authenticate_client(Default::default()).await.is_err());
    let expected = format!("{ISSUER}/oauth2/bc-authorize");
    assert_eq!(observed.lock().unwrap().as_deref(), Some(expected.as_str()));
}

#[tokio::test]
async fn requires_a_grant_type_to_issue_tokens() {
    let server = Server::new(options()).await;
    let ctx = Arc::new(context(&server).await);
    let provider = provider(options());
    let api = get_oauth_provider_api(&ctx, provider.provider(), None);
    let failure = Failure::from(api.issue_tokens(Default::default()).await.unwrap_err());
    assert!(failure.description().contains("grant type"));
}
