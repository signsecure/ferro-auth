//! `metadata.test.ts`

use std::sync::Arc;

use ::http::{Method, StatusCode};
use async_trait::async_trait;
use better_auth::api::ApiInput;
use better_auth_core::error::Result;
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, AuthRequest, BaseUrlConfig, BaseUrlProtocol, BetterAuthOptions,
    Callback, DynamicBaseUrlConfig, Plugin,
};
use better_auth_oauth_provider::types::{
    AdvertisedMetadata, Claims, Client, ClientDiscovery, OAuthClientAuthenticationStrategy,
    OAuthMetadataExtensionInput, OAuthOptions, OAuthProviderExtension, Provider, SharedContext,
};
use better_auth_oauth_provider::{
    oauth_provider, oauth_provider_auth_server_metadata, oauth_provider_open_id_config_metadata,
    oauth_provider_resource_client,
};
use better_auth_oauth2::DPOP_SIGNING_ALGORITHMS;
use better_auth_plugins_auth::jwt::{Algorithm, JwtPlugin};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::*;

const CONFIDENTIAL: [&str; 3] = [
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
];
const BASE_CLAIMS: [&str; 14] = [
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "sid",
    "scope",
    "azp",
    "name",
    "picture",
    "given_name",
    "family_name",
    "email",
    "email_verified",
];
const AUTH_SERVER: &str = "/.well-known/oauth-authorization-server";
const OPENID: &str = "/.well-known/openid-configuration";

fn registering() -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        ..options()
    }
}

/// The OpenID and the authorization server documents.
async fn documents(server: &Server) -> (Value, Value) {
    let openid = server.api("getOpenIdConfig", ApiInput::new()).await;
    let oauth = server.api("getOAuthServerConfig", ApiInput::new()).await;
    (openid.unwrap(), oauth.unwrap())
}

async fn documents_of(options: OAuthOptions) -> (Value, Value) {
    documents(&Server::new(options).await).await
}

#[track_caller]
fn assert_contains(document: &Value, expected: &Value) {
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(&document[name], value, "{name}");
    }
}

fn shared_members() -> Value {
    let endpoint = |path: &str| format!("{ISSUER}{path}");
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": endpoint("/oauth2/authorize"),
        "token_endpoint": endpoint("/oauth2/token"),
        "jwks_uri": endpoint("/jwks"),
        "registration_endpoint": endpoint("/oauth2/register"),
        "introspection_endpoint": endpoint("/oauth2/introspect"),
        "revocation_endpoint": endpoint("/oauth2/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"],
        "token_endpoint_auth_methods_supported": CONFIDENTIAL,
        "introspection_endpoint_auth_methods_supported": CONFIDENTIAL,
        "revocation_endpoint_auth_methods_supported": CONFIDENTIAL,
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
    })
}

#[tokio::test]
async fn describes_an_openid_provider() {
    let (openid, oauth) = documents_of(registering()).await;
    assert_contains(&openid, &shared_members());
    assert_contains(
        &openid,
        &json!({
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "dpop_signing_alg_values_supported": DPOP_SIGNING_ALGORITHMS,
            "claims_supported": BASE_CLAIMS,
            "claims_parameter_supported": true,
            "request_parameter_supported": false,
            "request_uri_parameter_supported": false,
            "userinfo_endpoint": format!("{ISSUER}/oauth2/userinfo"),
            "subject_types_supported": ["public"],
            "acr_values_supported": ["0"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "end_session_endpoint": format!("{ISSUER}/oauth2/end-session"),
            "prompt_values_supported": ["login", "consent", "create", "select_account", "none"],
        }),
    );
    assert_contains(&oauth, &openid);
}

#[tokio::test]
async fn describes_an_authorization_server_without_openid() {
    let scopes = Some(strings(&["create:test"]));
    let server = Server::new(OAuthOptions {
        scopes,
        ..registering()
    })
    .await;
    let refused = server.api("getOpenIdConfig", ApiInput::new()).await;
    assert_eq!(refused.unwrap_err().status, 404);
    let oauth = server
        .api("getOAuthServerConfig", ApiInput::new())
        .await
        .unwrap();
    assert_contains(&oauth, &shared_members());
    assert_eq!(oauth["scopes_supported"], json!(["create:test"]));
}

fn advertising(methods: &[&str], options: OAuthOptions) -> OAuthOptions {
    OAuthOptions {
        advertised_metadata: Some(AdvertisedMetadata {
            token_endpoint_auth_methods_supported: Some(strings(methods)),
            ..Default::default()
        }),
        ..options
    }
}

struct NoDiscovery;

#[async_trait]
impl ClientDiscovery for NoDiscovery {
    fn id(&self) -> &str {
        "test-client-discovery"
    }

    fn matches(&self, _: &str) -> bool {
        false
    }

    async fn resolve(
        &self,
        _: &SharedContext,
        _: &Provider,
        _: &str,
        _: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(None)
    }
}

fn discovering() -> OAuthOptions {
    let extension = OAuthProviderExtension {
        client_discovery: vec![Arc::new(NoDiscovery)],
        ..Default::default()
    };
    OAuthOptions {
        extensions: vec![Arc::new(extension)],
        ..registering()
    }
}

fn unauthenticated(options: OAuthOptions) -> OAuthOptions {
    OAuthOptions {
        allow_unauthenticated_client_registration: true,
        ..options
    }
}

#[tokio::test]
async fn lists_the_methods_of_the_token_endpoint() {
    let with_none: Vec<&str> = [&["none"][..], &CONFIDENTIAL].concat();
    let revocation = |has_none: bool| match has_none {
        true => with_none.clone(),
        false => CONFIDENTIAL.to_vec(),
    };
    let ordered = ["private_key_jwt", "none"];
    for (options, token, has_none) in [
        (advertising(&with_none, registering()), &with_none[..], true),
        (
            advertising(&ordered, unauthenticated(registering())),
            &ordered[..],
            true,
        ),
        (
            advertising(&CONFIDENTIAL, unauthenticated(discovering())),
            &CONFIDENTIAL[..],
            false,
        ),
        (unauthenticated(registering()), &with_none[..], true),
        (discovering(), &with_none[..], true),
    ] {
        let (openid, oauth) = documents_of(options).await;
        for document in [openid, oauth] {
            assert_contains(
                &document,
                &json!({
                    "token_endpoint_auth_methods_supported": token,
                    "introspection_endpoint_auth_methods_supported": CONFIDENTIAL,
                    "revocation_endpoint_auth_methods_supported": revocation(has_none),
                }),
            );
        }
    }
}

#[tokio::test]
async fn does_not_open_registration_by_advertising_public_clients() {
    let methods = [&["none"][..], &CONFIDENTIAL].concat();
    let server = Server::new(advertising(&methods, registering())).await;
    let body = json!({ "redirect_uris": ["https://example.com/callback"] });
    let input = ApiInput::new().body(body);
    let refused = server.api("registerOAuthClient", input).await;
    assert_eq!(refused.unwrap_err().status, 401);
}

#[tokio::test]
async fn refuses_unusable_advertised_methods() {
    let prefix = "advertisedMetadata.token_endpoint_auth_methods_supported";
    let unknown = advertising(&["none", "client_secret_jwt"], registering());
    let server = Server::new(unknown).await;
    let error = server
        .api("getOpenIdConfig", ApiInput::new())
        .await
        .unwrap_err();
    let message = error.body["message"].as_str().unwrap_or_default();
    let expected =
        format!("{prefix} client_secret_jwt is not a supported token endpoint auth method");
    assert!(message.contains(&expected), "{error:?}");

    for (methods, problem) in [
        (&[][..], "cannot be empty"),
        (
            &["none", "client_secret_basic", "none"],
            "lists none more than once",
        ),
    ] {
        let error = plugin_error(plugins_or_error(advertising(methods, options()))).await;
        assert!(error.contains(&format!("{prefix} {problem}")), "{error}");
    }
}

/// The plugins, or a plugin that reports why the options are refused.
fn plugins_or_error(options: OAuthOptions) -> Vec<Arc<dyn Plugin>> {
    match oauth_provider(options) {
        Ok(plugin) => vec![Arc::new(plugin), Arc::new(JwtPlugin::default())],
        Err(error) => vec![Arc::new(Refused(error.to_string()))],
    }
}

struct Refused(String);

#[async_trait]
impl Plugin for Refused {
    fn id(&self) -> &str {
        "refused"
    }

    async fn init(
        &self,
        _: &better_auth_core::types::AuthContext,
    ) -> Result<better_auth_core::types::PluginInit> {
        Err(better_auth_core::error::Error::msg(self.0.clone()))
    }
}

#[tokio::test]
async fn accepts_the_methods_of_extensions() {
    let attest = || OAuthProviderExtension {
        client_authentication: IndexMap::from([(
            "attest_jwt".to_owned(),
            OAuthClientAuthenticationStrategy {
                assertion_types: Some(strings(&["urn:example:params:oauth:attest"])),
                authenticate: AsyncCallback::from_async(|_| async {
                    unreachable!("no client authenticates")
                }),
            },
        )]),
        ..Default::default()
    };
    let mut plugins = plugins(advertising(&["none", "attest_jwt"], options()));
    plugins.push(extending("attest-plugin", attest()));
    let (openid, _) = documents(&Server::with_plugins(plugins).await).await;
    let methods = &openid["token_endpoint_auth_methods_supported"];
    assert_eq!(*methods, json!(["none", "attest_jwt"]));

    let direct = OAuthOptions {
        extensions: vec![Arc::new(attest())],
        ..registering()
    };
    let (openid, _) = documents_of(advertising(&["attest_jwt"], direct)).await;
    let methods = &openid["token_endpoint_auth_methods_supported"];
    assert_eq!(*methods, json!(["attest_jwt"]));
}

#[tokio::test]
async fn serves_the_documents_at_their_well_known_urls() {
    let server = Server::new(registering()).await;
    let appended = format!("{ISSUER}{AUTH_SERVER}");
    let inserted = format!("{ORIGIN}{AUTH_SERVER}/api/auth");
    let openid = format!("{ISSUER}{OPENID}");
    for url in [&appended, &inserted, &openid] {
        let response = server.get(url).await;
        assert_eq!(assert_ok(&response)["issuer"], ISSUER, "{url}");
        let response = server.request(Method::POST, url).await;
        assert_eq!(response.status(), 405, "{url}");
        assert_eq!(response.header("allow"), Some("GET, HEAD"), "{url}");
    }
    for url in [&appended, &inserted] {
        let response = server.request(Method::HEAD, url).await;
        assert_eq!(
            (response.status(), response.text().as_str()),
            (200, ""),
            "{url}"
        );
    }

    let scoped = Server::new(OAuthOptions {
        scopes: Some(strings(&["create:test"])),
        ..registering()
    })
    .await;
    let document = assert_ok(&scoped.get(&appended).await);
    let registration = format!("{ISSUER}/oauth2/register");
    assert_eq!(document["registration_endpoint"], registration);
}

#[tokio::test]
async fn skips_trailing_slashes_only_when_configured() {
    let url = format!("{ORIGIN}{AUTH_SERVER}/api/auth/");
    let server = Server::new(registering()).await;
    assert_eq!(server.get(&url).await.status(), 404);
    let server = Server::with(BetterAuthOptions {
        advanced: AdvancedOptions {
            skip_trailing_slashes: Some(true),
            ..Default::default()
        },
        plugins: plugins(registering()),
        ..Default::default()
    })
    .await;
    assert_eq!(assert_ok(&server.get(&url).await)["issuer"], ISSUER);
}

#[tokio::test]
async fn follows_the_jwt_plugin() {
    let without = OAuthOptions {
        disable_jwt_plugin: true,
        ..registering()
    };
    let server = Server::with_plugins(vec![provider(without)]).await;
    let (openid, oauth) = documents(&server).await;
    assert_contains(
        &openid,
        &json!({
            "backchannel_logout_supported": false,
            "backchannel_logout_session_supported": false,
            "id_token_signing_alg_values_supported": ["HS256"],
        }),
    );
    assert_contains(&oauth, &openid);

    let remote = "http://example.com/.well-known/openid-configuration";
    let jwt = JwtPlugin {
        remote_url: Some(remote.into()),
        algorithm: Some(Algorithm::ES256),
        ..Default::default()
    };
    let server = Server::with_plugins(vec![provider(registering()), Arc::new(jwt)]).await;
    let (openid, oauth) = documents(&server).await;
    assert_eq!(openid["jwks_uri"], remote);
    assert_eq!(
        openid["id_token_signing_alg_values_supported"],
        json!(["ES256"])
    );
    assert_contains(&oauth, &openid);
}

/// Adds the same members to both documents.
struct Contributing(Claims);

#[async_trait]
impl ClientDiscovery for Contributing {
    fn id(&self) -> &str {
        "contributing"
    }

    fn matches(&self, _: &str) -> bool {
        false
    }

    async fn resolve(
        &self,
        _: &SharedContext,
        _: &Provider,
        _: &str,
        _: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(None)
    }

    fn discovery_metadata(&self) -> Claims {
        self.0.clone()
    }
}

#[tokio::test]
async fn nothing_else_advertises_what_the_provider_disabled() {
    // Every member the provider can set.
    let (openid, oauth) = documents_of(OAuthOptions {
        pairwise_secret: Some("test-pairwise-secret-key-32chars!!".into()),
        ..registering()
    })
    .await;
    let members = [openid, oauth].map(object).into_iter().flatten();
    let mut contributed: Claims = members.map(|(name, _)| (name, "injected".into())).collect();
    for name in ["registration_endpoint", "jwks_uri", "end_session_endpoint"] {
        assert!(contributed.contains_key(name), "{name}");
    }
    contributed.insert("service_documentation".into(), "added".into());

    let logs = Logs::default();
    let extension = |is_discovery: bool| {
        let contributed = contributed.clone();
        if is_discovery {
            return OAuthProviderExtension {
                client_discovery: vec![Arc::new(Contributing(contributed))],
                ..Default::default()
            };
        }
        let metadata = move |_: &OAuthMetadataExtensionInput<'_>| contributed.clone();
        OAuthProviderExtension {
            metadata: Some(Callback(Arc::new(metadata))),
            ..Default::default()
        }
    };
    for is_discovery in [false, true] {
        logs.clear();
        let server = Server::with(BetterAuthOptions {
            plugins: vec![provider(OAuthOptions {
                disable_jwt_plugin: true,
                extensions: vec![Arc::new(extension(is_discovery))],
                ..options()
            })],
            logger: logs.logger(),
            ..Default::default()
        })
        .await;
        let (openid, oauth) = documents(&server).await;
        for document in [openid, oauth] {
            for name in ["registration_endpoint", "jwks_uri"] {
                assert_eq!(document.get(name), None, "{name}");
            }
            assert!(!document.to_string().contains("injected"), "{document}");
            assert_eq!(document["service_documentation"], "added");
        }
        let has_warning = logs
            .warnings()
            .iter()
            .any(|warning| warning.contains("\"registration_endpoint\""));
        assert_eq!(has_warning, !is_discovery);
    }
}

#[tokio::test]
async fn omits_the_registration_endpoint_unless_it_is_enabled() {
    let (openid, oauth) = documents_of(options()).await;
    for document in [openid, oauth] {
        assert_eq!(document.get("registration_endpoint"), None);
    }
}

#[tokio::test]
async fn uses_advertised_scopes_and_claims() {
    let custom = [&BASE_CLAIMS[..], &["http://example.com/roles"]].concat();
    let few = ["sub", "iss", "aud", "exp", "iat", "scope"];
    for (scopes, claims) in [(Some(&["email"][..]), &few[..]), (None, &custom[..])] {
        let (openid, oauth) = documents_of(OAuthOptions {
            advertised_metadata: Some(AdvertisedMetadata {
                scopes_supported: scopes.map(strings),
                claims_supported: Some(strings(claims)),
                ..Default::default()
            }),
            ..registering()
        })
        .await;
        assert_eq!(openid["claims_supported"], json!(claims));
        if let Some(scopes) = scopes {
            assert_eq!(openid["scopes_supported"], json!(scopes));
        }
        assert_contains(&oauth, &openid);
    }
}

#[tokio::test]
async fn refuses_inconsistent_scopes() {
    let unknown = OAuthOptions {
        advertised_metadata: Some(AdvertisedMetadata {
            scopes_supported: Some(strings(&["create:test"])),
            ..Default::default()
        }),
        ..options()
    };
    let without_openid = OAuthOptions {
        scopes: Some(strings(&["profile", "email"])),
        require_open_id: true,
        ..options()
    };
    for (options, expected) in [
        (
            unknown,
            "advertisedMetadata.scopes_supported create:test not found in scopes",
        ),
        (without_openid, "requireOpenId requires openid in scopes"),
    ] {
        let error = plugin_error(plugins_or_error(options)).await;
        assert!(error.contains(expected), "{error}");
    }
}

#[tokio::test]
async fn resolves_the_base_url_of_each_request() {
    let host = "tenant.example.com";
    let server = Server::without_user(BetterAuthOptions {
        base_url: Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: strings(&[host]),
            protocol: Some(BaseUrlProtocol::Https),
            fallback: Some("https://fallback.example.com".into()),
        })),
        plugins: plugins(options()),
        ..Default::default()
    })
    .await;
    let request = |path: &str| -> AuthRequest {
        let url = format!("https://{host}{path}");
        let request = ::http::Request::builder().uri(url).header("host", host);
        request.body(Default::default()).unwrap()
    };
    let auth = &server.auth;
    for response in [
        oauth_provider_auth_server_metadata(auth, request(AUTH_SERVER), None).await,
        oauth_provider_open_id_config_metadata(auth, request(OPENID), None).await,
    ] {
        let response = response.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["issuer"], format!("https://{host}/api/auth"));
    }
}

const RESOURCE: &str = "https://myapi.example.com";

#[tokio::test]
async fn describes_protected_resources() {
    let options = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        scopes: Some(strings(&[
            "openid",
            "profile",
            "email",
            "offline_access",
            "read:posts",
        ])),
        ..options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = oauth_provider_resource_client(Some(server.auth.clone()));
    let external = "https://auth.example.com";
    let other = "https://admin.example.com";
    for (overrides, external_scopes, expected) in [
        (
            json!({ "resource": RESOURCE }),
            &[][..],
            Some(json!({
                "resource": RESOURCE,
                "authorization_servers": [ORIGIN],
                "dpop_signing_alg_values_supported": DPOP_SIGNING_ALGORITHMS,
            })),
        ),
        (
            json!({
                "resource": "https://another-api.example.com",
                "authorization_servers": [other],
            }),
            &[],
            Some(json!({
                "resource": "https://another-api.example.com",
                "authorization_servers": [other],
            })),
        ),
        (
            json!({ "resource": RESOURCE, "scopes_supported": ["openid"] }),
            &[],
            None,
        ),
        (
            json!({ "resource": RESOURCE, "scopes_supported": ["read:posts"] }),
            &[],
            Some(json!({
                "resource": RESOURCE,
                "authorization_servers": [ORIGIN],
                "scopes_supported": ["read:posts"],
            })),
        ),
        (
            json!({ "resource": RESOURCE, "scopes_supported": ["write:posts"] }),
            &[],
            None,
        ),
        (
            json!({
                "resource": RESOURCE,
                "authorization_servers": [ORIGIN, external],
                "scopes_supported": ["read:posts", "write:posts"],
            }),
            &["write:posts"],
            Some(json!({
                "resource": RESOURCE,
                "authorization_servers": [ORIGIN, external],
                "scopes_supported": ["read:posts", "write:posts"],
            })),
        ),
    ] {
        let overrides = overrides.as_object().unwrap().clone();
        let scopes = (!external_scopes.is_empty()).then(|| strings(external_scopes));
        let metadata = client
            .get_protected_resource_metadata(overrides, scopes.as_deref())
            .await;
        match expected {
            Some(expected) => {
                assert_contains(&metadata.unwrap().into(), &expected);
            }
            None => assert!(metadata.is_err()),
        }
    }
}

#[tokio::test]
async fn lets_public_clients_revoke_the_tokens_it_promises() {
    let server = Server::new(unauthenticated(registering())).await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none",
        "application_type": "native",
        "client_name": "repro",
    });
    let registered = server.post("/oauth2/register", body).await;
    assert_eq!(registered.status(), 201, "{}", registered.text());
    let client = registered.json();
    assert_eq!(client["token_endpoint_auth_method"], "none");
    assert_eq!(client.get("client_secret"), None);
    let tokens = server.tokens(&client, "openid", &[]).await;
    assert_eq!(tokens["token_type"], "Bearer");
    let token = text(&tokens, "access_token");
    assert_eq!(server.userinfo(token).await.status(), 200);
    let form = [("token", token)];
    let revoked = server.form_as(&client, "/oauth2/revoke", &form).await;
    assert_eq!(revoked.status(), 200);
    assert_eq!(server.userinfo(token).await.status(), 401);

    let document = assert_ok(&server.get(AUTH_SERVER).await);
    for endpoint in ["token", "revocation"] {
        let methods = &document[format!("{endpoint}_endpoint_auth_methods_supported")];
        assert!(methods.as_array().unwrap().contains(&json!("none")));
    }
}
