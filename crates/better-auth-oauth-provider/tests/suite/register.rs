//! `register.test.ts`

use std::sync::{Arc, Mutex};

use ::http::{HeaderMap, StatusCode};
use better_auth::test_utils::TestResponse;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{AsyncCallback, Plugin};
use better_auth_oauth_provider::types::{
    ClientReferenceInput, DefaultApplicationType, InitialAccessTokenAuthorization,
    InitialAccessTokenInput, OAuthOptions, Provider,
};
use better_auth_oauth_provider::{
    RegistrationSource, check_oauth_client, oauth_to_schema, schema_to_oauth,
};
use better_auth_plugins_auth::bearer::BearerPlugin;
use better_auth_plugins_org::organization::organization;
use serde_json::{Value, json};

use super::common::*;

const REDIRECT: &str = "https://rp.example.com/api/auth/callback/test";
const RESOURCE: &str = "https://api.example.com/dcr-dedupe";
const SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "offline_access",
    "create:test",
    "delete:test",
];
const CURSOR: &str = "cursor://anysphere.cursor-mcp/oauth/callback";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

fn dynamic() -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        ..options()
    }
}

/// Lets everyone register clients.
fn open() -> OAuthOptions {
    OAuthOptions {
        allow_unauthenticated_client_registration: true,
        ..dynamic()
    }
}

async fn server() -> Server {
    Server::new(OAuthOptions {
        resources: vec![RESOURCE.into()],
        client_registration_allowed_resources: Some(vec![RESOURCE.into()]),
        scopes: Some(strings(&SCOPES)),
        ..dynamic()
    })
    .await
}

async fn register_with(server: &Server, headers: &HeaderMap, body: Value) -> TestResponse {
    server.post("/oauth2/register", body).headers(headers).await
}

/// Registers a client as the user.
async fn register(server: &Server, body: Value) -> TestResponse {
    register_with(server, &server.headers(), body).await
}

/// Registers a client without a session.
async fn register_anonymous(server: &Server, body: Value) -> TestResponse {
    register_with(server, &HeaderMap::new(), body).await
}

#[track_caller]
fn assert_registered(response: &TestResponse) -> Value {
    let client = assert_ok(response);
    assert_eq!(response.status(), 201);
    assert_ne!(text(&client, "client_id"), "");
    client
}

/// The members of `expected` equal those of `actual`.
#[track_caller]
fn assert_contains(actual: &Value, expected: &Value) {
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(&actual[name], value, "{name}");
    }
}

#[tokio::test]
async fn needs_a_body_and_a_user() {
    let server = server().await;
    let request = server.request(::http::Method::POST, "/oauth2/register");
    assert_eq!(request.headers(&server.headers()).await.status(), 400);
    // Someone without a session learns nothing about their metadata.
    for body in [
        json!({ "redirect_uris": [REDIRECT] }),
        json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "not_a_real_method" }),
    ] {
        assert_eq!(register_anonymous(&server, body).await.status(), 401);
    }
}

#[tokio::test]
async fn registers_a_client_with_defaults() {
    let server = server().await;
    let body = json!({ "redirect_uris": [REDIRECT], "scope": "openid" });
    let client = assert_registered(&register(&server, body).await);
    assert_eq!(client["user_id"], server.user_id());
    assert!(client["client_secret"].is_string());
    // The client may ask for all scopes later.
    assert_eq!(client["scope"], SCOPES.join(" "));
    let id = text(&client, "client_id");
    let stored = server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap();
    assert_eq!(stored["scopes"], json!(SCOPES));

    let body = json!({
        "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none",
    });
    let client = assert_registered(&register(&server, body).await);
    let expected = json!({ "application_type": "web", "token_endpoint_auth_method": "none" });
    assert_contains(&client, &expected);
    let id = text(&client, "client_id");
    let stored = server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap();
    let expected = json!({ "applicationType": "web", "tokenEndpointAuthMethod": "none" });
    assert_contains(&stored, &expected);
    for (record, name) in [
        (&client, "client_secret"),
        (&client, "public"),
        (&client, "type"),
        (&stored, "public"),
        (&stored, "type"),
    ] {
        assert_eq!(record.get(name), None, "{name}");
    }
}

#[tokio::test]
async fn combines_default_and_allowed_scopes() {
    let server = Server::new(OAuthOptions {
        scopes: Some(strings(&["openid", "read", "write", "admin"])),
        client_registration_default_scopes: Some(strings(&["openid", "read", "read"])),
        client_registration_allowed_scopes: Some(strings(&["write", "read"])),
        ..open()
    })
    .await;
    let register = |scope: &'static str| {
        register_anonymous(
            &server,
            json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "scope": scope,
            }),
        )
    };
    let client = assert_registered(&register("read").await);
    assert_eq!(client["scope"], "openid read write");
    assert_eq!(register("admin").await.status(), 400);
}

#[tokio::test]
async fn keeps_metadata_but_not_what_the_server_decides() {
    let server = server().await;
    let sent = json!({
        "client_name": "accept name",
        "client_uri": "https://example.com/ok",
        "logo_uri": "https://example.com/logo.png",
        "contacts": ["test@example.com"],
        "tos_uri": "https://example.com/terms",
        "policy_uri": "https://example.com/policy",
        "software_id": "custom-software-id",
        "software_version": "custom-v1",
        "software_statement": "custom software statement",
        "redirect_uris": ["https://example.com/callback"],
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
        "response_types": ["code"],
        "application_type": "web",
    });
    let mut body = sent.clone();
    body.as_object_mut().unwrap().extend(object(json!({
        "client_id": "bad-actor",
        "client_secret": "bad-actor",
        "client_secret_expires_at": 0,
        "scope": "create:test delete:test",
        "user_id": "bad-actor",
        "client_id_issued_at": chrono::Utc::now().timestamp(),
        "disabled": false,
    })));
    let client = assert_registered(&register(&server, body).await);
    assert_contains(&client, &sent);
    for name in ["client_id", "client_secret", "user_id"] {
        assert!(client[name].is_string(), "{name}");
        assert_ne!(client[name], "bad-actor", "{name}");
    }
    assert_eq!(client["client_secret_expires_at"], 0);
    assert_eq!(client["scope"], SCOPES.join(" "));
    assert!(client["client_id_issued_at"].is_number());
    for name in ["jwks", "jwks_uri", "public", "type"] {
        assert_eq!(client.get(name), None, "{name}");
    }
    assert_ne!(client["disabled"], true);

    let name = "  Deliberately Spaced Client  ";
    let body = json!({ "client_name": name, "redirect_uris": ["https://example.com/callback"] });
    let client = assert_registered(&register(&server, body).await);
    assert_eq!(client["client_name"], name);
    let id = text(&client, "client_id");
    let stored = server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap();
    assert_eq!(stored["name"], name);
}

#[tokio::test]
async fn refuses_an_unsupported_response_type() {
    let server = server().await;
    let body = json!({ "response_types": ["token"], "redirect_uris": [REDIRECT] });
    assert_eq!(register(&server, body).await.status(), 400);
}

#[tokio::test]
async fn links_requested_resources_once() {
    let server = server().await;
    let body = json!({ "redirect_uris": [REDIRECT], "resources": [RESOURCE, RESOURCE] });
    let client = assert_registered(&register(&server, body).await);
    let links = server.records("oauthClientResource").await;
    let id = &client["client_id"];
    assert_eq!(
        links.iter().filter(|link| link["clientId"] == *id).count(),
        1
    );

    let body = json!({ "redirect_uris": [REDIRECT], "resources": ["not-a-uri"] });
    assert_error(&register(&server, body).await, 400, "invalid_target");
}

#[tokio::test]
async fn stores_configured_resources_before_it_checks_them() {
    let identifier = "https://api.example.com/dcr-lazy-seed";
    // The resource is not stored when the server starts, only on first use.
    let server = Server::new(OAuthOptions {
        resources: vec![identifier.into()],
        client_registration_allowed_resources: Some(vec![identifier.into()]),
        ..dynamic()
    })
    .await;
    let body = json!({ "redirect_uris": [REDIRECT], "resources": [identifier] });
    let client = assert_registered(&register(&server, body).await);
    assert_eq!(client["resources"], json!([identifier]));
    let stored = server
        .record("oauthResource", &[("identifier", identifier)])
        .await;
    assert!(stored.is_some());
}

#[tokio::test]
async fn returns_custom_metadata_of_managed_clients() {
    let server = server().await;
    let client = server
        .admin_client(json!({
            "redirect_uris": [REDIRECT],
            "metadata": { "foo": "bar", "nested": { "key": "value" } },
            "customField": "value2",
        }))
        .await;
    assert!(client["client_id"].is_string() && client["client_secret"].is_string());
    assert_contains(
        &client,
        &json!({ "foo": "bar", "nested": { "key": "value" } }),
    );
    assert_eq!(client.get("customField"), None);
}

#[tokio::test]
async fn refuses_unusable_keys() {
    let server = server().await;
    let array = json!([{ "kty": "RSA", "n": "modulus", "e": "AQAB" }]);
    for jwks in [array.clone(), json!({ "keys": [] })] {
        let body = json!({
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks,
        });
        assert_eq!(register(&server, body).await.status(), 400, "{jwks}");
    }
    let body = json!({
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": array,
    });
    server
        .as_user("adminCreateOAuthClient", body)
        .await
        .unwrap_err();

    for key in [
        json!({ "kty": "oct", "k": "secret-key" }),
        json!({ "kty": "RSA", "n": "test", "e": "test-exponent", "d": "private-exponent" }),
        json!({}),
        json!({ "use": "sig" }),
        json!({ "kty": "RSA", "n": "test" }),
        json!({ "kty": "EC", "crv": "P-256", "x": "test" }),
        json!({ "kty": "OKP", "crv": "Ed25519" }),
        json!({ "kty": "unsupported", "n": "test", "e": "test-exponent" }),
        json!({ "kty": "RSA", "n": "test", "e": "AQAB", "alg": "HS256" }),
        json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "RS256" }),
        json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "ES384" }),
        json!({ "kty": "OKP", "crv": "Ed448", "x": "x", "alg": "EdDSA" }),
    ] {
        let body = json!({ "redirect_uris": [REDIRECT], "jwks": { "keys": [key] } });
        assert_eq!(register(&server, body).await.status(), 400, "{key}");
    }
}

async fn check(client: Value, source: RegistrationSource) -> Result<(), Failure> {
    let provider: Provider = provider(options()).provider().clone();
    check_oauth_client(None, &provider, &object(client), &source)
        .await
        .map_err(Failure::from)
}

#[tokio::test]
async fn refuses_key_addresses_with_credentials_or_a_fragment() {
    for (uri, expected) in [
        (
            "https://user:password@example.com/.well-known/jwks.json",
            "credentials",
        ),
        ("https://example.com/.well-known/jwks.json#keys", "fragment"),
    ] {
        let client = json!({
            "client_id": "jwks-uri-client",
            "redirect_uris": [REDIRECT],
            "jwks_uri": uri,
        });
        let failure = check(client, RegistrationSource::Managed)
            .await
            .unwrap_err();
        assert!(failure.description().contains(expected), "{failure:?}");
    }
}

#[tokio::test]
async fn a_client_document_needs_one_supported_grant() {
    let document = || RegistrationSource::ClientMetadataDocument {
        client_discovery_id: "test".into(),
    };
    let client = |grants: &[&str], redirects: &[&str], responses: &[&str]| {
        json!({
            "client_id": "https://client.example.com/oauth/client-metadata",
            "client_name": "Claude",
            "redirect_uris": redirects,
            "grant_types": grants,
            "response_types": responses,
            "token_endpoint_auth_method": "none",
        })
    };
    let redirect = "https://client.example.com/api/auth_callback";
    let grants = ["authorization_code", "refresh_token", JWT_BEARER];
    check(client(&grants, &[redirect], &["code"]), document())
        .await
        .unwrap();
    let failure = check(client(&[JWT_BEARER], &[], &[]), document())
        .await
        .unwrap_err();
    assert!(
        failure.description().contains("no mutually supported"),
        "{failure:?}"
    );

    // A client that is created here cannot have others.
    let managed = json!({
        "client_id": "managed-client",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", JWT_BEARER],
        "response_types": ["code"],
    });
    let failure = check(managed, RegistrationSource::Managed)
        .await
        .unwrap_err();
    assert!(
        failure.description().contains("unsupported grant_type"),
        "{failure:?}"
    );
}

#[tokio::test]
async fn validates_the_backchannel_logout_uri() {
    let server = server().await;
    let uri = "https://rp.example.com/logout/backchannel";
    let body = json!({
        "redirect_uris": [REDIRECT],
        "backchannel_logout_uri": uri,
        "backchannel_logout_session_required": true,
    });
    let client = assert_registered(&register(&server, body).await);
    let expected = json!({
        "backchannel_logout_uri": uri,
        "backchannel_logout_session_required": true,
    });
    assert_contains(&client, &expected);

    for uri in [
        "https://rp.example.com/logout/backchannel#section",
        "https://rp.example.com/logout/backchannel#",
        "http://rp.example.com/logout/backchannel",
        "https://user:password@rp.example.com/logout/backchannel",
        // Private, tunneled and metadata targets.
        "https://10.0.0.1/logout",
        "https://169.254.169.254/logout",
        "https://[::ffff:169.254.169.254]/logout",
        "https://[64:ff9b::a9fe:a9fe]/logout",
        "https://100.64.0.1/logout",
        "https://metadata.google.internal/logout",
    ] {
        let body = json!({ "redirect_uris": [REDIRECT], "backchannel_logout_uri": uri });
        assert_eq!(register(&server, body).await.status(), 400, "{uri}");
    }
    let body = json!({
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "none",
        "backchannel_logout_uri": "http://localhost:5000/logout/backchannel",
    });
    assert_eq!(register(&server, body).await.status(), 400);
}

#[tokio::test]
async fn backchannel_logout_needs_the_jwt_plugin() {
    let server = Server::with_plugins(vec![provider(OAuthOptions {
        disable_jwt_plugin: true,
        ..dynamic()
    })])
    .await;
    let body = json!({
        "redirect_uris": [REDIRECT],
        "backchannel_logout_uri": "https://rp.example.com/logout/backchannel",
    });
    assert_eq!(register(&server, body).await.status(), 400);
    let body = json!({ "redirect_uris": [REDIRECT] });
    assert_registered(&register(&server, body).await);
}

// Grants.

async fn with_grants(grants: &[&str]) -> Server {
    Server::new(OAuthOptions {
        grant_types: Some(strings(grants)),
        ..open()
    })
    .await
}

#[tokio::test]
async fn registers_only_supported_grants() {
    let server = with_grants(&["authorization_code", "refresh_token"]).await;
    let register = |grants: Value| {
        register_anonymous(
            &server,
            json!({
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "token_endpoint_auth_method": "none",
                "grant_types": grants,
            }),
        )
    };
    let all = json!(["authorization_code", "refresh_token", JWT_BEARER]);
    let client = assert_registered(&register(all).await);
    assert_eq!(
        client["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let two = json!(["authorization_code", "client_credentials"]);
    let client = assert_registered(&register(two).await);
    let expected = json!({ "grant_types": ["authorization_code"], "response_types": ["code"] });
    assert_contains(&client, &expected);
    let none = register(json!([JWT_BEARER])).await;
    assert_error(&none, 400, "invalid_client_metadata");
}

#[tokio::test]
async fn drops_the_response_type_of_a_dropped_grant() {
    let server = with_grants(&["client_credentials"]).await;
    for response_types in [None, Some(json!(["code"]))] {
        let mut body = json!({
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "client_credentials"],
        });
        if let Some(response_types) = response_types {
            body["response_types"] = response_types;
        }
        let client = assert_registered(&register(&server, body).await);
        assert_eq!(client["grant_types"], json!(["client_credentials"]));
        let responses = client["response_types"].as_array();
        assert!(responses.is_none_or(Vec::is_empty), "{client}");
    }
}

// Registration without a user.

#[tokio::test]
async fn registers_clients_without_a_user() {
    let server = Server::new(open()).await;
    let jwks = json!({
        "keys": [{ "kty": "RSA", "kid": "client-key", "n": "test", "e": "test-exponent" }],
    });
    for (fields, method) in [
        (json!({ "token_endpoint_auth_method": "none" }), "none"),
        (json!({}), "client_secret_basic"),
        (
            json!({ "token_endpoint_auth_method": "client_secret_post", "application_type": "web" }),
            "client_secret_post",
        ),
        (
            json!({ "token_endpoint_auth_method": "client_secret_basic", "jwks": jwks }),
            "client_secret_basic",
        ),
    ] {
        let mut body = fields.clone();
        body["redirect_uris"] = json!([REDIRECT]);
        let client = assert_registered(&register_anonymous(&server, body).await);
        assert_contains(&client, &fields);
        assert_eq!(client["token_endpoint_auth_method"], method);
        assert_eq!(client.get("client_secret").is_some(), method != "none");
        assert_eq!((client.get("user_id"), client.get("public")), (None, None));
    }

    let body = json!({ "grant_types": ["client_credentials"], "redirect_uris": [REDIRECT] });
    assert_eq!(register_anonymous(&server, body).await.status(), 400);
}

/// Signs in with a client and returns its tokens.
async fn sign_in(server: &Server, client: &Value, redirect_uri: &str) -> Value {
    let (verifier, challenge) = pkce();
    let params = Params::new(client, "openid", "e2e-test-state")
        .set("redirect_uri", redirect_uri)
        .set("code_challenge", &challenge);
    let page = server.authorize(&params).await;
    assert_eq!(page.path(), "/consent");
    let accepted = server
        .consent(&page, json!({ "accept": true }))
        .await
        .unwrap();
    let callback = Location(text(&accepted, "url").to_owned());
    assert_eq!(callback.base(), redirect_uri);
    let form = [
        ("grant_type", "authorization_code"),
        ("code", &callback.code()),
        ("code_verifier", &verifier),
        ("redirect_uri", redirect_uri),
    ];
    assert_ok(&server.token_as(client, &form).await)
}

#[tokio::test]
async fn a_registered_client_signs_users_in() {
    let server = Server::new(open()).await;
    let body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "redirect_uris": [REDIRECT],
    });
    let client = assert_registered(&register_anonymous(&server, body).await);
    let tokens = sign_in(&server, &client, REDIRECT).await;
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string());
    assert_eq!(
        (&tokens["token_type"], &tokens["scope"]),
        (&json!("Bearer"), &json!("openid"))
    );
}

#[tokio::test]
async fn a_client_can_belong_to_an_organization() {
    let reference = AsyncCallback::from_async(|input: ClientReferenceInput| async move {
        let session = serde_json::to_value(input.session).unwrap();
        Ok(session["activeOrganizationId"].as_str().map(str::to_owned))
    });
    let mut plugins = plugins(OAuthOptions {
        client_reference: Some(reference),
        ..dynamic()
    });
    plugins.insert(0, organization(Default::default()));
    let server = Server::with_plugins(plugins).await;
    let body = json!({ "name": "my-org", "slug": "my-org" });
    let organization = server.as_user("createOrganization", body).await.unwrap();
    let id = &organization["id"];
    let body = json!({ "organizationId": id });
    server.as_user("setActiveOrganization", body).await.unwrap();

    let body = json!({ "redirect_uris": [REDIRECT] });
    let client = assert_registered(&register(&server, body).await);
    assert_eq!((client.get("user_id"), &client["reference_id"]), (None, id));
}

#[tokio::test]
async fn a_client_cannot_skip_consent_by_itself() {
    let server = Server::new(dynamic()).await;
    let redirect = "https://rp.example.com/callback";
    let body = json!({ "redirect_uris": [redirect], "skip_consent": true });
    assert_eq!(register(&server, body).await.status(), 400);
    let body = json!({ "redirect_uris": [redirect] });
    assert_registered(&register(&server, body).await);
}

// Initial access tokens.

const TOKEN: &str = "valid-initial-registration-token";
type Seen = Arc<Mutex<Vec<(String, Value)>>>;
type Validated = Result<Option<InitialAccessTokenAuthorization>>;

/// Options with a validator, and what it was asked.
fn protected(
    validate: impl Fn(&str, &Value) -> Validated + Send + Sync + 'static,
) -> (OAuthOptions, Seen) {
    let seen = Seen::default();
    let calls = seen.clone();
    let validator = AsyncCallback::from_async(move |input: InitialAccessTokenInput| {
        let metadata = Value::Object(input.client_metadata);
        let result = validate(&input.initial_access_token, &metadata);
        calls
            .lock()
            .unwrap()
            .push((input.initial_access_token, metadata));
        async { result }
    });
    let options = OAuthOptions {
        validate_initial_access_token: Some(validator),
        ..dynamic()
    };
    (options, seen)
}

fn owned_by(reference: Option<&str>) -> Validated {
    Ok(Some(InitialAccessTokenAuthorization {
        reference_id: reference.map(str::to_owned),
    }))
}

fn provisioner(token: &str, metadata: &Value) -> Validated {
    match (token, &metadata["client_name"]) {
        (TOKEN, name) if name == "Machine Client" => owned_by(Some("infra-provisioner")),
        _ => Ok(None),
    }
}

/// Registers a client with an `Authorization` header.
async fn register_authorized(server: &Server, authorization: &str, fields: Value) -> TestResponse {
    let mut body = json!({ "client_name": "Machine Client" });
    body.as_object_mut().unwrap().extend(object(fields));
    let headers = headers(&[("authorization", authorization)]);
    register_with(server, &headers, body).await
}

async fn register_with_token(server: &Server, fields: Value) -> TestResponse {
    register_authorized(server, &format!("Bearer {TOKEN}"), fields).await
}

#[tokio::test]
async fn registers_a_client_with_an_initial_access_token() {
    let (options, seen) = protected(provisioner);
    let server = Server::new(options).await;
    let fields = json!({
        "redirect_uris": [REDIRECT],
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["admin"],
        "clientCredentialsScopes": ["admin"],
    });
    let response = register_with_token(&server, fields).await;
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let client = assert_registered(&response);
    let expected = json!({
        "grant_types": ["client_credentials"],
        "reference_id": "infra-provisioner",
        "token_endpoint_auth_method": "client_secret_basic",
    });
    assert_contains(&client, &expected);
    assert!(client["client_secret"].is_string());
    for name in [
        "user_id",
        "client_credentials_scopes",
        "clientCredentialsScopes",
    ] {
        assert_eq!(client.get(name), None, "{name}");
    }

    // The client cannot grant scopes to itself.
    let id = text(&client, "client_id");
    let stored = server
        .record("oauthClient", &[("clientId", id)])
        .await
        .unwrap();
    assert_eq!(stored["clientCredentialsScopes"], json!([]));
    let form = [("grant_type", "client_credentials")];
    let refused = server.token_as(&client, &form).await;
    assert_error(&refused, 400, "unauthorized_client");

    let (token, metadata) = seen.lock().unwrap()[0].clone();
    assert_eq!(token, TOKEN);
    let expected = json!({
        "client_name": "Machine Client",
        "grant_types": ["client_credentials"],
    });
    assert_contains(&metadata, &expected);

    // Such a client needs no redirect URI, others do.
    let fields = json!({ "grant_types": ["client_credentials"] });
    let client = assert_registered(&register_with_token(&server, fields).await);
    assert!(client["client_secret"].is_string());
    assert_eq!(client["grant_types"], json!(["client_credentials"]));
    let fields = json!({ "grant_types": ["authorization_code"] });
    let refused = register_with_token(&server, fields).await;
    assert_error(&refused, 400, "invalid_redirect_uri");
}

#[tokio::test]
async fn challenges_requests_without_a_valid_initial_access_token() {
    let server = Server::new(protected(provisioner).0).await;
    let without_validator = Server::new(dynamic()).await;
    let valid = format!("Bearer {TOKEN}");
    for (server, authorization, status, error) in [
        (
            &server,
            "Bearer invalid-initial-registration-token",
            401,
            "invalid_token",
        ),
        (&server, "Bearer", 400, "invalid_request"),
        (&without_validator, &valid, 401, "invalid_token"),
    ] {
        let fields = json!({ "redirect_uris": [REDIRECT] });
        let response = register_authorized(server, authorization, fields).await;
        assert_error(&response, status, error);
        let challenge = format!("Bearer error=\"{error}\"");
        assert_eq!(
            response.header("www-authenticate"),
            Some(challenge.as_str())
        );
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("pragma"), Some("no-cache"));
    }

    let body = json!({ "client_name": "Machine Client", "redirect_uris": [REDIRECT] });
    let response = register_anonymous(&server, body).await;
    assert_eq!(response.status(), 401);
    assert_eq!(response.header("www-authenticate"), Some("Bearer"));
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.json().get("error"), None);
}

#[tokio::test]
async fn a_client_may_have_no_owner() {
    let server = Server::new(protected(|_, _| owned_by(None)).0).await;
    let fields = json!({ "grant_types": ["client_credentials"] });
    let client = assert_registered(&register_with_token(&server, fields).await);
    assert_eq!(
        (client.get("reference_id"), client.get("user_id")),
        (None, None)
    );
}

#[tokio::test]
async fn reports_errors_of_the_validator() {
    let fields = || json!({ "redirect_uris": [REDIRECT] });
    let failing = protected(|_, _| Err(Error::msg("validator failure")));
    let server = Server::new(failing.0).await;
    let response = register_with_token(&server, fields()).await;
    let description = assert_error(&response, 500, "server_error");
    assert!(!description.contains("validator failure"));

    let refusing = protected(|_, _| {
        let body = json!({ "error": "access_denied", "error_description": "tenant suspended" });
        Err(ApiError::from_status(StatusCode::FORBIDDEN, Some(body)).into())
    });
    let server = Server::new(refusing.0).await;
    let response = register_with_token(&server, fields()).await;
    let description = assert_error(&response, 403, "access_denied");
    assert_eq!(description, "tenant suspended");
}

#[tokio::test]
async fn a_session_comes_before_an_initial_access_token() {
    let (options, seen) = protected(|_, _| owned_by(Some("from-token")));
    let server = Server::new(options).await;
    let body = json!({ "client_name": "Session Client", "redirect_uris": [REDIRECT] });
    let client = assert_registered(&register(&server, body).await);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(client.get("reference_id"), None);
    assert_eq!(client["user_id"], server.user_id());
}

#[tokio::test]
async fn tells_session_tokens_from_initial_access_tokens() {
    let (options, seen) = protected(provisioner);
    let mut plugins = plugins(options);
    let bearer: Arc<dyn Plugin> = Arc::new(BearerPlugin::default());
    plugins.insert(0, bearer);
    let server = Server::with_plugins(plugins).await;
    let user = &server.test_user;
    let body = json!({ "email": user.email, "password": user.password });
    let signed_in = server.post("/sign-in/email", body).await;
    let session = signed_in.header("set-auth-token").unwrap();

    let fields = json!({ "redirect_uris": [REDIRECT] });
    let response = register_authorized(&server, &format!("Bearer {session}"), fields).await;
    let client = assert_registered(&response);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(client["user_id"], server.user_id());
    assert_eq!(client.get("reference_id"), None);

    let fields = json!({ "grant_types": ["client_credentials"] });
    let client = assert_registered(&register_with_token(&server, fields).await);
    assert_eq!(seen.lock().unwrap()[0].0, TOKEN);
    assert_eq!(client["reference_id"], "infra-provisioner");
    assert_eq!(client.get("user_id"), None);
}

// Application types.

fn stored(client: Value) -> Value {
    serde_json::to_value(oauth_to_schema(&object(client)).unwrap()).unwrap()
}

fn wire(stored: Value) -> Value {
    Value::Object(schema_to_oauth(&serde_json::from_value(stored).unwrap()))
}

#[test]
fn maps_the_application_type_and_metadata() {
    let row = stored(json!({
        "client_id": "mapping-client",
        "redirect_uris": ["com.example.app:/callback"],
        "application_type": "native",
        "metadata": { "custom": "value" },
    }));
    assert_eq!(row["applicationType"], "native");
    assert_eq!(row["metadata"], json!({ "custom": "value" }));
    let client = wire(row);
    assert_contains(
        &client,
        &json!({ "application_type": "native", "custom": "value" }),
    );
    assert_eq!(client.get("applicationType"), None);

    // As older versions stored it.
    let legacy = json!({ "clientId": "legacy", "metadata": "{\"foo\":\"bar\"}" });
    assert_eq!(wire(legacy)["foo"], "bar");
}

#[test]
fn metadata_cannot_replace_fields() {
    let reserved = json!({
        "skipConsent": true,
        "enableEndSession": true,
        "requirePKCE": true,
        "clientSecret": "injected-secret",
        "referenceId": "injected-reference",
        "userId": "injected-user",
        "clientId": "injected-client",
        "applicationType": "native",
        "tokenEndpointAuthMethod": "none",
        "redirectUris": ["https://evil.example.com/callback"],
        "postLogoutRedirectUris": ["https://evil.example.com/logout"],
        "grantTypes": ["client_credentials"],
        "responseTypes": ["token"],
        "scopes": ["admin"],
        "clientCredentialsScopes": ["admin"],
        "expiresAt": "2099-01-01T00:00:00.000Z",
        "createdAt": "2099-01-01T00:00:00.000Z",
        "updatedAt": "2099-01-01T00:00:00.000Z",
        "disabled": true,
        "name": "Injected name",
        "uri": "https://evil.example.com",
        "icon": "https://evil.example.com/icon.png",
        "contacts": ["attacker@example.com"],
        "tos": "https://evil.example.com/tos",
        "policy": "https://evil.example.com/policy",
        "softwareId": "injected-software",
        "softwareVersion": "99",
        "softwareStatement": "injected-statement",
        "backchannelLogoutUri": "https://evil.example.com/logout",
        "backchannelLogoutSessionRequired": true,
        "jwks": "injected-jwks",
        "jwksUri": "https://evil.example.com/jwks",
        "dpopBoundAccessTokens": true,
        "subjectType": "pairwise",
        "public": true,
        "type": "native",
        "metadata": { "nested": "injected" },
        "resources": ["https://api.example.com/stale"],
        "client_credentials_scopes": ["admin"],
    });
    let mut metadata = reserved.clone();
    metadata["custom"] = "preserved".into();
    let row = stored(json!({
        "client_id": "reserved-metadata-client",
        "redirect_uris": ["https://app.example.com/callback"],
        "metadata": metadata,
    }));
    assert_eq!(row["metadata"], json!({ "custom": "preserved" }));
    // Not even when they are in the database.
    let mut old = row.clone();
    old["metadata"] = metadata;
    for client in [wire(row), wire(old)] {
        assert_eq!(client["custom"], "preserved");
        for (name, injected) in reserved.as_object().unwrap() {
            assert_ne!(client.get(name), Some(injected), "{name}");
        }
    }
}

fn native(redirects: &[&str]) -> Value {
    json!({
        "application_type": "native",
        "token_endpoint_auth_method": "none",
        "redirect_uris": redirects,
    })
}

#[tokio::test]
async fn checks_redirect_uris_of_native_clients() {
    let server = Server::new(open()).await;
    let several = [
        "http://localhost:3005/callback",
        "http://127.0.0.1:3005/callback",
        "com.example.app:/callback",
    ];
    let client = register_anonymous(&server, native(&several)).await;
    assert_eq!(assert_registered(&client)["application_type"], "native");
    for uri in [
        "http://localhost:54921/callback",
        "http://127.0.0.1:54921/callback",
        "http://[::1]:61234/callback",
        "com.example.app:/callback",
        "com.example.app://host/callback",
        "https://app.example.com/callback",
        CURSOR,
    ] {
        let client = register_anonymous(&server, native(&[uri])).await;
        assert_eq!(assert_registered(&client)["redirect_uris"], json!([uri]));
    }

    for uri in ["http://example.com/callback", "http://127.1/callback"] {
        let refused = register_anonymous(&server, native(&[uri])).await;
        assert_error(&refused, 400, "invalid_redirect_uri");
    }
    for uri in [
        "file:///callback",
        "ftp://example.com/callback",
        "mailto:oauth@example.com",
        "ws://host/callback",
        "wss://host/callback",
        "myapp:/callback",
        "com.example.app:callback",
        "com.example.app:///callback",
        "com..example.app:/callback",
        "com.example..app:/callback",
        "com.example.-app:/callback",
        "com.example.app-:/callback",
        "https://localhost/callback",
        "https://localhost./callback",
        "https://localhost../callback",
        "http://localhost./callback",
        "http://localhost../callback",
        "https://127.0.0.1/callback",
        "http://192.168.1.2/callback",
        "http://tenant.localhost/callback",
        "http://127.42.7.9:49152/callback",
        "https://user:password@example.com/callback",
        "https://example.com/callback#fragment",
    ] {
        let refused = register_anonymous(&server, native(&[uri])).await;
        assert_eq!(refused.status(), 400, "{uri}");
    }
}

#[tokio::test]
async fn refuses_loopback_logout_targets_of_native_clients() {
    let server = Server::new(open()).await;
    let mut body = native(&["http://127.0.0.1/callback"]);
    body["backchannel_logout_uri"] = "https://127.0.0.1/backchannel".into();
    let refused = register_anonymous(&server, body).await;
    let description = assert_error(&refused, 400, "invalid_client_metadata");
    assert!(description.contains("private or reserved"), "{description}");
}

#[tokio::test]
async fn checks_redirect_uris_of_web_clients() {
    let server = Server::new(open()).await;
    for uri in [
        "http://example.com/callback",
        "https://localhost:3005/callback",
        "https://localhost./callback",
        "https://localhost../callback",
        CURSOR,
    ] {
        let body = json!({ "application_type": "web", "redirect_uris": [uri] });
        let refused = register_anonymous(&server, body).await;
        assert_error(&refused, 400, "invalid_redirect_uri");
    }
    // That is the default type.
    let body = json!({ "redirect_uris": [CALLBACK] });
    assert_eq!(register_anonymous(&server, body).await.status(), 400);
    let https = "https://rp.example.com/callback";
    for body in [
        json!({ "application_type": "web", "redirect_uris": [https] }),
        json!({ "redirect_uris": [https] }),
    ] {
        let client = assert_registered(&register_anonymous(&server, body).await);
        assert_eq!(client["application_type"], "web");
    }
}

#[tokio::test]
async fn native_clients_may_have_a_secret() {
    let server = Server::new(open()).await;
    let mut body = native(&["com.example.app:/callback"]);
    body["token_endpoint_auth_method"] = "client_secret_post".into();
    let client = assert_registered(&register_anonymous(&server, body).await);
    let expected = json!({
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
    });
    assert_contains(&client, &expected);
    assert!(client["client_secret"].is_string());
}

async fn with_default_type(default: Option<DefaultApplicationType>) -> Server {
    Server::new(OAuthOptions {
        client_registration_default_application_type: default,
        ..open()
    })
    .await
}

fn public(redirects: &[&str]) -> Value {
    json!({ "token_endpoint_auth_method": "none", "redirect_uris": redirects })
}

/// What the Cursor editor registers.
fn cursor() -> Value {
    json!({
        "client_name": "Cursor",
        "redirect_uris": [
            CURSOR,
            "https://www.cursor.com/agents/mcp/oauth/callback",
            "http://localhost:8787/callback",
        ],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
}

#[tokio::test]
async fn infers_the_application_type_from_redirect_uris() {
    let server = with_default_type(Some(DefaultApplicationType::Infer)).await;
    for (body, expected) in [
        (public(&[CURSOR]), "native"),
        (public(&["http://127.0.0.1:33418/callback"]), "native"),
        (public(&["http://localhost:33418/callback"]), "native"),
        (public(&["http://[::1]:33418/callback"]), "native"),
        (cursor(), "native"),
        (
            json!({ "redirect_uris": ["https://rp.example.com/callback"] }),
            "web",
        ),
    ] {
        let client = register_anonymous(&server, body.clone()).await;
        let client = assert_registered(&client);
        assert_eq!(client["application_type"], expected);
        assert_contains(&client, &body);
    }

    // The rules for native clients apply to all of its URIs.
    let mixed = public(&[CURSOR, "http://rp.example.com/callback"]);
    let mut web = public(&[CURSOR]);
    web["application_type"] = "web".into();
    for body in [mixed, web] {
        let refused = register_anonymous(&server, body).await;
        assert_error(&refused, 400, "invalid_redirect_uri");
    }
}

#[tokio::test]
async fn uses_the_configured_application_type() {
    let server = with_default_type(Some(DefaultApplicationType::Native)).await;
    let client = register_anonymous(&server, public(&[CURSOR])).await;
    assert_eq!(assert_registered(&client)["application_type"], "native");
    let server = with_default_type(None).await;
    let refused = register_anonymous(&server, public(&[CURSOR])).await;
    assert_error(&refused, 400, "invalid_redirect_uri");
}

#[tokio::test]
async fn cursor_signs_users_in() {
    let server = with_default_type(Some(DefaultApplicationType::Infer)).await;
    let client = assert_registered(&register_anonymous(&server, cursor()).await);
    let tokens = sign_in(&server, &client, CURSOR).await;
    assert!(tokens["access_token"].is_string());
}
