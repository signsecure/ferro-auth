//! `device-code.test.ts`

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use better_auth::api::ApiInput;
use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::db::schema::DBFieldType;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback, Plugin};
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, OAuthClientAuthenticationResult, OAuthClientAuthenticationStrategy,
    OAuthOptions, OAuthProviderExtension, OAuthResourceInput, Provider, SharedContext,
};
use better_auth_oauth_provider::{
    DEVICE_CODE_GRANT_TYPE as DEVICE, OAuthDeviceAuthorizationPlugin, oauth_device_authorization,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use better_auth_plugins_web::device_authorization::{
    DeviceAuthorizationOptions, DeviceAuthorizationPlugin,
};
use better_auth_plugins_web::open_api::open_api;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::keys::Key;
use super::common::*;

const RESOURCE: &str = "https://api.example.com";
const FILES: &str = "https://files.example.com";
const SCOPE: &str = "openid profile email";

fn device(options: DeviceAuthorizationOptions) -> Arc<OAuthDeviceAuthorizationPlugin> {
    Arc::new(oauth_device_authorization(options).unwrap())
}

fn standalone() -> Arc<dyn Plugin> {
    Arc::new(DeviceAuthorizationPlugin::try_new(Default::default()).unwrap())
}

fn with_device(
    options: OAuthOptions,
    device_options: DeviceAuthorizationOptions,
) -> Vec<Arc<dyn Plugin>> {
    let mut plugins = plugins_for(options, ORIGIN);
    plugins.push(device(device_options));
    plugins
}

fn provider_options() -> OAuthOptions {
    OAuthOptions {
        resources: vec![RESOURCE.into(), FILES.into()],
        enforce_per_client_resources: Some(false),
        allow_dynamic_client_registration: true,
        scopes: Some(strings(&["openid", "profile", "email", "offline_access"])),
        ..options()
    }
}

fn only_open_id() -> OAuthOptions {
    OAuthOptions {
        scopes: Some(strings(&["openid"])),
        ..options()
    }
}

async fn server() -> Server {
    let device_options = DeviceAuthorizationOptions {
        expires_in: "5min".into(),
        interval: "1s".into(),
        ..Default::default()
    };
    Server::with_plugins(with_device(provider_options(), device_options)).await
}

async fn device_client(server: &Server) -> String {
    native_client(server, &[DEVICE], SCOPE).await
}

async fn native_client(server: &Server, grant_types: &[&str], scope: &str) -> String {
    let client = server
        .admin_client(json!({
            "token_endpoint_auth_method": "none",
            "grant_types": grant_types,
            "scope": scope,
            "application_type": "native",
        }))
        .await;
    text(&client, "client_id").to_owned()
}

async fn confidential_client(server: &Server, method: &str) -> Value {
    server
        .admin_client(json!({
            "token_endpoint_auth_method": method,
            "grant_types": ["client_credentials", DEVICE],
            "scope": "openid",
            "application_type": "web",
            "redirect_uris": ["https://client.example.com/callback"],
        }))
        .await
}

/// The device code and the user code of a new request.
async fn request(server: &Server, body: Value) -> (String, String) {
    let input = ApiInput::new().body(body);
    let codes = server.api("deviceCode", input).await.unwrap();
    (
        text(&codes, "device_code").to_owned(),
        text(&codes, "user_code").to_owned(),
    )
}

async fn verify(server: &Server, user_code: &str) -> Value {
    let input = ApiInput::new()
        .query("user_code", user_code)
        .headers(server.headers());
    server.api("deviceVerify", input).await.unwrap()
}

async fn approve(server: &Server, user_code: &str) {
    let body = json!({ "userCode": user_code });
    server.as_user("deviceApprove", body).await.unwrap();
}

async fn approved_with(server: &Server, body: Value) -> String {
    let resource = body.get("resource").cloned();
    let (device_code, user_code) = request(server, body).await;
    let verification = verify(server, &user_code).await;
    assert_eq!(verification.get("resource").cloned(), resource);
    approve(server, &user_code).await;
    device_code
}

async fn approved(server: &Server, client_id: &str) -> String {
    approved_with(server, json!({ "client_id": client_id, "scope": SCOPE })).await
}

async fn poll(
    server: &Server,
    client_id: &str,
    code: &str,
    extra: &[(&str, &str)],
) -> TestResponse {
    let mut form = vec![
        ("grant_type", DEVICE),
        ("device_code", code),
        ("client_id", client_id),
    ];
    form.extend_from_slice(extra);
    server.token(&form).await
}

fn assert_codes(response: &TestResponse) -> Value {
    let body = assert_ok(response);
    assert!(body["device_code"].is_string());
    assert!(body["user_code"].is_string());
    body
}

#[tokio::test]
async fn keeps_no_request_whose_scopes_it_cannot_store() {
    let (server, watch) =
        Server::watched_with(with_device(provider_options(), Default::default())).await;
    let client_id = device_client(&server).await;
    let body = json!({ "client_id": client_id, "scope": "openid   email" });
    let send = || {
        let input = ApiInput::new().body(body.clone());
        server.api("deviceCode", input)
    };
    let failure = Error::msg("update failed");
    watch.fail_once(AdapterAction::Update, "deviceCode", failure);
    let refused = send().await.unwrap_err();
    assert_eq!(refused.body["message"], "update failed");
    assert_eq!(server.records("deviceCode").await, Vec::<Value>::new());

    // The first error is the one that counts when the cleanup fails too.
    watch.before(|action, model| {
        Box::pin(async move {
            match (action, &*model) {
                (AdapterAction::Update, "deviceCode") => Err(Error::msg("update failed")),
                (AdapterAction::Delete, "deviceCode") => Err(Error::msg("delete failed")),
                _ => Ok(()),
            }
        })
    });
    let refused = send().await.unwrap_err();
    assert_eq!(refused.body["message"], "update failed");
    watch.recover();
    let left_over = server.records("deviceCode").await.len();
    assert_eq!(left_over, 1);

    let codes = send().await.unwrap();
    let matching = [("deviceCode", text(&codes, "device_code"))];
    let stored = server.record("deviceCode", &matching).await.unwrap();
    assert_eq!(stored["scope"], "openid email");
}

// Composition.

#[tokio::test]
async fn registers_device_authorization_and_its_grant_in_any_plugin_order() {
    let after = with_device(options(), Default::default());
    let mut before = plugins(options());
    before.insert(0, device(Default::default()));
    for plugins in [after, before] {
        let server = Server::with_plugins(plugins).await;
        for endpoint in ["getOAuthServerConfig", "getOpenIdConfig"] {
            let metadata = server.api(endpoint, ApiInput::new()).await.unwrap();
            let expected =
                text(&metadata, "token_endpoint").replace("/oauth2/token", "/device/code");
            assert_eq!(metadata["device_authorization_endpoint"], expected);
            assert_eq!(expected, format!("{ISSUER}/device/code"));
            let grants = metadata["grant_types_supported"].as_array().unwrap();
            assert!(grants.contains(&json!(DEVICE)));
        }
    }
}

#[tokio::test]
async fn explains_which_plugins_cannot_be_combined() {
    let alone: Vec<Arc<dyn Plugin>> = vec![device(Default::default())];
    assert_eq!(
        plugin_error(alone).await,
        "oauthDeviceAuthorization() requires oauthProvider() or mcp()."
    );
    let mut twice = with_device(options(), Default::default());
    twice.insert(1, standalone());
    assert_eq!(
        plugin_error(twice).await,
        "oauthDeviceAuthorization() cannot be combined with another Device Authorization plugin."
    );
}

#[tokio::test]
async fn documents_oauth_contracts_only_in_composed_installations() {
    let document = |mut plugins: Vec<Arc<dyn Plugin>>| async {
        plugins.push(Arc::new(open_api(Default::default())));
        let server = Server::with_plugins(plugins).await;
        let schema = server.api("generateOpenAPISchema", ApiInput::new()).await;
        schema.unwrap()["paths"]["/device/code"]["post"].clone()
    };
    let standalone = document(vec![standalone()]).await;
    let composed = document(with_device(options(), Default::default())).await;
    let properties = "/requestBody/content/application~1json/schema/properties";
    for field in [
        "resource",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
    ] {
        let has = |document: &Value| document.pointer(properties).unwrap().get(field).is_some();
        assert!(!has(&standalone), "{field}");
        assert!(has(&composed), "{field}");
    }
    let challenge = "/responses/401/headers/WWW-Authenticate";
    assert_eq!(standalone.pointer(challenge), None);
    let schema = &composed.pointer(challenge).unwrap()["schema"];
    assert_eq!(schema["type"], "string");
    assert_eq!(schema["example"], "Basic realm=\"oauth\"");
    let error = "/responses/401/content/application~1json/schema/properties/error/enum";
    assert_eq!(composed.pointer(error), Some(&json!(["invalid_client"])));
    let codes = "/responses/400/content/application~1json/schema/properties/error/enum";
    let codes = composed.pointer(codes).unwrap().as_array().unwrap();
    assert!(codes.contains(&json!("invalid_target")));
}

#[test]
fn adds_oauth_fields_only_when_the_device_grant_is_composed() {
    let fields = |plugin: &dyn Plugin| plugin.schema().unwrap()["deviceCode"].fields.clone();
    let standalone = fields(&*standalone());
    assert!(!standalone.contains_key("resources"));
    assert!(!standalone.contains_key("oauthClientId"));
    let composed = fields(&*device(Default::default()));
    assert!(composed.contains_key("resources"));
    assert!(composed.contains_key("oauthClientId"));
}

// DPoP.

async fn poll_with_proof(
    server: &Server,
    client_id: &str,
    code: &str,
    proof: &str,
) -> TestResponse {
    let headers = headers(&[("dpop", proof)]);
    let form = [
        ("grant_type", DEVICE),
        ("device_code", code),
        ("client_id", client_id),
    ];
    server.form_with("/oauth2/token", &headers, &form).await
}

#[tokio::test]
async fn keeps_an_approved_code_when_the_proof_of_the_poll_is_rejected() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let key = Key::new("ES256");
    let wrong = key.proof("POST", &format!("{ISSUER}/oauth2/introspect"), None);
    let rejected = poll_with_proof(&server, &client, &code, &wrong).await;
    assert_error(&rejected, 400, "invalid_dpop_proof");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let proof = key.proof("POST", &format!("{ISSUER}/oauth2/token"), None);
    let issued = poll_with_proof(&server, &client, &code, &proof).await;
    assert_eq!(assert_ok(&issued)["token_type"], "DPoP");
}

#[tokio::test]
async fn issues_once_when_two_polls_with_one_proof_arrive_together() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let proof = Key::new("ES256").proof("POST", &format!("{ISSUER}/oauth2/token"), None);
    let poll = || poll_with_proof(&server, &client, &code, &proof);
    let (first, second) = tokio::join!(poll(), poll());
    let (issued, refused) = if first.is_ok() {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(assert_ok(&issued)["token_type"], "DPoP");
    let error = refused.json()["error"].clone();
    assert!(error == "invalid_grant" || error == "slow_down", "{error}");
}

// Client authentication.

#[tokio::test]
async fn accepts_confidential_clients_with_their_registered_method() {
    let server = server().await;
    for method in ["client_secret_basic", "client_secret_post"] {
        let client = confidential_client(&server, method).await;
        let form = [("scope", "openid")];
        let codes = assert_codes(&server.form_as(&client, "/device/code", &form).await);
        let verification = verify(&server, text(&codes, "user_code")).await;
        assert_eq!(verification["client_id"], client["client_id"]);
    }
    let client = confidential_client(&server, "client_secret_post").await;
    let (device_code, user_code) = request(
        &server,
        json!({
            "client_id": client["client_id"],
            "client_secret": client["client_secret"],
            "scope": "openid",
        }),
    )
    .await;
    assert!(!device_code.is_empty() && !user_code.is_empty());
}

#[tokio::test]
async fn authenticates_an_assertion_that_carries_the_client_id() {
    const METHOD: &str = "https://example.com/device-assertion";
    const CLIENT: &str = "intrinsic-assertion-client";
    let strategy = OAuthClientAuthenticationStrategy {
        assertion_types: Some(strings(&[METHOD])),
        authenticate: AsyncCallback::from_async(
            |input: better_auth_oauth_provider::types::OAuthClientAuthenticationInput| async move {
                if input.assertion != "valid-device-assertion" {
                    return Err(Error::msg("invalid assertion"));
                }
                Ok(OAuthClientAuthenticationResult {
                    client_id: CLIENT.into(),
                    confirmation: None,
                })
            },
        ),
    };
    let extension = OAuthProviderExtension {
        client_authentication: IndexMap::from([(METHOD.to_owned(), strategy)]),
        ..Default::default()
    };
    let options = OAuthOptions {
        extensions: vec![Arc::new(extension)],
        generate_client_id: Some(Callback(Arc::new(|| CLIENT.to_owned()))),
        ..only_open_id()
    };
    let server = Server::with_plugins(with_device(options, Default::default())).await;
    let created = server
        .admin_client(json!({
            "token_endpoint_auth_method": METHOD,
            "grant_types": [DEVICE],
            "scope": "openid",
            "application_type": "native",
        }))
        .await;
    assert_eq!(created["client_id"], CLIENT);
    let form = [
        ("client_assertion_type", METHOD),
        ("client_assertion", "valid-device-assertion"),
        ("scope", "openid"),
    ];
    let codes = assert_codes(&server.form("/device/code", &form).await);
    let verification = verify(&server, text(&codes, "user_code")).await;
    assert_eq!(verification["client_id"], CLIENT);
}

#[tokio::test]
async fn rejects_several_authentication_methods() {
    let server = server().await;
    let client = confidential_client(&server, "client_secret_basic").await;
    let (id, secret) = (text(&client, "client_id"), text(&client, "client_secret"));
    let credentials = basic_headers(&client);
    let token_form = [
        ("grant_type", "client_credentials"),
        ("client_id", id),
        ("client_secret", secret),
        ("scope", "openid"),
    ];
    let both = server
        .form_with("/oauth2/token", &credentials, &token_form)
        .await;
    assert_error(&both, 400, "invalid_request");
    let both = server
        .form_with("/device/code", &credentials, &token_form[1..])
        .await;
    assert_error(&both, 400, "invalid_request");

    let bearer = headers(&[("authorization", "Bearer unsupported")]);
    let unsupported = server
        .form_with("/oauth2/token", &bearer, &token_form)
        .await;
    assert_error(&unsupported, 400, "invalid_request");

    // An empty parameter counts as omitted.
    let form = [
        ("client_id", id),
        ("client_secret", ""),
        ("scope", "openid"),
    ];
    assert_codes(&server.form_with("/device/code", &credentials, &form).await);
    let post = confidential_client(&server, "client_secret_post").await;
    let form = [
        ("client_id", text(&post, "client_id")),
        ("client_secret", ""),
        ("client_secret", text(&post, "client_secret")),
        ("scope", "openid"),
    ];
    assert_codes(&server.form("/device/code", &form).await);

    let public = device_client(&server).await;
    let form = [("client_id", public.as_str()), ("scope", "openid")];
    let unsupported = server.form_with("/device/code", &bearer, &form).await;
    assert_error(&unsupported, 401, "invalid_client");
    assert_eq!(unsupported.header("www-authenticate"), Some("Bearer"));
}

#[tokio::test]
async fn rejects_malformed_and_repeated_authentication_parameters() {
    let server = server().await;
    let client = device_client(&server).await;
    for field in ["client_secret", "client_assertion", "client_assertion_type"] {
        let body = json!({ "client_id": client, "scope": "openid", field: 42 });
        assert_error(
            &server.post("/device/code", body).await,
            400,
            "invalid_request",
        );
        let form = [
            ("client_id", client.as_str()),
            ("scope", "openid"),
            (field, "first"),
            (field, "second"),
        ];
        assert_error(
            &server.form("/device/code", &form).await,
            400,
            "invalid_request",
        );
    }
}

#[tokio::test]
async fn validates_the_base_parameters() {
    let server = server().await;
    let post = |body: Value| async { server.post("/device/code", body).await };
    let form = |form: Vec<(&'static str, &'static str)>| {
        let server = &server;
        async move { server.form("/device/code", &form).await }
    };
    let unknown = form(vec![
        ("client_id", "unknown-composed-client"),
        ("scope", "openid"),
    ])
    .await;
    assert_error(&unknown, 400, "invalid_client");
    let duplicate = form(vec![
        ("client_id", "some"),
        ("scope", "openid"),
        ("scope", "email"),
    ]);
    let description = assert_error(&duplicate.await, 400, "invalid_request");
    assert!(description.contains("scope"), "{description}");
    let malformed = post(json!({ "client_id": ["malformed-client"], "scope": "openid" })).await;
    let description = assert_error(&malformed, 400, "invalid_request");
    assert!(description.contains("client_id"), "{description}");
    let omitted = form(vec![("scope", "openid")]).await;
    let description = assert_error(&omitted, 400, "invalid_request");
    assert!(description.contains("client_id"), "{description}");
    // The base parameters are checked before the resource.
    let both = post(json!({ "client_id": 42, "resource": "/api" })).await;
    assert_error(&both, 400, "invalid_request");
}

#[tokio::test]
async fn rejects_a_body_client_id_that_is_not_the_authenticated_one() {
    let server = server().await;
    let client = confidential_client(&server, "client_secret_basic").await;
    let other = device_client(&server).await;
    let form = [("client_id", other.as_str()), ("scope", "openid")];
    let response = server
        .form_with("/device/code", &basic_headers(&client), &form)
        .await;
    assert_error(&response, 400, "invalid_client");
}

#[tokio::test]
async fn does_not_validate_authenticated_requests_the_standalone_way() {
    for accepts in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let device_options = DeviceAuthorizationOptions {
            validate_client: Some(AsyncCallback::from_async(move |_: String| {
                counter.fetch_add(1, Ordering::SeqCst);
                async move { Ok(accepts) }
            })),
            ..Default::default()
        };
        let server = Server::with_plugins(with_device(only_open_id(), device_options)).await;
        let client = confidential_client(&server, "client_secret_basic").await;
        let headers = basic_headers(&client);
        let form = [
            ("client_id", ""),
            ("client_id", text(&client, "client_id")),
            ("scope", "openid"),
        ];
        assert_codes(&server.form_with("/device/code", &headers, &form).await);
        let form = [("client_id", "unknown-standalone-id"), ("scope", "openid")];
        let unknown = server.form_with("/device/code", &headers, &form).await;
        assert_error(&unknown, 400, "invalid_client");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

// Tokens.

#[tokio::test]
async fn issues_tokens_for_an_approved_code_once() {
    let server = server().await;
    let client = device_client(&server).await;
    let body = json!({
        "client_id": client,
        "scope": "  openid\tprofile  email  ",
        "resource": RESOURCE,
    });
    let code = approved_with(&server, body).await;
    let resource = [("resource", RESOURCE)];
    let tokens = assert_ok(&poll(&server, &client, &code, &resource).await);
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], SCOPE);
    let access = claims(text(&tokens, "access_token"));
    assert_eq!(access["sub"], server.user_id());
    assert_eq!(access["client_id"], client);
    assert_eq!(access["scope"], SCOPE);
    assert!(access["aud"].to_string().contains(RESOURCE));
    let id_token = claims(text(&tokens, "id_token"));
    assert_eq!(id_token["sub"], server.user_id());
    assert_eq!(id_token["aud"], client);

    let replayed = poll(&server, &client, &code, &resource).await;
    assert_error(&replayed, 400, "invalid_grant");
}

#[tokio::test]
async fn does_not_redeem_a_grant_approved_from_a_revoked_cached_session() {
    let mut auth_options = BetterAuthOptions {
        plugins: with_device(options(), Default::default()),
        ..Default::default()
    };
    auth_options.session.cookie_cache.enabled = Some(true);
    let mut server = Server::with(auth_options).await;
    let client = device_client(&server).await;
    let session = server.get("/get-session").headers(&server.headers()).await;
    cookie_setter(&mut server.user.headers, &session);
    let (device_code, user_code) = request(&server, json!({ "client_id": client })).await;
    verify(&server, &user_code).await;
    let context = server.auth.context().await.unwrap();
    let session = session.json();
    let token = text(&session["session"], "token");
    context
        .internal_adapter
        .as_ref()
        .unwrap()
        .delete_session(token)
        .await
        .unwrap();
    let refused = server.as_user("deviceApprove", json!({ "userCode": user_code }));
    assert_eq!(refused.await.unwrap_err().status, 401);
    let polled = poll(&server, &client, &device_code, &[]).await;
    assert!(!polled.is_ok());
    assert_eq!(polled.json().get("access_token"), None);
}

#[tokio::test]
async fn requires_a_client_id_and_ignores_empty_ones() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let form = [("grant_type", DEVICE), ("device_code", code.as_str())];
    assert_error(&server.token(&form).await, 400, "invalid_request");
    for ids in [["", client.as_str()], [client.as_str(), ""]] {
        let code = approved(&server, &client).await;
        let form = [
            ("grant_type", DEVICE),
            ("device_code", code.as_str()),
            ("client_id", ids[0]),
            ("client_id", ids[1]),
        ];
        assert_ok(&server.token(&form).await);
    }
}

#[tokio::test]
async fn challenges_failed_client_authentication() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let wrong = json!({ "client_id": client, "client_secret": "wrong-secret" });
    let form = [("grant_type", DEVICE), ("device_code", code.as_str())];
    let response = server
        .form_with("/oauth2/token", &basic_headers(&wrong), &form)
        .await;
    assert_error(&response, 401, "invalid_client");
    assert_eq!(
        response.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );
}

// Resources.

#[tokio::test]
async fn rejects_resources_outside_the_provider_policy_before_the_hook() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let device_options = DeviceAuthorizationOptions {
        on_device_auth_request: Some(AsyncCallback::from_async(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })),
        ..Default::default()
    };
    let server = Server::with_plugins(with_device(provider_options(), device_options)).await;
    let client = device_client(&server).await;
    let body = json!({
        "client_id": client,
        "scope": "openid",
        "resource": "https://unregistered.example.com",
    });
    let refused = server.api("deviceCode", ApiInput::new().body(body)).await;
    assert_eq!(refused.unwrap_err().error(), "invalid_target");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    request(&server, json!({ "client_id": client, "scope": "openid" })).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn treats_an_empty_form_resource_as_omitted() {
    let server = server().await;
    let client = device_client(&server).await;
    let form = [
        ("client_id", client.as_str()),
        ("scope", "openid"),
        ("resource", ""),
    ];
    let codes = assert_codes(&server.form("/device/code", &form).await);
    let user_code = text(&codes, "user_code");
    assert_eq!(verify(&server, user_code).await.get("resource"), None);
    approve(&server, user_code).await;
    assert_ok(&poll(&server, &client, text(&codes, "device_code"), &[]).await);
}

#[tokio::test]
async fn rejects_invalid_resource_indicators() {
    let server = server().await;
    let client = device_client(&server).await;
    for resource in [
        json!("https://[invalid"),
        json!("/api"),
        json!(format!("{RESOURCE}#fragment")),
        json!("javascript:alert(1)"),
        json!(42),
        json!([RESOURCE, "/api"]),
    ] {
        let body = json!({ "client_id": client, "resource": resource });
        assert_error(
            &server.post("/device/code", body).await,
            400,
            "invalid_target",
        );
    }
    let form = [
        ("client_id", client.as_str()),
        ("scope", "openid"),
        ("resource", "/relative"),
        ("resource", RESOURCE),
    ];
    let response = server.form("/device/code", &form).await;
    let description = assert_error(&response, 400, "invalid_target");
    assert_eq!(description, "Invalid resource indicator");
}

#[tokio::test]
async fn binds_repeated_form_resources() {
    let server = server().await;
    let client = device_client(&server).await;
    let form = [
        ("client_id", client.as_str()),
        ("scope", "openid"),
        ("resource", RESOURCE),
        ("resource", FILES),
    ];
    let codes = assert_codes(&server.form("/device/code", &form).await);
    let verification = verify(&server, text(&codes, "user_code")).await;
    assert_eq!(verification["resource"], json!([RESOURCE, FILES]));
}

async fn is_stored(server: &Server, code: &str) -> bool {
    server
        .record("deviceCode", &[("deviceCode", code)])
        .await
        .is_some()
}

#[tokio::test]
async fn rejects_a_resource_added_after_approval_without_consuming_the_code() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let widened = poll(&server, &client, &code, &[("resource", RESOURCE)]).await;
    let description = assert_error(&widened, 400, "invalid_target");
    assert_eq!(
        description,
        "Requested resource was not authorized by the user"
    );
    assert!(is_stored(&server, &code).await);
}

#[tokio::test]
async fn keeps_every_approved_resource_refreshable_after_a_narrowed_exchange() {
    let server = server().await;
    let scope = "openid offline_access";
    let client = native_client(&server, &[DEVICE, "refresh_token"], scope).await;
    let resources = json!([RESOURCE, FILES]);
    let body = json!({ "client_id": client, "scope": scope, "resource": resources });
    let code = approved_with(&server, body).await;
    let narrowed = poll(&server, &client, &code, &[("resource", RESOURCE)]).await;
    let narrowed = assert_ok(&narrowed);
    let audience = claims(text(&narrowed, "access_token"))["aud"].to_string();
    assert!(!audience.contains(FILES));
    let refreshed = server
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", text(&narrowed, "refresh_token")),
            ("client_id", &client),
            ("resource", FILES),
        ])
        .await;
    let refreshed = assert_ok(&refreshed);
    let audience = claims(text(&refreshed, "access_token"))["aud"].to_string();
    assert!(audience.contains(FILES));
}

#[tokio::test]
async fn keeps_a_refresh_token_usable_after_narrowing_away_offline_access() {
    let server = server().await;
    let scope = "openid offline_access";
    let client = native_client(&server, &[DEVICE, "refresh_token"], scope).await;
    let body = json!({ "client_id": client, "scope": scope });
    let code = approved_with(&server, body).await;
    let mut tokens = assert_ok(&poll(&server, &client, &code, &[]).await);
    for narrowing in [vec![("scope", "openid")], vec![]] {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", text(&tokens, "refresh_token")),
            ("client_id", &client),
        ];
        form.extend(narrowing);
        let refreshed = server.token(&form).await;
        tokens = assert_ok(&refreshed);
    }
}

// Refusals.

#[tokio::test]
async fn preserves_an_approved_code_when_the_user_lookup_fails() {
    let (server, watch) =
        Server::watched_with(with_device(provider_options(), Default::default())).await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    // The foreign key prevents a missing user, so the lookup finds nothing instead.
    let missing = server.sqlite.is_none();
    assert!(missing, "the database is watched");
    watch.fail(|action, model| {
        action == better_auth_core::db::adapter::AdapterAction::FindOne && model == "user"
    });
    let response = poll(&server, &client, &code, &[]).await;
    assert_eq!(response.status(), 500, "{}", response.text());
    watch.recover();
    assert!(is_stored(&server, &code).await);
}

#[tokio::test]
async fn reports_pending_denied_and_too_frequent_polls() {
    let server = server().await;
    let client = device_client(&server).await;
    let body = json!({ "client_id": client, "scope": "openid" });
    let (code, _) = request(&server, body.clone()).await;
    let first = poll(&server, &client, &code, &[]).await;
    assert_error(&first, 400, "authorization_pending");
    let second = poll(&server, &client, &code, &[]).await;
    assert_error(&second, 400, "slow_down");

    let (code, user_code) = request(&server, body).await;
    verify(&server, &user_code).await;
    let denied = server.as_user("deviceDeny", json!({ "userCode": user_code }));
    denied.await.unwrap();
    let denied = poll(&server, &client, &code, &[]).await;
    assert_error(&denied, 400, "access_denied");
}

#[tokio::test]
async fn rejects_unknown_codes_and_clients() {
    let server = server().await;
    let client = device_client(&server).await;
    let response = poll(&server, &client, "does-not-exist", &[]).await;
    let description = assert_error(&response, 400, "invalid_grant");
    assert_eq!(description, "Invalid device code");
    let response = poll(&server, "unknown-client", "does-not-exist", &[]).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert_eq!(description, "client not found");
}

#[tokio::test]
async fn rejects_a_code_of_another_client_without_revealing_its_scopes() {
    let server = server().await;
    let victim = device_client(&server).await;
    let code = approved(&server, &victim).await;
    let other = device_client(&server).await;
    let narrower = native_client(&server, &[DEVICE], "openid").await;
    let mut responses = Vec::new();
    for client in [&other, &narrower] {
        responses.push(poll(&server, client, &code, &[]).await);
    }
    let confidential = confidential_client(&server, "client_secret_basic").await;
    let form = [("grant_type", DEVICE), ("device_code", code.as_str())];
    responses.push(server.token_as(&confidential, &form).await);
    for response in &responses {
        let description = assert_error(response, 400, "invalid_grant");
        assert_eq!(description, "Client ID mismatch");
    }
}

async fn poll_session(server: &Server, client_id: &str, code: &str) -> TestResponse {
    let body = json!({
        "grant_type": DEVICE,
        "device_code": code,
        "client_id": client_id,
    });
    server.post("/device/token", body).await
}

#[tokio::test]
async fn keeps_oauth_codes_out_of_the_session_flow() {
    let server = server().await;
    let client = device_client(&server).await;
    let code = approved(&server, &client).await;
    let response = poll_session(&server, &client, &code).await;
    let description = assert_error(&response, 400, "invalid_grant");
    assert!(description.contains("/oauth2/token"), "{description}");
    // Also after the client is gone.
    let deleted = server.as_user("deleteOAuthClient", json!({ "client_id": client }));
    deleted.await.unwrap();
    let response = poll_session(&server, &client, &code).await;
    assert_error(&response, 400, "invalid_grant");
    assert!(is_stored(&server, &code).await);
}

#[tokio::test]
async fn still_issues_a_session_token_to_a_first_party_client() {
    let server = Server::with_plugins(vec![standalone()]).await;
    let client = "first-party-cli";
    let code = approved_with(&server, json!({ "client_id": client })).await;
    let tokens = assert_ok(&poll_session(&server, client, &code).await);
    assert!(tokens["access_token"].is_string());
    assert_eq!(tokens["token_type"], "Bearer");
}

#[tokio::test]
async fn does_not_require_open_id_for_device_requests() {
    let options = OAuthOptions {
        require_open_id: true,
        ..options()
    };
    let server = Server::with_plugins(with_device(options, Default::default())).await;
    let client = native_client(&server, &[DEVICE], "profile").await;
    let (device_code, user_code) =
        request(&server, json!({ "client_id": client, "scope": "profile" })).await;
    assert!(!device_code.is_empty() && !user_code.is_empty());
}

#[tokio::test]
async fn keeps_a_standalone_code_in_the_session_flow_after_its_client_registers() {
    const CLIENT: &str = "late-registered-oauth-client";
    let options = OAuthOptions {
        generate_client_id: Some(Callback(Arc::new(|| CLIENT.to_owned()))),
        ..only_open_id()
    };
    let device_options = DeviceAuthorizationOptions {
        validate_client: Some(AsyncCallback::from_async(|id: String| async move {
            Ok(id == CLIENT)
        })),
        ..Default::default()
    };
    let server = Server::with_plugins(with_device(options, device_options)).await;
    let code = approved_with(&server, json!({ "client_id": CLIENT })).await;
    assert_eq!(native_client(&server, &[DEVICE], "openid").await, CLIENT);
    let exchange = poll(&server, CLIENT, &code, &[]).await;
    assert_error(&exchange, 400, "invalid_grant");
    let tokens = assert_ok(&poll_session(&server, CLIENT, &code).await);
    assert!(tokens["access_token"].is_string());
}

#[tokio::test]
async fn reports_an_expired_code() {
    let device_options = DeviceAuthorizationOptions {
        expires_in: "1s".into(),
        interval: "1s".into(),
        ..Default::default()
    };
    let server = Server::with_plugins(with_device(options(), device_options)).await;
    let client = native_client(&server, &[DEVICE], "openid").await;
    let (code, _) = request(&server, json!({ "client_id": client, "scope": "openid" })).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let response = poll(&server, &client, &code, &[]).await;
    assert_error(&response, 400, "expired_token");
}

struct DeviceDiscovery;

#[async_trait::async_trait]
impl ClientDiscovery for DeviceDiscovery {
    fn id(&self) -> &str {
        "device-code-reuse-test"
    }

    fn matches(&self, client_id: &str) -> bool {
        client_id == "discovered-device-client"
    }

    async fn resolve(
        &self,
        _ctx: &SharedContext,
        _provider: &Provider,
        client_id: &str,
        _existing: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(Some(Client {
            client_id: client_id.into(),
            token_endpoint_auth_method: Some("none".into()),
            grant_types: Some(strings(&[DEVICE])),
            scopes: Some(strings(&["openid"])),
            ..Default::default()
        }))
    }
}

#[tokio::test]
async fn keeps_each_instance_bound_to_its_own_provider() {
    let shared = device(Default::default());
    let extension = OAuthProviderExtension {
        client_discovery: vec![Arc::new(DeviceDiscovery)],
        ..Default::default()
    };
    let options = OAuthOptions {
        extensions: vec![Arc::new(extension)],
        ..only_open_id()
    };
    let jwt = || Arc::new(JwtPlugin::default());
    let first = Server::with_plugins(vec![jwt(), provider(options), shared.clone()]).await;
    let _second = Server::with(BetterAuthOptions {
        base_url: Some("http://localhost:3001".into()),
        plugins: vec![jwt(), provider(only_open_id()), shared],
        ..Default::default()
    })
    .await;
    let client = "discovered-device-client";
    let code = approved_with(&first, json!({ "client_id": client, "scope": "openid" })).await;
    assert_error(
        &poll_session(&first, client, &code).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn works_with_databases_that_read_missing_lists_as_empty() {
    let options = OAuthOptions {
        resources: vec![OAuthResourceInput {
            allowed_scopes: Some(strings(&["openid"])),
            ..RESOURCE.into()
        }],
        ..options()
    };
    let plugins = with_device(options, Default::default());
    let lists: Vec<String> = plugins
        .iter()
        .filter_map(|plugin| plugin.schema())
        .flatten()
        .flat_map(|(_, table)| table.fields)
        .filter(|(_, field)| field.field_type == DBFieldType::StringArray)
        .map(|(name, _)| name)
        .collect();
    assert!(lists.iter().any(|name| name == "resources"));
    let (server, watch) = Server::watched_with(plugins).await;
    let client = native_client(&server, &[DEVICE], "openid").await;
    let approve_without_resource = || async {
        let body = json!({ "client_id": client, "scope": "openid" });
        let code = approved_with(&server, body).await;
        let empty = json!({ "resources": [] });
        server
            .update("deviceCode", &[("deviceCode", &code)], empty)
            .await;
        code
    };
    let code = approve_without_resource().await;
    let tokens = assert_ok(&poll(&server, &client, &code, &[]).await);
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "openid");
    let code = approve_without_resource().await;
    let refused = poll(&server, &client, &code, &[("resource", RESOURCE)]).await;
    assert_error(&refused, 400, "invalid_target");
    for record in watch.written() {
        for name in &lists {
            assert_ne!(
                record.get(name),
                Some(&DbValue::Null),
                "{name} in {record:?}"
            );
        }
    }
}
