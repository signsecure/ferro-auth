//! `oauth-endpoint.integration.test.ts`

use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::utils::params::SearchParams;
use serde_json::{Value, json};

use super::common::*;

async fn setup() -> (Server, Value) {
    let server = Server::with_plugins(plugins_for(options(), ORIGIN)).await;
    let client = server.client(true).await;
    (server, client)
}

async fn post(path: &str, form: &[(&str, &str)]) -> (u16, Value) {
    let (server, _) = setup().await;
    let response = server.form(path, form).await;
    (response.status(), response.json())
}

fn required(description: &str) -> (u16, Value) {
    let body = json!({ "error": "invalid_request", "error_description": description });
    (400, body)
}

#[tokio::test]
async fn rejects_repeated_client_authentication_fields() {
    let (server, client) = setup().await;
    for path in ["/oauth2/introspect", "/oauth2/revoke"] {
        let form = [
            ("client_id", text(&client, "client_id")),
            ("client_secret", text(&client, "client_secret")),
            ("client_secret", "duplicate-secret"),
            ("token", "opaque-token"),
        ];
        let response = server.form(path, &form).await;
        assert_eq!(response.status(), 400);
        assert_eq!(response.json()["error"], "invalid_request");
    }
}

#[tokio::test]
async fn a_token_request_needs_a_grant_type() {
    assert_eq!(
        post("/oauth2/token", &[]).await,
        required("grant_type is required")
    );
}

#[tokio::test]
async fn a_token_request_needs_a_supported_grant_type() {
    let (status, body) = post("/oauth2/token", &[("grant_type", "password")]).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn revocation_ignores_an_unknown_hint() {
    let form = [("token", "placeholder"), ("token_type_hint", "id_token")];
    let (_, body) = post("/oauth2/revoke", &form).await;
    assert_ne!(body["error"], "unsupported_token_type");
}

#[tokio::test]
async fn revocation_and_introspection_need_a_token() {
    for path in ["/oauth2/revoke", "/oauth2/introspect"] {
        assert_eq!(post(path, &[]).await, required("token is required"));
    }
}

#[tokio::test]
async fn disabled_registration_comes_before_validation() {
    let (server, _) = setup().await;
    for body in [
        json!({}),
        // The supported methods do not leak either.
        json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "not_a_real_method",
        }),
    ] {
        let request = server.post("/oauth2/register", body);
        let response = request.headers(&server.headers()).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["error"], "access_denied");
    }
}

async fn authorize(change: impl FnOnce(Params) -> Params) -> Location {
    let (server, client) = setup().await;
    let params = Params::default()
        .set("client_id", text(&client, "client_id"))
        .set("redirect_uri", CALLBACK)
        .set("response_type", "code")
        .set("scope", "openid")
        .set("state", "opaque-state-abc");
    server.authorize(&change(params)).await
}

#[tokio::test]
async fn reports_an_implicit_response_type_in_the_fragment() {
    let location = authorize(|it| it.set("response_type", "token").without("scope")).await;
    assert!(location.0.starts_with(CALLBACK));
    let url = location.url();
    let params = SearchParams::parse(url.fragment().unwrap());
    assert_eq!(params.get("error"), Some("unsupported_response_type"));
    assert!(params.has("error_description"));
    assert_eq!(params.get("state"), Some("opaque-state-abc"));
    assert!(params.has("iss"));
}

#[tokio::test]
async fn response_mode_overrides_the_implicit_default() {
    let location = authorize(|params| {
        params
            .set("response_type", "token")
            .set("response_mode", "query")
            .without("scope")
    })
    .await;
    assert_eq!(location.url().fragment(), None);
    assert_eq!(location.error().unwrap(), "unsupported_response_type");
}

#[tokio::test]
async fn rejects_a_repeated_response_type() {
    let location = authorize(|it| it.add("response_type", "token").without("scope")).await;
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(
        location
            .param("error_description")
            .unwrap()
            .contains("response_type")
    );
}

#[tokio::test]
async fn reports_a_missing_response_type_to_a_trusted_uri() {
    let location = authorize(|it| it.without("response_type").without("scope")).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(
        location
            .param("error_description")
            .unwrap()
            .contains("response_type")
    );
    assert_eq!(location.param("state").unwrap(), "opaque-state-abc");
    assert!(location.param("iss").is_some());
}

#[tokio::test]
async fn reports_a_missing_response_type_on_the_error_page_for_an_unregistered_uri() {
    let location = authorize(|params| {
        params
            .without("response_type")
            .set("redirect_uri", "https://evil.example.com/callback")
    })
    .await;
    assert_eq!(location.base(), format!("{ISSUER}/error"));
    assert!(!location.has("evil.example.com"));
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(
        location
            .param("error_description")
            .unwrap()
            .contains("response_type")
    );
}

#[tokio::test]
async fn accepts_a_form_post_request() {
    let (server, client) = setup().await;
    let params = Params::new(&client, "openid", "post-authorization-state");
    let response = server
        .request(::http::Method::POST, "/oauth2/authorize")
        .headers(&server.headers())
        .header("origin", ORIGIN)
        .body("application/x-www-form-urlencoded", params.0.to_string())
        .await;
    assert!(response.is_redirect(), "{response:?}");
    let location = Location(response.location().into());
    assert_eq!(location.base(), CALLBACK);
    assert!(!location.code().is_empty());
    assert_eq!(location.param("state").unwrap(), "post-authorization-state");
    assert!(location.param("iss").is_some());
}

/// Sends the same authorization request as a query and as a form.
async fn get_and_post(server: &Server, params: &Params) -> [Location; 2] {
    let posted = server
        .request(::http::Method::POST, "/oauth2/authorize")
        .headers(&server.headers())
        .header("origin", ORIGIN)
        .body("application/x-www-form-urlencoded", params.0.to_string())
        .await;
    assert!(posted.is_redirect(), "{posted:?}");
    [
        server.authorize(params).await,
        Location(posted.location().into()),
    ]
}

#[tokio::test]
async fn a_form_cannot_repeat_a_parameter_either() {
    let (server, client) = setup().await;
    for (name, value) in [
        ("response_type", "code"),
        ("redirect_uri", CALLBACK),
        ("client_id", text(&client, "client_id")),
        ("state", "other"),
    ] {
        let params = Params::new(&client, "openid", "state").add(name, value);
        let [get, post] = get_and_post(&server, &params).await;
        assert_eq!(get, post, "{name}");
        assert_eq!(post.error().as_deref(), Some("invalid_request"), "{name}");
        assert_eq!(post.param("code"), None);
    }
}

#[tokio::test]
async fn a_form_can_have_several_resources() {
    let resources = ["https://api.example.com/a", "https://api.example.com/b"];
    let server = Server::new(OAuthOptions {
        resources: resources.map(Into::into).to_vec(),
        enforce_per_client_resources: Some(false),
        ..options()
    })
    .await;
    let client = server.client(true).await;
    let (verifier, challenge) = pkce();
    let params = Params::new(&client, "email", "state")
        .set("code_challenge", &challenge)
        .add("resource", resources[0])
        .add("resource", resources[1]);
    for location in get_and_post(&server, &params).await {
        let grant = Grant {
            code: location.code(),
            verifier: verifier.clone(),
        };
        let tokens = assert_ok(&server.redeem(&client, &grant, &[]).await);
        let audience = claims(text(&tokens, "access_token"))["aud"].clone();
        assert_eq!(audience, json!(resources));
    }
}

#[tokio::test]
async fn a_token_request_checks_each_resource() {
    let api = "https://api.example.com";
    let server = Server::new(OAuthOptions {
        scopes: Some(vec!["openid".into(), "read".into()]),
        resources: vec![api.into()],
        enforce_per_client_resources: Some(false),
        client_privileges: everyone(),
        ..options()
    })
    .await;
    let client = server
        .admin_client(json!({
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "client_secret_post",
            "client_credentials_scopes": ["read"],
        }))
        .await;
    let send = async |resources: &[&str]| {
        let mut form = vec![("grant_type", "client_credentials")];
        form.extend(resources.iter().map(|it| ("resource", *it)));
        server.token_as(&client, &form).await
    };
    // Validation refuses them, before anything looks them up.
    for resources in [
        &["not a uri"][..],
        &["not a uri", api],
        &[api, "not a uri"],
        &[api, "not a uri", api],
    ] {
        let response = send(resources).await;
        let description = assert_error(&response, 400, "invalid_request");
        assert_eq!(description, "resource: Invalid input", "{resources:?}");
    }
    let tokens = assert_ok(&send(&[api, api]).await);
    assert_eq!(claims(text(&tokens, "access_token"))["aud"], api);
}

#[tokio::test]
async fn does_not_support_request_objects() {
    for (name, value, error) in [
        (
            "request",
            "eyJhbGciOiJub25lIn0.eyJzdGF0ZSI6Imp3dC1zdGF0ZSJ9.",
            "request_not_supported",
        ),
        ("request", "", "request_not_supported"),
        (
            "request_uri",
            "https://rp.example.com/request.jwt",
            "request_uri_not_supported",
        ),
        ("request_uri", "", "request_uri_not_supported"),
    ] {
        let location = authorize(|params| params.set(name, value)).await;
        assert_eq!(location.base(), CALLBACK);
        assert_eq!(location.error().unwrap(), error);
        assert_eq!(location.param("code"), None);
    }
}

#[tokio::test]
async fn reports_a_missing_client_id_on_the_error_page() {
    let location = authorize(|params| params.without("client_id")).await;
    assert_eq!(location.base(), format!("{ISSUER}/error"));
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(location.param("error_description").is_some());
}

#[tokio::test]
async fn reports_an_invalid_response_type_on_the_error_page_for_an_unregistered_uri() {
    let location = authorize(|params| {
        params
            .set("response_type", "token")
            .set("redirect_uri", "http://evil.example.com/callback")
    })
    .await;
    assert!(!location.0.starts_with("http://evil.example.com"));
}

#[tokio::test]
async fn end_session_without_a_hint_needs_confirmation() {
    let (server, _) = setup().await;
    let response = server
        .get("/oauth2/end-session")
        .headers(&server.headers())
        .await;
    let expected = required("User confirmation is required to complete logout");
    assert_eq!((response.status(), response.json()), expected);
}
