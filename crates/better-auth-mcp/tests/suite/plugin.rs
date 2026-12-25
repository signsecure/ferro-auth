//! `plugin.test.ts`

use std::sync::Arc;

use axum::http::Method;
use better_auth_core::types::Plugin;
use better_auth_mcp::{
    McpOptions, McpProtectedRequestHandlerOptions, RequireMcpAuthOptions,
    create_mcp_protected_request_handler, mcp, require_mcp_auth,
};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::{DEVICE_CODE_GRANT_TYPE, oauth_device_authorization};
use better_auth_oauth2::DPOP_SIGNING_ALGORITHMS;
use better_auth_plugins_auth::jwt::JwtPlugin;
use serde_json::{Value, json};

use super::common::*;

const ORIGIN: &str = "http://localhost:3000";
const BASE: &str = "http://localhost:3000/api/auth";
const WELL_KNOWN: &str = "http://localhost:3000/.well-known/oauth-protected-resource";

async fn server() -> Server {
    Server::new(ORIGIN, BASE, oauth()).await
}

fn registrable() -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        ..oauth()
    }
}

fn plugin(resource: &str) -> better_auth_core::error::Result<impl Plugin + use<>> {
    let resource = resource.to_owned();
    mcp(McpOptions {
        resource,
        oauth: oauth(),
    })
}

// Registration.

#[test]
fn registered_clients_get_the_resource() {
    let options = McpOptions {
        resource: BASE.into(),
        oauth: oauth(),
    };
    let plugin = mcp(options).unwrap();
    let defaults = &plugin.provider().client_registration_default_resources;
    assert_eq!(defaults, &Some(strings(&[BASE])));
}

#[tokio::test]
async fn registers_clients_only_when_enabled() {
    let server = server().await;
    let body = json!({
        "client_name": "test-public-client",
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none",
        "application_type": "native",
    });
    assert_eq!(server.post("/oauth2/register", body).await.status(), 403);

    let server = Server::new(ORIGIN, BASE, registrable()).await;
    let metadata = server.api("getOAuthServerConfig", json!({})).await;
    let endpoint = format!("{BASE}/oauth2/register");
    assert_eq!(metadata["registration_endpoint"], endpoint);
    assert_eq!(metadata.get("client_id_metadata_document_supported"), None);
    let body = json!({
        "client_name": "explicit DCR client",
        "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none",
    });
    let response = server.post("/oauth2/register", body).await;
    assert_eq!(response.status(), 201);
    let client = response.json();
    assert_eq!(client["resources"], json!([BASE]));
    assert_eq!(client["token_endpoint_auth_method"], "none");
}

// Metadata.

#[tokio::test]
async fn describes_the_authorization_server() {
    let server = server().await;
    let response = server.get("/.well-known/oauth-authorization-server").await;
    assert_eq!(response.status(), 200);
    let metadata = response.json();
    assert_eq!(metadata["issuer"], BASE);
    for (name, path) in [
        ("authorization_endpoint", "authorize"),
        ("token_endpoint", "token"),
        ("userinfo_endpoint", "userinfo"),
    ] {
        assert_eq!(metadata[name], format!("{BASE}/oauth2/{path}"));
    }
    for name in [
        "registration_endpoint",
        "client_id_metadata_document_supported",
    ] {
        assert_eq!(metadata.get(name), None, "{name}");
    }
    let has = |name: &str, value: &str| metadata[name].as_array().unwrap().contains(&value.into());
    assert!(has("scopes_supported", "offline_access"));
    assert!(!has("id_token_signing_alg_values_supported", "none"));
}

#[tokio::test]
async fn composes_with_device_authorization() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(JwtPlugin::default()),
        Arc::new(plugin(BASE).unwrap()),
        Arc::new(oauth_device_authorization(Default::default()).unwrap()),
    ];
    let server = Server::with_plugins(ORIGIN, plugins).await;
    let metadata = server.api("getOAuthServerConfig", json!({})).await;
    assert_eq!(
        metadata["device_authorization_endpoint"],
        format!("{BASE}/device/code")
    );
    let grants = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grants.contains(&DEVICE_CODE_GRANT_TYPE.into()));
}

fn resource_metadata(scopes: Option<Value>) -> Value {
    let mut metadata = json!({
        "resource": BASE,
        "authorization_servers": [BASE],
        "bearer_methods_supported": ["header"],
        "dpop_signing_alg_values_supported": DPOP_SIGNING_ALGORITHMS,
    });
    if let Some(scopes) = scopes {
        metadata["scopes_supported"] = scopes;
    }
    metadata
}

#[tokio::test]
async fn describes_the_resource() {
    let server = server().await;
    let response = server.get(WELL_KNOWN).await;
    assert_eq!(
        (response.status(), response.json()),
        (200, resource_metadata(None))
    );
    let head = server.request(Method::HEAD, WELL_KNOWN).await;
    assert_eq!((head.status(), head.text()), (200, String::new()));
    let content_type = head.header("content-type").unwrap();
    assert!(content_type.contains("application/json"), "{content_type}");
    let refused = server.request(Method::POST, WELL_KNOWN).await;
    assert_eq!(
        (refused.status(), refused.header("allow")),
        (405, Some("GET, HEAD"))
    );

    // Only scopes that concern the resource are listed.
    let options = OAuthOptions {
        scopes: Some(strings(&["openid", "offline_access", "mcp:read"])),
        ..oauth()
    };
    let server = Server::new(ORIGIN, BASE, options).await;
    let response = server.get(WELL_KNOWN).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json(),
        resource_metadata(Some(json!(["mcp:read"])))
    );
}

#[tokio::test]
async fn keeps_the_trailing_slash_of_a_resource() {
    let resource = "http://localhost:3000/api/";
    let server = Server::new(ORIGIN, resource, oauth()).await;
    let response = server.get(&format!("{WELL_KNOWN}/api")).await;
    assert_eq!(
        (response.status(), &response.json()["resource"]),
        (200, &json!(resource))
    );
}

#[test]
fn needs_the_canonical_url_of_a_resource() {
    for resource in INVALID_RESOURCES {
        let error = plugin(resource).map(|_| ()).unwrap_err().to_string();
        assert!(error.contains("MCP resource"), "{resource}: {error}");
    }
    for resource in VALID_RESOURCES {
        assert!(plugin(resource).is_ok(), "{resource}");
    }
}

// The protected endpoint.

#[tokio::test]
async fn challenges_requests_without_a_valid_token() {
    let server = server().await;
    let options = RequireMcpAuthOptions::default();
    let handler = require_mcp_auth(server.auth.clone(), unreachable, options).unwrap();
    let url = "http://localhost:3000/mcp";
    let metadata = format!("resource_metadata=\"{WELL_KNOWN}/api/auth\"");
    let response = send(&handler, request(url, &[])).await;
    assert_eq!(challenge(&response), (401, format!("Bearer {metadata}")));
    let response = send(&handler, bearer(url, "invalid-token")).await;
    let expected = format!(
        r#"Bearer error="invalid_token", error_description="no token payload", {metadata}"#
    );
    assert_eq!(challenge(&response), (401, expected));
}

#[tokio::test]
async fn accepts_a_retry_with_more_scopes() {
    let key = Key::new("ES256");
    let options = McpProtectedRequestHandlerOptions {
        jwks_url: Some(key.publish().await.url),
        required_scopes: Some(strings(&["mcp:write"])),
        ..McpProtectedRequestHandlerOptions::new(BASE, BASE)
    };
    let handler = create_mcp_protected_request_handler(options, |request, claims| {
        assert_eq!(claims["scope"], "mcp:read mcp:write");
        echo(request, claims)
    })
    .unwrap();
    let send_with = |scope: &str| {
        let claims = json!({ "iss": BASE, "aud": BASE, "sub": "user-real", "scope": scope });
        send(
            &handler,
            bearer("http://localhost:3000/mcp", &key.sign(claims)),
        )
    };
    let (status, header) = challenge(&send_with("mcp:read").await);
    assert_eq!(status, 403);
    assert!(header.contains("scope=\"mcp:write\""), "{header}");
    assert!(!header.contains("scope=\"mcp:read"), "{header}");
    let response = send_with("mcp:read mcp:write").await;
    assert_eq!(
        (response.status(), &response.json()["sub"]),
        (200, &json!("user-real"))
    );
}

// The flow of a client.

const SCOPE: &str = "openid offline_access";

/// Redeems a new code for tokens.
async fn tokens(server: &Server, id: &str, secret: Option<&str>) -> Value {
    let params = [
        ("redirect_uri", CALLBACK),
        ("scope", SCOPE),
        ("prompt", "consent"),
    ];
    let grant = server.authorize(id, &params).await;
    assert_eq!(grant.param("state"), "mcp-state");
    let (code, verifier) = (grant.param("code"), grant.verifier);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("code_verifier", &verifier),
        ("redirect_uri", CALLBACK),
    ];
    if secret.is_none() {
        form.push(("client_id", id));
    }
    let credentials = secret.map(|secret| (id, secret));
    let response = server.form("/oauth2/token", credentials, &form).await;
    assert_eq!(response.status(), 200, "{}", response.text());
    response.json()
}

#[tokio::test]
async fn issues_and_refreshes_tokens() {
    let server = server().await;
    let body = json!({
        "client_name": "test-pkce-client",
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none",
        "application_type": "native",
    });
    let client = server.api("adminCreateOAuthClient", body).await;
    let id = text(&client, "client_id");
    let issued = tokens(&server, id, None).await;
    for name in ["access_token", "id_token", "refresh_token"] {
        assert!(issued[name].is_string(), "{name}");
    }
    assert_eq!(
        (&issued["token_type"], &issued["scope"]),
        (&json!("Bearer"), &json!(SCOPE))
    );

    // Parallel refreshes get the same tokens.
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", text(&issued, "refresh_token")),
        ("client_id", id),
    ];
    let first = server.form("/oauth2/token", None, &form).await.json();
    let replay = server.form("/oauth2/token", None, &form).await.json();
    assert_ne!(first["refresh_token"], issued["refresh_token"]);
    for name in [
        "access_token",
        "refresh_token",
        "id_token",
        "expires_at",
        "token_type",
        "scope",
    ] {
        assert!(!first[name].is_null(), "{name}");
        assert_eq!(replay[name], first[name], "{name}");
    }
    assert!(replay["expires_in"].as_i64() <= first["expires_in"].as_i64());
}

#[tokio::test]
async fn confidential_clients_authenticate_to_refresh() {
    let server = Server::new(ORIGIN, BASE, registrable()).await;
    let body = json!({
        "client_name": "test-refresh-confidential-client",
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "client_secret_basic",
        "application_type": "native",
    });
    let client = server.post("/oauth2/register", body).await.json();
    let (id, secret) = (text(&client, "client_id"), text(&client, "client_secret"));
    let issued = tokens(&server, id, Some(secret)).await;
    let token = text(&issued, "refresh_token");
    let refresh = async |credentials, client_id: Option<&str>| {
        let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
        form.extend(client_id.map(|id| ("client_id", id)));
        server.form("/oauth2/token", credentials, &form).await
    };
    let set_disabled = async |is_disabled: bool| {
        let args = better_auth_core::db::adapter::UpdateArgs::new(
            "oauthClient",
            vec![better_auth_core::db::adapter::Where::eq("clientId", id)],
            [("disabled".to_owned(), is_disabled.into())]
                .into_iter()
                .collect(),
        );
        assert!(server.db().await.update(args).await.unwrap().is_some());
    };

    let without_secret = refresh(None, Some(id)).await;
    let with_wrong_secret = refresh(Some((id, "wrong-secret")), None).await;
    set_disabled(true).await;
    let while_disabled = refresh(Some((id, secret)), None).await;
    set_disabled(false).await;
    for (response, status) in [
        (without_secret, 400),
        (with_wrong_secret, 401),
        (while_disabled, 401),
    ] {
        let body = response.json();
        assert_eq!(
            (response.status(), &body["error"]),
            (status, &json!("invalid_client"))
        );
        assert_eq!(body.get("access_token"), None);
        let expected = (status == 401).then_some("Basic realm=\"oauth\"");
        assert_eq!(response.header("www-authenticate"), expected);
    }

    let response = refresh(Some((id, secret)), None).await;
    assert_eq!(response.status(), 200);
    let refreshed = response.json();
    assert!(refreshed["access_token"].is_string() && refreshed["refresh_token"].is_string());
    assert_ne!(refreshed["refresh_token"], token);
}
