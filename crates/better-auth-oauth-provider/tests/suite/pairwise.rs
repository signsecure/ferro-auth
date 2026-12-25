//! `pairwise.test.ts`

use better_auth::api::ApiInput;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::oauth_provider;
use better_auth_oauth_provider::types::{Client, OAuthOptions};
use better_auth_oauth_provider::utils::resolve_subject_identifier;
use serde_json::{Value, json};

use super::common::*;

const SECRET: &str = "test-pairwise-secret-key-32chars!!";
const RESOURCE: &str = "https://myapi.example.com";
const SCOPE: &str = "openid profile email offline_access";

fn pairwise_options() -> OAuthOptions {
    OAuthOptions {
        pairwise_secret: Some(SECRET.into()),
        ..options()
    }
}

async fn setup() -> Server {
    let options = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..pairwise_options()
    };
    Server::with_plugins(plugins_for(options, ORIGIN)).await
}

async fn client_at(server: &Server, redirect_uri: &str, subject_type: Option<&str>) -> Value {
    let mut body = json!({
        "redirect_uris": [redirect_uri],
        "application_type": "native",
        "skip_consent": true,
    });
    if let Some(subject_type) = subject_type {
        body["subject_type"] = subject_type.into();
    }
    server.admin_client(body).await
}

async fn tokens(server: &Server, client: &Value, extra: &[(&str, &str)]) -> Value {
    let redirect_uri = client["redirect_uris"][0].as_str().unwrap();
    let (verifier, challenge) = pkce();
    let params = Params::new(client, SCOPE, "test-state")
        .set("redirect_uri", redirect_uri)
        .set("code_challenge", &challenge);
    let code = server.authorize(&params).await.code();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", &*code),
        ("code_verifier", &*verifier),
        ("redirect_uri", redirect_uri),
    ];
    form.extend_from_slice(extra);
    assert_ok(&server.token_as(client, &form).await)
}

/// The subject of an ID token.
async fn subject(server: &Server, client: &Value) -> String {
    let tokens = tokens(server, client, &[]).await;
    text(&claims(text(&tokens, "id_token")), "sub").to_owned()
}

#[tokio::test]
async fn gives_each_sector_its_own_subject() {
    let server = setup().await;
    let first = client_at(&server, CALLBACK, Some("pairwise")).await;
    let other_host = "http://127.0.0.1:6000/api/auth/callback/test";
    let other = client_at(&server, other_host, Some("pairwise")).await;
    let other_path = "http://localhost:5000/api/auth/callback/test-same-host";
    let same_host = client_at(&server, other_path, Some("pairwise")).await;
    let public = client_at(&server, CALLBACK, None).await;

    let expected = subject(&server, &first).await;
    assert!(!expected.is_empty());
    assert_eq!(subject(&server, &first).await, expected);
    assert_eq!(subject(&server, &same_host).await, expected);
    assert_ne!(subject(&server, &other).await, expected);
    assert_ne!(expected, server.user_id());
    assert_eq!(subject(&server, &public).await, server.user_id());
}

#[tokio::test]
async fn shows_the_same_subject_everywhere_but_in_jwt_access_tokens() {
    let server = setup().await;
    let client = client_at(&server, CALLBACK, Some("pairwise")).await;
    let issued = tokens(&server, &client, &[]).await;
    let subject = claims(text(&issued, "id_token"))["sub"].clone();
    let token = text(&issued, "access_token");
    assert_eq!(assert_ok(&server.userinfo(token).await)["sub"], subject);
    let introspected = assert_ok(&server.introspect(&client, token).await);
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected["sub"], subject);

    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", text(&issued, "refresh_token")),
    ];
    let refreshed = assert_ok(&server.token_as(&client, &form).await);
    assert_eq!(claims(text(&refreshed, "id_token"))["sub"], subject);

    let issued = tokens(&server, &client, &[("resource", RESOURCE)]).await;
    assert_eq!(claims(text(&issued, "id_token"))["sub"], subject);
    let access = claims(text(&issued, "access_token"));
    assert_eq!(access["sub"], server.user_id());
}

#[tokio::test]
async fn needs_a_secret_for_pairwise_clients() {
    let server = Server::new(options()).await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "subject_type": "pairwise",
    });
    let refused = server.as_user("adminCreateOAuthClient", body).await;
    assert_eq!(refused.unwrap_err().status, 400);

    let server = Server::new(pairwise_options()).await;
    let client = client_at(&server, CALLBACK, Some("pairwise")).await;
    assert_eq!(client["subject_type"], "pairwise");
    let client = client_at(&server, CALLBACK, None).await;
    assert_eq!(client.get("subject_type"), None);
}

#[tokio::test]
async fn an_empty_secret_is_no_secret() {
    let server = Server::new(OAuthOptions {
        pairwise_secret: Some(String::new()),
        ..options()
    })
    .await;
    let metadata = server.api("getOpenIdConfig", ApiInput::new()).await;
    let supported = metadata.unwrap()["subject_types_supported"].clone();
    assert_eq!(supported, json!(["public"]));
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "subject_type": "pairwise",
    });
    let refused = server.as_user("adminCreateOAuthClient", body).await;
    let refused = refused.unwrap_err();
    assert_eq!(
        (refused.status, refused.error()),
        (400, "invalid_client_metadata")
    );

    // Even a client that was stored as pairwise has one subject everywhere.
    let client = client_at(&server, CALLBACK, None).await;
    let id = text(&client, "client_id");
    let update = json!({ "subjectType": "pairwise" });
    server
        .update("oauthClient", &[("clientId", id)], update)
        .await;
    let issued = tokens(&server, &client, &[]).await;
    let subject = claims(text(&issued, "id_token"))["sub"].clone();
    let info = server.userinfo(text(&issued, "access_token")).await;
    assert_eq!(assert_ok(&info)["sub"], subject);
    assert_eq!(subject, server.user_id());
}

#[tokio::test]
async fn needs_redirect_uris_that_identify_a_sector() {
    let server = Server::new(pairwise_options()).await;
    for uris in [
        json!(["com.vendor.app:/cb"]),
        json!(["com.vendor.app://host.example/cb"]),
        json!(["https://app.example.com/cb", "com.vendor.app:/cb"]),
    ] {
        let body = json!({
            "redirect_uris": uris,
            "application_type": "native",
            "token_endpoint_auth_method": "none",
            "subject_type": "pairwise",
        });
        let refused = server.as_user("adminCreateOAuthClient", body.clone()).await;
        let refused = refused.unwrap_err();
        let error = (refused.status, refused.error());
        assert_eq!(error, (400, "invalid_client_metadata"), "{uris}");
        assert!(refused.description().contains("pairwise"), "{refused:?}");
    }

    // Stored clients without a host do not share the subjects of a sector.
    let client = |uri: &str| Client {
        subject_type: Some("pairwise".into()),
        redirect_uris: Some(strings(&[uri])),
        ..Default::default()
    };
    let resolve = |uri| resolve_subject_identifier("user", &client(uri), &pairwise_options());
    for uri in ["com.vendor.app:/cb", "com.other.app:/cb"] {
        assert!(resolve(uri).is_err(), "{uri}");
    }
    assert!(resolve("https://app.example.com/cb").is_ok());
}

#[tokio::test]
async fn needs_one_host_for_the_redirect_uris() {
    let server = Server::new(pairwise_options()).await;
    let body = |hosts: [&str; 2]| {
        let uris = hosts.map(|host| format!("https://{host}/callback"));
        json!({ "redirect_uris": uris, "subject_type": "pairwise", "skip_consent": true })
    };
    let hosts = ["app-a.example.com", "app-b.example.com"];
    let refused = server.as_user("adminCreateOAuthClient", body(hosts)).await;
    assert_eq!(refused.unwrap_err().status, 400);
    let hosts = ["app.example.com/a", "app.example.com/b"];
    let client = server.admin_client(body(hosts)).await;
    assert_eq!(client["subject_type"], "pairwise");
}

#[tokio::test]
async fn registers_pairwise_clients_dynamically() {
    let server = Server::new(OAuthOptions {
        allow_dynamic_client_registration: true,
        ..pairwise_options()
    })
    .await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "subject_type": "pairwise",
        "token_endpoint_auth_method": "none",
    });
    let request = server.post("/oauth2/register", body);
    let response = request.headers(&server.headers()).await;
    assert!(response.is_ok(), "{}", response.text());
    assert_eq!(response.json()["subject_type"], "pairwise");
}

#[tokio::test]
async fn refuses_custom_schemes_with_a_host() {
    let server = Server::new(pairwise_options()).await;
    let custom = "app://rp.example.com/callback";
    let mut body = json!({
        "redirect_uris": [custom],
        "application_type": "native",
        "token_endpoint_auth_method": "none",
    });
    server.admin_client(body.clone()).await;
    body["subject_type"] = "pairwise".into();
    let refused = server.as_user("adminCreateOAuthClient", body).await;
    assert_eq!(refused.unwrap_err().error(), "invalid_client_metadata");

    let client = server
        .admin_client(json!({
            "redirect_uris": ["https://rp.example.com/callback"],
            "subject_type": "pairwise",
        }))
        .await;
    let update = json!({
        "client_id": client["client_id"],
        "update": { "application_type": "native", "redirect_uris": [custom] },
    });
    let refused = server.as_user("adminUpdateOAuthClient", update).await;
    assert_eq!(refused.unwrap_err().error(), "invalid_client_metadata");
}

#[test]
fn needs_a_secret_of_32_characters() {
    let with_secret = |secret: &str| {
        oauth_provider(OAuthOptions {
            pairwise_secret: Some(secret.into()),
            ..options()
        })
    };
    let error = with_secret("too-short")
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("pairwiseSecret must be at least 32 characters"),
        "{error}"
    );
    assert!(with_secret("a-valid-secret-that-is-32-chars!").is_ok());
}

#[tokio::test]
async fn announces_the_subject_types() {
    for (options, expected) in [
        (pairwise_options(), json!(["public", "pairwise"])),
        (options(), json!(["public"])),
    ] {
        let server = Server::new(options).await;
        let metadata = server
            .api("getOpenIdConfig", ApiInput::new())
            .await
            .unwrap();
        assert_eq!(metadata["subject_types_supported"], expected);
    }
}

#[tokio::test]
async fn keeps_the_client_id_as_the_subject_of_its_own_tokens() {
    let server = Server::new(OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        scopes: Some(strings(&["read:posts"])),
        client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
        ..pairwise_options()
    })
    .await;
    for redirect_uris in [Some(json!(["https://machine.example.com/callback"])), None] {
        let mut body = json!({
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
            "client_credentials_scopes": ["read:posts"],
            "subject_type": "pairwise",
        });
        if let Some(uris) = redirect_uris {
            body["redirect_uris"] = uris;
        }
        let machine = server.admin_client(body).await;
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "read:posts"),
            ("resource", RESOURCE),
        ];
        let issued = assert_ok(&server.token_as(&machine, &form).await);
        let token = text(&issued, "access_token");
        assert_eq!(claims(token)["sub"], machine["client_id"]);
        let form = [("token", token)];
        let response = server.form_as(&machine, "/oauth2/introspect", &form).await;
        let introspected = assert_ok(&response);
        assert_eq!(introspected["active"], true);
        assert_eq!(introspected["sub"], machine["client_id"]);
        assert_eq!(introspected["client_id"], machine["client_id"]);
    }
}
