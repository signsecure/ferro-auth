//! `authorize-loopback.test.ts`

use serde_json::json;

use super::common::*;

async fn setup() -> (Server, Params) {
    let server = Server::new(options()).await;
    let client = server
        .admin_client(json!({
            "redirect_uris": [
                "http://localhost/callback?source=cli",
                "http://localhost:8080/portful-callback",
                "http://127.0.0.1/callback",
            ],
            "application_type": "native",
            "skip_consent": true,
        }))
        .await;
    let params = Params::new(&client, "openid", "state");
    (server, params)
}

async fn accepts(redirect_uri: &str) {
    let (server, params) = setup().await;
    let location = server
        .authorize(&params.set("redirect_uri", redirect_uri))
        .await;
    let expected = Location(redirect_uri.into());
    assert_eq!(location.base(), expected.base());
    assert_eq!(location.param("source"), expected.param("source"));
    assert!(!location.code().is_empty());
    assert_eq!(location.param("state").as_deref(), Some("state"));
    assert_eq!(location.error(), None);
}

#[tokio::test]
async fn accepts_an_ephemeral_port_for_localhost() {
    accepts("http://localhost:51234/callback?source=cli").await;
}

#[tokio::test]
async fn accepts_a_different_port_for_a_portful_localhost_registration() {
    accepts("http://localhost:51234/portful-callback").await;
}

#[tokio::test]
async fn preserves_loopback_ipv4_port_variance() {
    accepts("http://127.0.0.1:51234/callback").await;
}

#[tokio::test]
async fn rejects_any_other_change() {
    let (server, params) = setup().await;
    for (component, redirect_uri, error) in [
        (
            "path",
            "http://localhost:51234/other?source=cli",
            "invalid_redirect",
        ),
        (
            "query",
            "http://localhost:51234/callback?source=other",
            "invalid_redirect",
        ),
        (
            "protocol",
            "https://localhost:51234/callback?source=cli",
            "invalid_redirect",
        ),
        (
            "localhost subdomain",
            "http://tenant.localhost:51234/callback?source=cli",
            "invalid_redirect",
        ),
        (
            "fragment",
            "http://localhost:51234/callback?source=cli#fragment",
            "invalid_request",
        ),
        (
            "empty fragment",
            "http://localhost:51234/callback?source=cli#",
            "invalid_request",
        ),
        (
            "userinfo",
            "http://user:password@localhost:51234/callback?source=cli",
            "invalid_redirect",
        ),
        (
            "scheme casing",
            "HTTP://localhost:51234/callback?source=cli",
            "invalid_redirect",
        ),
        (
            "hostname casing",
            "http://LOCALHOST:51234/callback?source=cli",
            "invalid_redirect",
        ),
        (
            "dot path segment",
            "http://localhost:51234/path/../callback?source=cli",
            "invalid_redirect",
        ),
        (
            "empty query marker",
            "http://127.0.0.1:51234/callback?",
            "invalid_redirect",
        ),
        (
            "IPv4 shorthand",
            "http://127.1:51234/callback",
            "invalid_redirect",
        ),
    ] {
        let params = params.clone().set("redirect_uri", redirect_uri);
        let location = server.authorize(&params).await;
        assert_eq!(location.base(), format!("{ISSUER}/error"), "{component}");
        assert_eq!(location.error().as_deref(), Some(error), "{component}");
        assert_eq!(location.param("code"), None, "{component}");
    }
}
