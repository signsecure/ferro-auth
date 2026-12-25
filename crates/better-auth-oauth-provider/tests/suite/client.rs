//! `client.test.ts`

use std::sync::{Arc, Mutex};

use ::http::Request;
use better_auth::test_utils::get_test_instance;
use better_auth_client::{ClientOptions, SignInEmailRequest, create_auth_client};
use better_auth_core::types::BetterAuthOptions;
use better_auth_oauth_provider::client::{add_oauth_query, with_oauth_provider};
use better_auth_oauth_provider::utils::params::SearchParams;
use bytes::Bytes;
use serde_json::{Value, json};

use super::common::*;

const PLAIN_PAGE: &str = "?tab=profile";
const SIGNED_PAGE: &str =
    "?client_id=client-a&ba_param=ba_param&ba_param=client_id&sig=test-sig&tab=profile";

/// The body after the client added what the page requires.
fn send(page: &str, media_type: Option<&str>, body: &str) -> String {
    let mut request = Request::post("/custom");
    if let Some(media_type) = media_type {
        request = request.header("content-type", media_type);
    }
    let mut request = request.body(Bytes::from(body.to_owned())).unwrap();
    add_oauth_query(&mut request, page);
    String::from_utf8(request.body().to_vec()).unwrap()
}

#[tokio::test]
async fn continues_an_authorization_after_a_sign_in() {
    let server = http_server(plugins(options()), BetterAuthOptions::default()).await;
    let client = server.client(true).await;
    let params = Params::new(&client, "openid", "client-state");
    let login = server.authorize_anonymous(&params).await;
    assert_eq!(login.path(), "/login");

    let page = Arc::new(Mutex::new(None));
    let current = page.clone();
    let origin = server.base_url.trim_end_matches("/api/auth").to_owned();
    let options = ClientOptions::new().base_url(origin).load_env(false);
    let options = with_oauth_provider(options, Arc::new(move || current.lock().unwrap().clone()));
    let auth = create_auth_client(options).unwrap();
    let sign_in = async || {
        let request = SignInEmailRequest {
            email: server.test_user.email.clone(),
            password: server.test_user.password.clone(),
            callback_url: None,
            remember_me: None,
        };
        let response = auth.sign_in_email(request, None).await.unwrap();
        assert!(response.error.is_none(), "{:?}", response.error);
        response.data.unwrap()
    };
    // Any other page only signs in.
    assert_eq!(sign_in().await["redirect"], false);
    *page.lock().unwrap() = Some(format!("?{}&tab=profile", login.query()));
    let continued = sign_in().await;
    assert_eq!(continued["redirect"], true, "{continued}");
    let callback = Location(text(&continued, "url").to_owned());
    assert_eq!(callback.base(), CALLBACK);
    assert_eq!(callback.param("state").as_deref(), Some("client-state"));
    assert!(!callback.code().is_empty());
}

const JSON: Option<&str> = Some("application/json");
const FORM: Option<&str> = Some("application/x-www-form-urlencoded");

fn expect_signed_query(value: &str) {
    let params = SearchParams::parse(value);
    assert_eq!(params.get("sig"), Some("test-sig"));
    assert_eq!(params.get("client_id"), Some("client-a"));
    assert!(!params.has("tab"));
}

#[test]
fn sends_a_json_body_unchanged_from_an_unsigned_page() {
    let body = json!({ "at": "2026-10-27T10:00:00.123456Z" }).to_string();
    assert_eq!(send(PLAIN_PAGE, JSON, &body), body);
}

#[test]
fn sends_a_form_body_unchanged_from_an_unsigned_page() {
    let media_type = Some("application/x-www-form-urlencoded;charset=UTF-8");
    assert_eq!(send(PLAIN_PAGE, media_type, "a=1&a=2"), "a=1&a=2");
}

#[test]
fn sends_a_query_without_a_signature_unchanged() {
    let page = "?client_id=client-a&ba_param=client_id&ba_param=ba_param";
    let body = json!({ "name": "Ada" }).to_string();
    assert_eq!(send(page, JSON, &body), body);
}

#[test]
fn adds_the_query_to_an_object_and_keeps_its_values() {
    let body = json!({ "at": "2026-10-27T10:00:00.123456Z", "nested": { "n": 1 } });
    let sent: Value = serde_json::from_str(&send(SIGNED_PAGE, JSON, &body.to_string())).unwrap();
    assert_eq!(sent["at"], "2026-10-27T10:00:00.123456Z");
    assert_eq!(sent["nested"], json!({ "n": 1 }));
    expect_signed_query(text(&sent, "oauth_query"));
}

#[test]
fn adds_the_query_to_a_request_without_a_body() {
    let sent: Value = serde_json::from_str(&send(SIGNED_PAGE, None, "")).unwrap();
    assert_eq!(sent.as_object().unwrap().len(), 1);
    expect_signed_query(text(&sent, "oauth_query"));
}

#[tokio::test]
async fn sends_a_request_without_a_body_as_json_the_server_accepts() {
    let server = get_test_instance(BetterAuthOptions::default()).await;
    let mut request = server.request(::http::Method::POST, "/sign-out").build();
    add_oauth_query(&mut request, SIGNED_PAGE);
    assert_eq!(request.headers()["content-type"], "application/json");
    let response = server.auth.handler(request).await;
    assert_eq!(response.status(), 200, "{:?}", response.body());
}

#[test]
fn keeps_a_form_body_form_encoded_with_its_repeated_keys() {
    let sent = send(SIGNED_PAGE, FORM, "tag=a&tag=b&name=Ada%20Lovelace");
    let sent = SearchParams::parse(&sent);
    assert_eq!(sent.get_all("tag"), ["a", "b"]);
    assert_eq!(sent.get("name"), Some("Ada Lovelace"));
    assert_eq!(sent.get_all("oauth_query").len(), 1);
    expect_signed_query(sent.get("oauth_query").unwrap());
}

#[test]
fn recognizes_form_media_types() {
    for media_type in [
        "application/x-www-form-urlencoded;charset=UTF-8",
        "application/x-www-form-urlencoded; charset=utf-8",
        "Application/X-WWW-Form-Urlencoded",
    ] {
        let sent = send(SIGNED_PAGE, Some(media_type), "tag=a&tag=b");
        let sent = SearchParams::parse(&sent);
        assert_eq!(sent.get_all("tag"), ["a", "b"], "{media_type}");
        expect_signed_query(sent.get("oauth_query").unwrap());
    }
}

#[test]
fn keeps_a_query_the_caller_already_sent() {
    let body = json!({ "oauth_query": "custom=1" }).to_string();
    assert_eq!(send(SIGNED_PAGE, JSON, &body), body);
    let body = "oauth_query=custom%3D1";
    assert_eq!(send(SIGNED_PAGE, FORM, body), body);
}

#[test]
fn sends_json_that_is_not_an_object_unchanged() {
    for body in ["[1,{\"a\":2}]", "5", "\"text\""] {
        assert_eq!(send(SIGNED_PAGE, JSON, body), body);
    }
}

#[test]
fn leaves_other_media_types_untouched() {
    assert_eq!(
        send(SIGNED_PAGE, Some("text/plain"), "{\"a\":1}"),
        "{\"a\":1}"
    );
}

#[test]
fn leaves_multipart_bodies_untouched() {
    let body = "--b\r\ncontent-disposition: form-data; name=\"name\"\r\n\r\nAda\r\n--b--\r\n";
    let media_type = Some("multipart/form-data; boundary=b");
    assert_eq!(send(SIGNED_PAGE, media_type, body), body);
}

#[tokio::test]
async fn the_transport_adds_the_query_of_the_current_page() {
    use std::sync::{Arc, Mutex};

    use better_auth_client::ClientError;
    use better_auth_client::transport::ClientTransport;
    use better_auth_oauth_provider::client::SignedQueryTransport;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Bytes>>);

    #[async_trait::async_trait]
    impl ClientTransport for Recorder {
        async fn send(
            &self,
            request: Request<Bytes>,
        ) -> Result<::http::Response<Bytes>, ClientError> {
            self.0.lock().unwrap().push(request.into_body());
            Ok(::http::Response::new(Bytes::from_static(b"{}")))
        }
    }

    let recorder = Arc::new(Recorder::default());
    let page = Arc::new(|| Some(SIGNED_PAGE.to_owned()));
    let transport = SignedQueryTransport::new(recorder.clone(), page);
    let request = Request::post("/custom").body(FORM.unwrap().into()).unwrap();
    transport.send(request).await.unwrap();
    let request = Request::post("/custom").body(Bytes::new()).unwrap();
    transport.send(request).await.unwrap();
    let sent = recorder.0.lock().unwrap().clone();
    assert_eq!(sent[0], FORM.unwrap());
    let body: Value = serde_json::from_slice(&sent[1]).unwrap();
    expect_signed_query(text(&body, "oauth_query"));
}
