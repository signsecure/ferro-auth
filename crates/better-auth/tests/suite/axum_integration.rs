//! Tests of the Axum integration, which upstream does not have. They send
//! requests to a real server.

use axum::Router;
use axum::extract::FromRef;
use axum::routing::get;
use better_auth::BetterAuth;
use better_auth::integrations::axum::{AuthSession, MaybeAuthSession, better_auth_router};
use better_auth::test_utils::TestInstance;
use reqwest::{Client, Response, redirect};
use serde_json::{Value, json};

use crate::common::{Watch, instance, pass, watched_instance};

async fn greet(AuthSession(session): AuthSession) -> String {
    format!("Hello {}", session.user.name)
}

async fn greet_anyone(MaybeAuthSession(session): MaybeAuthSession) -> String {
    match session {
        Some(session) => format!("Hello {}", session.user.name),
        None => "Hello stranger".into(),
    }
}

async fn greet_optionally(session: Option<AuthSession>) -> String {
    greet_anyone(MaybeAuthSession(session.map(|it| it.0))).await
}

/// Serves an app, and returns its URL.
async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

async fn serve_instance(test: &TestInstance) -> String {
    let app = Router::new()
        .route("/hello", get(greet))
        .route("/hello-anyone", get(greet_anyone))
        .route("/hello-optionally", get(greet_optionally))
        .with_state(test.auth.clone())
        .merge(better_auth_router(test.auth.clone()));
    serve(app).await
}

fn client() -> Client {
    let builder = Client::builder().redirect(redirect::Policy::none());
    builder.build().unwrap()
}

async fn post(url: String, body: Value) -> Response {
    client().post(url).json(&body).send().await.unwrap()
}

/// Signs the test user in, and returns the session cookie.
async fn sign_in(url: &str, test: &TestInstance) -> String {
    let user = json!({ "email": test.test_user.email, "password": test.test_user.password });
    let response = post(format!("{url}/api/auth/sign-in/email"), user).await;
    assert_eq!(response.status(), 200);
    let cookies = response.headers().get_all("set-cookie").iter();
    let mut cookies = cookies.map(|it| it.to_str().unwrap());
    let cookie = cookies.find(|it| it.starts_with("better-auth.session_token="));
    let (cookie, _) = cookie.unwrap().split_once(';').unwrap();
    cookie.to_owned()
}

async fn get_with(url: String, cookie: &str) -> Response {
    let request = client().get(url).header("cookie", cookie);
    request.send().await.unwrap()
}

#[tokio::test]
async fn serves_the_endpoints_at_the_base_path() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    let response = client()
        .get(format!("{url}/api/auth/ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.text().await.unwrap(), r#"{"ok":true}"#);
}

#[tokio::test]
async fn answers_other_paths_and_methods_with_an_error() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    for path in ["/", "/unknown", "/api/auth", "/api/auth/unknown"] {
        let response = client().get(format!("{url}{path}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{path}");
    }
    let response = client()
        .delete(format!("{url}/api/auth/ok"))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_client_error());
}

#[tokio::test]
async fn passes_on_bodies_queries_cookies_and_redirects() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    let cookie = sign_in(&url, &test).await;
    let response = get_with(format!("{url}/api/auth/get-session"), &cookie).await;
    let session: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(session["user"]["email"], test.test_user.email);

    let invalid = format!("{url}/api/auth/reset-password/unknown?callbackURL=/reset");
    let response = client().get(invalid).send().await.unwrap();
    assert_eq!(response.status(), 302);
    let location = response.headers()["location"].to_str().unwrap();
    assert!(
        location.ends_with("/reset?error=INVALID_TOKEN"),
        "{location}"
    );
}

#[tokio::test]
async fn can_be_nested_at_the_base_path() {
    let test = instance(|_| {}).await;
    let app = Router::new().nest("/api/auth", better_auth_router(test.auth.clone()));
    let url = serve(app).await;
    let response = client()
        .get(format!("{url}/api/auth/ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn auth_session_has_the_session_of_the_request() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    let cookie = sign_in(&url, &test).await;
    for path in ["/hello", "/hello-anyone", "/hello-optionally"] {
        let response = get_with(format!("{url}{path}"), &cookie).await;
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.text().await.unwrap(), "Hello test user", "{path}");
    }
}

#[tokio::test]
async fn auth_session_rejects_requests_without_a_valid_session() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    for cookie in ["", "better-auth.session_token=forged.signature"] {
        let response = get_with(format!("{url}/hello"), cookie).await;
        assert_eq!(response.status(), 401);
        let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({ "code": "UNAUTHORIZED", "message": "Unauthorized" })
        );
    }
}

#[tokio::test]
async fn optional_sessions_are_none_without_a_session() {
    let test = instance(|_| {}).await;
    let url = serve_instance(&test).await;
    for path in ["/hello-anyone", "/hello-optionally"] {
        let response = get_with(format!("{url}{path}"), "").await;
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.text().await.unwrap(), "Hello stranger", "{path}");
    }
}

/// The handler cannot send a new cookie, so the session must stay as it is.
#[tokio::test]
async fn extractors_do_not_extend_the_session() {
    use better_auth_core::db::adapter::AdapterAction;

    let watch = Watch::default();
    let test = watched_instance(&watch, |_| {}).await;
    let url = serve_instance(&test).await;
    let cookie = sign_in(&url, &test).await;
    pass(&test, 2 * 24 * 60 * 60).await;
    watch.queries.clear();
    let response = get_with(format!("{url}/hello"), &cookie).await;
    assert_eq!(response.status(), 200);
    assert_eq!(watch.count(AdapterAction::Update, "session"), 0);

    // The endpoint does extend it.
    get_with(format!("{url}/api/auth/get-session"), &cookie).await;
    assert_eq!(watch.count(AdapterAction::Update, "session"), 1);
}

#[tokio::test]
async fn extractors_find_the_instance_in_a_larger_state() {
    #[derive(Clone)]
    struct App {
        auth: BetterAuth,
    }

    impl FromRef<App> for BetterAuth {
        fn from_ref(app: &App) -> Self {
            app.auth.clone()
        }
    }

    let test = instance(|_| {}).await;
    let state = App {
        auth: test.auth.clone(),
    };
    let url = serve(
        Router::new()
            .route("/hello", get(greet))
            .with_state(state)
            .merge(better_auth_router(test.auth.clone())),
    )
    .await;
    let cookie = sign_in(&url, &test).await;
    let response = get_with(format!("{url}/hello"), &cookie).await;
    assert_eq!(response.text().await.unwrap(), "Hello test user");
}

/// Serves an instance that allows two calls a minute, with the address of the
/// connection.
async fn serve_limited(proxies: Option<&[&str]>) -> String {
    let test = instance(|options| {
        options.rate_limit.enabled = Some(true);
        options.rate_limit.window = Some(60);
        options.rate_limit.max = Some(2);
        let proxies = proxies.map(|proxies| proxies.iter().map(|&it| it.to_owned()).collect());
        options.advanced.ip_address.trusted_proxies = proxies;
    })
    .await;
    let app = better_auth_router(test.auth.clone());
    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/api/auth/ok")
}

/// The statuses of calls that claim to come from these addresses.
async fn statuses(url: &str, addresses: [&str; 4]) -> Vec<u16> {
    let mut statuses = Vec::new();
    for address in addresses {
        let request = client().get(url).header("x-forwarded-for", address);
        statuses.push(request.send().await.unwrap().status().as_u16());
    }
    statuses
}

#[tokio::test]
async fn a_direct_client_cannot_escape_its_rate_limit_with_a_made_up_address() {
    let made_up = ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"];
    for proxies in [None, Some(&["10.0.0.0/8"][..])] {
        let url = serve_limited(proxies).await;
        assert_eq!(statuses(&url, made_up).await, [200, 200, 429, 429]);
    }
}

#[tokio::test]
async fn a_trusted_proxy_tells_the_address_of_its_clients() {
    let url = serve_limited(Some(&["127.0.0.1"])).await;
    let clients = ["1.1.1.1", "1.1.1.1", "1.1.1.1", "2.2.2.2"];
    assert_eq!(statuses(&url, clients).await, [200, 200, 429, 200]);
    // The client can only add to the left of what the proxy knows.
    let spoofed = [
        "9.9.9.1, 2.2.2.2",
        "9.9.9.2, 2.2.2.2",
        "9.9.9.3, 2.2.2.2",
        "3.3.3.3",
    ];
    assert_eq!(statuses(&url, spoofed).await, [200, 429, 429, 200]);
}
