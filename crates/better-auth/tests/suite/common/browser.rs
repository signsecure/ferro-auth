//! A client that keeps its cookies.

use better_auth::cookies::apply_set_cookies;
use better_auth::test_utils::{TestInstance, TestRequest, TestResponse};
use http::header::SET_COOKIE;
use http::{HeaderMap, Method};
use serde_json::{Value, json};
use url::Url;

/// The value of a query parameter in a URL, which may be relative.
pub fn query_of(url: &str, name: &str) -> Option<String> {
    let base = Url::parse("http://relative.test").unwrap();
    let url = base.join(url).unwrap();
    let mut query = url.query_pairs();
    query.find(|it| it.0 == name).map(|it| it.1.into_owned())
}

/// Sends the cookies it received.
#[derive(Clone)]
pub struct Browser<'a> {
    pub test: &'a TestInstance,
    pub headers: HeaderMap,
}

impl<'a> Browser<'a> {
    pub fn new(test: &'a TestInstance) -> Self {
        Self::with(test, HeaderMap::new())
    }

    pub fn with(test: &'a TestInstance, headers: HeaderMap) -> Self {
        Self { test, headers }
    }

    /// Signs the test user in.
    pub async fn signed_in(test: &'a TestInstance) -> Self {
        let mut browser = Self::new(test);
        let user = &test.test_user;
        browser.sign_in(&user.email, &user.password).await;
        browser
    }

    pub async fn send(&mut self, request: TestRequest<'_>) -> TestResponse {
        let response = request.headers(&self.headers).await;
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        apply_set_cookies(&mut self.headers, cookies.map(|it| it.to_str().unwrap()));
        response
    }

    pub async fn get(&mut self, path: &str) -> TestResponse {
        self.send(self.test.request(Method::GET, path)).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> TestResponse {
        self.send(self.test.post(path, body)).await
    }

    pub async fn sign_in(&mut self, email: &str, password: &str) -> TestResponse {
        let body = json!({ "email": email, "password": password });
        let response = self.post("/sign-in/email", body).await;
        assert!(response.is_ok(), "{}", response.text());
        response
    }

    pub async fn sign_up(&mut self, email: &str, name: &str) -> TestResponse {
        let body = json!({ "email": email, "password": "password123456", "name": name });
        let response = self.post("/sign-up/email", body).await;
        assert!(response.is_ok(), "{}", response.text());
        response
    }

    pub async fn session(&mut self) -> Value {
        self.get("/get-session").await.json()
    }

    /// The value of a cookie.
    pub fn cookie(&self, name: &str) -> Option<String> {
        better_auth_crypto::cookies::get_cookie(&self.headers, name)
    }

    /// Comes back from the provider that `response` sent it to.
    pub async fn callback(&mut self, provider: &str, response: &TestResponse) -> TestResponse {
        let body = response.json();
        let url = body["url"].as_str();
        let url = url.unwrap_or_else(|| panic!("no URL: {body}"));
        let state = query_of(url, "state").unwrap();
        let path = format!("/callback/{provider}?state={state}&code=test");
        let response = self.get(&path).await;
        assert!(response.is_redirect(), "{}", response.text());
        response
    }

    /// Signs in with a provider, and returns where the callback leads.
    pub async fn sign_in_social(&mut self, provider: &str) -> TestResponse {
        self.sign_in_social_with(json!({ "provider": provider, "callbackURL": "/callback" }))
            .await
    }

    pub async fn sign_in_social_with(&mut self, body: Value) -> TestResponse {
        let provider = body["provider"].as_str().unwrap().to_owned();
        let response = self.post("/sign-in/social", body).await;
        self.callback(&provider, &response).await
    }

    /// Links an account of a provider, and returns where the callback leads.
    pub async fn link_social(&mut self, provider: &str) -> TestResponse {
        let body = json!({ "provider": provider, "callbackURL": "/callback" });
        let response = self.post("/link-social", body).await;
        self.callback(provider, &response).await
    }
}
