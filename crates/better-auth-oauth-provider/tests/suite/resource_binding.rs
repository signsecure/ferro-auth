//! `resource-binding.test.ts`

use better_auth::test_utils::TestResponse;
use better_auth_oauth_provider::types::OAuthOptions;
use serde_json::{Value, json};

use super::common::*;

const A: &str = "https://api-a.example.com";
const B: &str = "https://api-b.example.com";

struct Scenario {
    server: Server,
    client: Value,
}

impl Scenario {
    async fn new() -> Self {
        let options = OAuthOptions {
            resources: vec![A.into(), B.into()],
            enforce_per_client_resources: Some(false),
            ..options()
        };
        let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
        let body = json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "skip_consent": true,
        });
        let client = server.admin_client(body).await;
        Self { server, client }
    }

    async fn exchange(&self, authorized: &[&str], requested: &[&str]) -> TestResponse {
        let authorized: Vec<_> = authorized.iter().map(|it| ("resource", *it)).collect();
        let requested: Vec<_> = requested.iter().map(|it| ("resource", *it)).collect();
        let scope = "openid offline_access";
        let grant = self.server.code_for(&self.client, scope, &authorized).await;
        self.server.redeem(&self.client, &grant, &requested).await
    }

    async fn refresh(&self, tokens: &Value, resources: &[&str]) -> TestResponse {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", text(tokens, "refresh_token")),
            ("scope", "openid offline_access"),
        ];
        form.extend(resources.iter().map(|it| ("resource", *it)));
        self.server.token_as(&self.client, &form).await
    }
}

fn audience(response: &TestResponse) -> (bool, bool) {
    let tokens = assert_ok(response);
    let audience = claims(text(&tokens, "access_token"))["aud"].clone();
    let has = |resource: &str| match &audience {
        Value::Array(values) => values.iter().any(|value| value == resource),
        value => value == resource,
    };
    (has(A), has(B))
}

#[tokio::test]
async fn limits_the_audience_to_the_authorized_resources() {
    let scenario = Scenario::new().await;
    let refused = scenario.exchange(&[A], &[B]).await;
    assert!(!refused.is_ok());
    assert_eq!(refused.json().get("access_token"), None);
    assert_eq!(
        audience(&scenario.exchange(&[A, B], &[A]).await),
        (true, false)
    );
    assert_eq!(audience(&scenario.exchange(&[A], &[]).await), (true, false));
}

#[tokio::test]
async fn keeps_the_authorized_resources_on_the_refresh_token() {
    let scenario = Scenario::new().await;
    let narrowed = assert_ok(&scenario.exchange(&[A, B], &[A]).await);
    assert_eq!(
        audience(&scenario.refresh(&narrowed, &[]).await),
        (true, true)
    );
    let narrow = assert_ok(&scenario.exchange(&[A], &[A]).await);
    assert!(!scenario.refresh(&narrow, &[B]).await.is_ok());
}
