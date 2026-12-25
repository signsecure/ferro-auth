//! `resources-e2e.test.ts`

use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{OAuthOptions, OAuthResourceInput};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::common::*;

const A: &str = "https://api.example.com/a";
const B: &str = "https://api.example.com/b";
const SCOPE: &str = "openid profile email offline_access";

fn with_resources(resources: Vec<OAuthResourceInput>) -> OAuthOptions {
    OAuthOptions {
        enforce_per_client_resources: Some(false),
        resources,
        ..options()
    }
}

struct Harness {
    server: Server,
    client: Value,
}

impl Harness {
    async fn new(options: OAuthOptions) -> Self {
        let server = Server::new(options).await;
        let body = json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "scope": SCOPE,
            "skip_consent": true,
        });
        let client = server.admin_client(body).await;
        Self { server, client }
    }

    async fn with(resources: &[&str]) -> Self {
        Self::new(with_resources(
            resources.iter().map(|id| (*id).into()).collect(),
        ))
        .await
    }

    /// The tokens of a code flow with these resources in both steps.
    async fn tokens(&self, scope: &str, resources: &[&str]) -> Value {
        let resources: Vec<_> = resources.iter().map(|id| ("resource", *id)).collect();
        self.server.tokens(&self.client, scope, &resources).await
    }

    async fn is_active(&self, token: &str) -> bool {
        let answer = assert_ok(&self.server.introspect(&self.client, token).await);
        if answer["active"] == true {
            assert_eq!(answer["client_id"], self.client["client_id"]);
        }
        answer["active"] == true
    }

    async fn refresh_token(&self, resource: &str) -> Value {
        let rows = self.server.records("oauthRefreshToken").await;
        let contains = |row: &Value| audiences(&row["resources"]).contains(&resource.to_owned());
        rows.into_iter()
            .find(contains)
            .expect("the resource is stored")
    }
}

/// One or more strings.
fn audiences(value: &Value) -> Vec<String> {
    match value {
        Value::Array(values) => values.iter().map(|v| v.as_str().unwrap().into()).collect(),
        Value::String(value) => vec![value.clone()],
        _ => vec![],
    }
}

#[track_caller]
fn assert_audience(tokens: &Value, resources: &[&str]) {
    let audience = audiences(&claims(text(tokens, "access_token"))["aud"]);
    for resource in resources {
        assert!(audience.contains(&(*resource).to_owned()), "{audience:?}");
    }
}

// Introspection.

#[tokio::test]
async fn a_token_stays_active_until_its_resource_is_deleted() {
    let harness = Harness::with(&[A]).await;
    let tokens = harness.tokens(SCOPE, &[A]).await;
    assert_audience(&tokens, &[A]);
    let token = text(&tokens, "access_token");
    assert!(harness.is_active(token).await);

    let server = &harness.server;
    let disabled = json!({ "disabled": true });
    server
        .update("oauthResource", &[("identifier", A)], disabled)
        .await;
    assert!(harness.is_active(token).await);
    // A disabled resource gets no new tokens.
    let (_, challenge) = pkce();
    let params = Params::new(&harness.client, SCOPE, "123").add("resource", A);
    let refused = server
        .authorize(&params.set("code_challenge", &challenge))
        .await;
    assert_eq!(refused.error().as_deref(), Some("invalid_target"));
    assert!(!refused.has("code="));

    let matching = conditions(&[("identifier", A)]);
    let resource = better_auth_core::db::adapter::WhereArgs::new("oauthResource", matching);
    server.db().await.delete(resource).await.unwrap();
    assert!(!harness.is_active(token).await);
}

// The resources of a grant.

#[tokio::test]
async fn a_code_is_bound_to_the_resources_of_its_request() {
    let harness = Harness::with(&[A, B]).await;
    let Harness { server, client } = &harness;
    for (requested, is_accepted) in [
        (&[][..], true),
        (&[("resource", A)], true),
        (&[("resource", B)], false),
    ] {
        let grant = server.code_for(client, SCOPE, &[("resource", A)]).await;
        let response = server.redeem(client, &grant, requested).await;
        if is_accepted {
            assert_audience(&assert_ok(&response), &[A]);
        } else {
            assert_error(&response, 400, "invalid_target");
        }
    }
}

#[tokio::test]
async fn a_refresh_token_is_bound_to_the_resources_of_its_grant() {
    let harness = Harness::with(&[A, B]).await;
    let Harness { server, client } = &harness;
    let tokens = harness.tokens(SCOPE, &[A]).await;
    assert_eq!(harness.refresh_token(A).await["resources"], json!([A]));

    let refreshed = server
        .refresh(client, text(&tokens, "refresh_token"), &[])
        .await;
    let refreshed = assert_ok(&refreshed);
    assert_audience(&refreshed, &[A]);
    let token = text(&refreshed, "refresh_token");
    let widened = server.refresh(client, token, &[("resource", B)]).await;
    assert_error(&widened, 400, "invalid_target");
}

#[tokio::test]
async fn a_grant_may_have_several_resources() {
    let harness = Harness::with(&[A, B]).await;
    let tokens = harness.tokens(SCOPE, &[A, B]).await;
    assert_audience(&tokens, &[A, B]);
    assert_eq!(harness.refresh_token(A).await["resources"], json!([A, B]));
    assert_audience(&harness.tokens(SCOPE, &[A]).await, &[A]);
}

// The policy of resources.

#[tokio::test]
async fn the_shortest_refresh_token_lifetime_wins() {
    for (of_resource, of_provider) in [(60, 86400), (3600, 60)] {
        let resource = OAuthResourceInput {
            refresh_token_ttl: Some(of_resource),
            ..A.into()
        };
        let harness = Harness::new(OAuthOptions {
            refresh_token_expires_in: Some(of_provider),
            ..with_resources(vec![resource])
        })
        .await;
        harness.tokens(SCOPE, &[A]).await;
        let row = harness.refresh_token(A).await;
        let date = |name| text(&row, name).parse::<DateTime<Utc>>().unwrap();
        let lifetime = (date("expiresAt") - date("createdAt")).num_seconds();
        assert!((lifetime - 60).abs() < 5, "{lifetime}");
    }
}

#[tokio::test]
async fn resources_narrow_the_granted_scopes() {
    let restricted = OAuthResourceInput {
        allowed_scopes: Some(strings(&["email"])),
        ..A.into()
    };
    let open = "https://api.example.com/open";
    let harness = Harness::new(with_resources(vec![restricted, B.into(), open.into()])).await;
    for (resources, expected) in [
        (&[A][..], "email"),
        (&[A, B], "email"),
        (&[B, open], "profile email"),
    ] {
        let tokens = harness.tokens("profile email", resources).await;
        assert_eq!(tokens["scope"], expected);
        assert_audience(&tokens, resources);
        assert_eq!(claims(text(&tokens, "access_token"))["scope"], expected);
    }
}

// The claims of access tokens (RFC 9068).

fn header(token: &str) -> Value {
    use base64::Engine;
    let header = token.split('.').next().unwrap();
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    serde_json::from_slice(&engine.decode(header).unwrap()).unwrap()
}

#[tokio::test]
async fn access_tokens_name_their_client() {
    let resource = OAuthResourceInput {
        custom_claims: Some(object(json!({
            "client_id": "attacker-owned-value",
            "department": "ok-claim",
        }))),
        ..A.into()
    };
    let harness = Harness::new(with_resources(vec![resource])).await;
    let tokens = harness.tokens(SCOPE, &[A]).await;
    let token = text(&tokens, "access_token");
    assert_eq!(header(token)["typ"], "at+jwt");
    let claims = claims(token);
    assert_eq!(claims["client_id"], harness.client["client_id"]);
    assert_eq!(claims["azp"], harness.client["client_id"]);
    assert_eq!(claims["department"], "ok-claim");
}

#[tokio::test]
async fn the_subject_of_client_credentials_is_the_client() {
    let server = Server::new(OAuthOptions {
        scopes: Some(strings(&["read"])),
        client_privileges: everyone(),
        ..with_resources(vec![A.into()])
    })
    .await;
    let body = json!({
        "scope": "read",
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_basic",
        "client_credentials_scopes": ["read"],
        "redirect_uris": ["https://client.example.com/callback"],
    });
    let client = server.admin_client(body).await;
    let form = [
        ("grant_type", "client_credentials"),
        ("scope", "read"),
        ("resource", A),
    ];
    let tokens = assert_ok(&server.token_as(&client, &form).await);
    let token = text(&tokens, "access_token");
    assert_eq!(header(token)["typ"], "at+jwt");
    let claims = claims(token);
    assert_eq!(claims["sub"], client["client_id"]);
    assert_eq!(claims["client_id"], client["client_id"]);
}

// Configured resources.

async fn stored(server: &Server) -> Vec<String> {
    let rows = server.records("oauthResource").await;
    rows.iter()
        .map(|row| text(row, "identifier").to_owned())
        .collect()
}

#[tokio::test]
async fn skips_invalid_identifiers() {
    let resources = vec![
        A.into(),
        "not a uri".into(),
        "https://api.example.com/b#fragment".into(),
    ];
    let server = Server::new(with_resources(resources)).await;
    assert_eq!(stored(&server).await, [A]);

    let blocked = "https://blocked.example.com/api";
    let server = Server::new(OAuthOptions {
        identifier_validator: Some(AsyncCallback::from_async(|id: String| async move {
            Ok(!id.contains("blocked.example.com"))
        })),
        ..with_resources(vec![A.into(), blocked.into()])
    })
    .await;
    assert_eq!(stored(&server).await, [A]);
}

#[tokio::test]
async fn drops_unsupported_signing_algorithms() {
    let resource = OAuthResourceInput {
        signing_algorithm: Some("HS256".into()),
        ..A.into()
    };
    let server = Server::new(with_resources(vec![resource])).await;
    let row = server
        .record("oauthResource", &[("identifier", A)])
        .await
        .unwrap();
    assert_eq!(row["signingAlgorithm"], Value::Null);
}
