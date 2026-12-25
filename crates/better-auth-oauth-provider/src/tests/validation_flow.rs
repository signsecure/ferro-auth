//! `validation-flow.test.ts`

use std::sync::Arc;

use better_auth::test_utils::{TestInstance, get_test_instance};
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{CreateArgs, UpdateArgs, Where};
use better_auth_core::error::Error;
use better_auth_core::record;
use better_auth_core::types::BetterAuthOptions;
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::Utc;
use serde_json::{Value, json};

use crate::oauth::oauth_provider;
use crate::resources::{ResolvedResourcePolicy, resolve_resource_policy};
use crate::types::{OAuthOptions, OAuthResourceInput, Provider};

const A: &str = "https://api.example.com/a";
const B: &str = "https://api.example.com/b";
const C: &str = "https://api.example.com/c";
const CLIENT: &str = "client-x";

pub(super) struct Boot {
    instance: TestInstance,
    provider: Provider,
}

impl Boot {
    pub(super) async fn new(enforced: bool, resources: Vec<OAuthResourceInput>) -> Self {
        let plugin = oauth_provider(OAuthOptions {
            login_page: "/login".into(),
            consent_page: "/consent".into(),
            enforce_per_client_resources: Some(enforced),
            resources,
            ..Default::default()
        })
        .unwrap();
        let provider = plugin.provider().clone();
        let instance = Box::pin(get_test_instance(BetterAuthOptions {
            plugins: vec![Arc::new(JwtPlugin::default()), Arc::new(plugin)],
            ..Default::default()
        }))
        .await;
        Self { instance, provider }
    }

    async fn with(resources: &[&str]) -> Self {
        Self::new(false, resources.iter().map(|id| (*id).into()).collect()).await
    }

    pub(super) async fn insert(&self, model: &str, data: DbRecord) {
        let args = CreateArgs {
            model: model.into(),
            data,
            ..Default::default()
        };
        self.instance.db().await.create(args).await.unwrap();
    }

    async fn update(&self, identifier: &str, update: DbRecord) {
        let filter = [Where::eq("identifier", identifier)];
        let update = UpdateArgs::new("oauthResource", filter, update);
        let updated = self.instance.db().await.update(update).await.unwrap();
        assert!(updated.is_some());
    }

    pub(super) async fn resolve(
        &self,
        resources: &[&str],
        client_id: &str,
        scopes: &[&str],
    ) -> Result<ResolvedResourcePolicy, Error> {
        let owned = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        let context = self.instance.auth.context().await.unwrap();
        let resources = (!resources.is_empty()).then(|| owned(resources));
        let scopes = owned(scopes);
        resolve_resource_policy(
            &context,
            &self.provider,
            resources.as_deref(),
            client_id,
            &scopes,
        )
        .await
    }

    async fn policy(&self, resources: &[&str], scopes: &[&str]) -> ResolvedResourcePolicy {
        self.resolve(resources, CLIENT, scopes).await.unwrap()
    }

    async fn failure(&self, resources: &[&str], scopes: &[&str]) -> (String, String) {
        failure(self.resolve(resources, CLIENT, scopes).await)
    }

    async fn user_info(&self) -> String {
        let context = self.instance.auth.context().await.unwrap();
        format!("{}/oauth2/userinfo", context.base_url)
    }
}

/// The code and the description of a refusal.
#[track_caller]
pub(super) fn failure(outcome: Result<ResolvedResourcePolicy, Error>) -> (String, String) {
    let Err(error) = outcome else {
        panic!("the resource is refused");
    };
    let body = error.as_api_error().unwrap().body.clone().unwrap();
    let field = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
    (field("error"), field("error_description"))
}

#[tokio::test]
async fn has_no_audience_without_a_resource() {
    let boot = Boot::with(&[]).await;
    for scopes in [&[][..], &["openid", "profile"]] {
        let policy = boot.policy(&[], scopes).await;
        assert!(policy.audience.is_empty());
        assert_eq!(policy.access_token_ttl, None);
    }
}

#[tokio::test]
async fn adds_the_user_info_endpoint_for_openid() {
    let boot = Boot::with(&[A]).await;
    let user_info = boot.user_info().await;
    for resources in [vec![A], vec![A, &user_info]] {
        let policy = boot.policy(&resources, &["openid", "profile"]).await;
        assert_eq!(policy.audience, [A, &user_info]);
    }
}

#[tokio::test]
async fn refuses_unknown_and_disabled_resources() {
    let boot = Boot::with(&[]).await;
    let base_url = boot.instance.auth.context().await.unwrap().base_url.clone();
    for resource in [base_url.as_str(), "https://api.example.com/unknown"] {
        assert_eq!(boot.failure(&[resource], &[]).await.0, "invalid_target");
    }

    let boot = Boot::with(&[A]).await;
    assert_eq!(boot.failure(&[B], &[]).await.0, "invalid_target");
    boot.update(A, record! { "disabled" => true }).await;
    assert_eq!(boot.failure(&[A], &[]).await.0, "invalid_target");
}

#[tokio::test]
async fn uses_the_shortest_lifetime() {
    let boot = Boot::with(&[A, B, C]).await;
    assert_eq!(boot.policy(&[A], &[]).await.access_token_ttl, None);
    for (resource, lifetime) in [(A, 300), (B, 60), (C, 900)] {
        boot.update(resource, record! { "accessTokenTtl" => lifetime })
            .await;
    }
    assert_eq!(boot.policy(&[A], &[]).await.access_token_ttl, Some(300));
    assert_eq!(
        boot.policy(&[A, B, C], &[]).await.access_token_ttl,
        Some(60)
    );
}

#[tokio::test]
async fn narrows_scopes_to_what_the_resource_allows() {
    let boot = Boot::with(&[A, B]).await;
    let allowed = vec!["read".to_owned(), "write".to_owned()];
    boot.update(A, record! { "allowedScopes" => allowed }).await;
    let policy = boot.policy(&[A], &["read", "admin"]).await;
    assert_eq!(policy.effective_scopes, ["read"]);
    let policy = boot.policy(&[A], &["read"]).await;
    assert_eq!(policy.audience, [A]);
    assert_eq!(boot.failure(&[A], &["admin"]).await.0, "invalid_scope");

    let requested = ["read", "write", "anything"];
    let policy = boot.policy(&[B], &requested).await;
    assert_eq!(policy.audience, [B]);
    assert_eq!(policy.effective_scopes, requested);
}

#[tokio::test]
async fn combines_signing_pins_that_agree() {
    let boot = Boot::with(&[A, B]).await;
    let ed_dsa = Some("EdDSA");
    let kid = Some("kid-xyz");
    for (resources, first, second) in [
        // One resource.
        (&[A][..], (ed_dsa, kid), (None, None)),
        // Both have the same pins.
        (&[A, B], (ed_dsa, kid), (ed_dsa, kid)),
        // The pins are spread.
        (&[A, B], (ed_dsa, None), (None, kid)),
        // Only one has pins.
        (&[A, B], (ed_dsa, kid), (None, None)),
    ] {
        pin(&boot, first, second).await;
        let policy = boot.policy(resources, &[]).await;
        assert_eq!(policy.signing_algorithm.as_deref(), ed_dsa);
        assert_eq!(policy.signing_key_id.as_deref(), kid);
    }
}

type Pins<'a> = (Option<&'a str>, Option<&'a str>);

async fn pin(boot: &Boot, first: Pins<'_>, second: Pins<'_>) {
    for (resource, (algorithm, key)) in [(A, first), (B, second)] {
        let pins = record! { "signingAlgorithm" => algorithm, "signingKeyId" => key };
        boot.update(resource, pins).await;
    }
}

#[tokio::test]
async fn refuses_signing_pins_that_conflict() {
    let boot = Boot::with(&[A, B]).await;
    let ed_dsa = Some("EdDSA");
    let es256 = Some("ES256");
    let (first, second) = (Some("kid-a"), Some("kid-b"));
    for (left, right, named) in [
        ((ed_dsa, first), (es256, second), "signing"),
        ((ed_dsa, first), (ed_dsa, second), "signingKeyId"),
        ((ed_dsa, first), (es256, first), "signingAlgorithm"),
    ] {
        pin(&boot, left, right).await;
        let (error, description) = boot.failure(&[A, B], &[]).await;
        assert_eq!(error, "invalid_request");
        assert!(description.contains(named), "{description}");
    }
}

#[tokio::test]
async fn merges_custom_claims_as_they_are() {
    let boot = Boot::with(&[A, B]).await;
    for (resource, claims) in [
        (A, json!({ "dept": "finance", "iss": "evil-A" })),
        (B, json!({ "dept": "ops", "region": "us" })),
    ] {
        boot.update(resource, record! { "customClaims" => claims })
            .await;
    }
    let policy = boot.policy(&[A, B], &[]).await;
    let expected = json!({ "dept": "ops", "iss": "evil-A", "region": "us" });
    assert_eq!(Value::Object(policy.custom_claims), expected);
}

#[tokio::test]
async fn asks_for_a_link_only_when_links_are_enforced() {
    let boot = Boot::new(true, vec![A.into()]).await;
    assert_eq!(boot.failure(&[A], &[]).await.0, "invalid_target");
    let now = Utc::now();
    let client = record! {
        "clientId" => "client-linked",
        "redirectUris" => vec!["https://example.com/callback".to_owned()],
        "createdAt" => now,
        "updatedAt" => now,
    };
    boot.insert("oauthClient", client).await;
    let link = record! { "clientId" => "client-linked", "resourceId" => A, "createdAt" => now };
    boot.insert("oauthClientResource", link).await;
    let policy = boot.resolve(&[A], "client-linked", &[]).await.unwrap();
    assert_eq!(policy.audience, [A]);

    let boot = Boot::with(&[A]).await;
    assert_eq!(boot.policy(&[A], &[]).await.audience, [A]);
}
