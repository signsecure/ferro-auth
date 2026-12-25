//! `resources.test.ts`

use std::sync::Arc;

use better_auth::test_utils::{TestInstance, get_test_instance};
use better_auth_core::db::adapter::{FindOneArgs, UpdateArgs, Where};
use better_auth_core::record;
use better_auth_core::types::BetterAuthOptions;
use better_auth_plugins_auth::jwt::JwtPlugin;
use serde_json::{Value, json};

use crate::oauth::oauth_provider;
use crate::resources::{
    enforcement_message, get_resource, invalidate_resource_cache, seed_resources,
};
use crate::types::{OAuthOptions, OAuthResourceInput, Provider, ResourceSeedMode};

fn options(resources: Vec<OAuthResourceInput>) -> OAuthOptions {
    OAuthOptions {
        login_page: "/login".into(),
        consent_page: "/consent".into(),
        resources,
        ..Default::default()
    }
}

async fn boot(options: OAuthOptions) -> (TestInstance, Provider) {
    let plugin = oauth_provider(options).unwrap();
    let provider = plugin.provider().clone();
    let instance = Box::pin(get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(JwtPlugin::default()), Arc::new(plugin)],
        ..Default::default()
    }))
    .await;
    (instance, provider)
}

async fn read(instance: &TestInstance, identifier: &str) -> Option<Value> {
    let filter = [Where::eq("identifier", identifier)];
    let query = FindOneArgs::new("oauthResource", filter);
    let row = instance.db().await.find_one(query).await.unwrap();
    row.map(|row| serde_json::to_value(row).unwrap())
}

async fn rename(instance: &TestInstance, identifier: &str, name: &str) {
    let filter = [Where::eq("identifier", identifier)];
    let update = UpdateArgs::new("oauthResource", filter, record! { "name" => name });
    instance.db().await.update(update).await.unwrap();
}

async fn seed(instance: &TestInstance, input: OAuthResourceInput, mode: ResourceSeedMode) {
    let options = OAuthOptions {
        resource_seed_mode: mode,
        ..options(vec![input])
    };
    let context = instance.auth.context().await.unwrap();
    let seeded = seed_resources(&context, &options, &|_| false, &|_| {});
    seeded.await.unwrap();
}

#[track_caller]
fn assert_fields(row: &Value, expected: &Value) {
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(&row[name], value, "{name}");
    }
}

fn configured(identifier: &str) -> OAuthResourceInput {
    OAuthResourceInput {
        name: Some("Original".into()),
        access_token_ttl: Some(600),
        allowed_scopes: Some(vec!["a".into(), "b".into()]),
        ..identifier.into()
    }
}

#[tokio::test]
async fn stores_the_configured_resources_in_order() {
    let admin = OAuthResourceInput {
        identifier: "https://api.example.com/admin".into(),
        name: Some("Admin API".into()),
        access_token_ttl: Some(300),
        allowed_scopes: Some(vec!["admin:read".into(), "admin:write".into()]),
        signing_algorithm: Some("EdDSA".into()),
        ..Default::default()
    };
    let resources = vec!["https://api.example.com".into(), admin];
    let (instance, _) = boot(options(resources)).await;
    let simple = read(&instance, "https://api.example.com").await.unwrap();
    assert_fields(
        &simple,
        &json!({
            "name": "https://api.example.com",
            "disabled": false,
            "policyVersion": 1,
            "accessTokenTtl": null,
            "signingAlgorithm": null,
            "allowedScopes": null,
        }),
    );
    let admin = read(&instance, "https://api.example.com/admin")
        .await
        .unwrap();
    assert_fields(
        &admin,
        &json!({
            "name": "Admin API",
            "accessTokenTtl": 300,
            "allowedScopes": ["admin:read", "admin:write"],
            "signingAlgorithm": "EdDSA",
        }),
    );
}

#[test]
fn tells_whether_clients_need_resource_links() {
    let resolved = |enforced| {
        enforcement_message(&OAuthOptions {
            enforce_per_client_resources: enforced,
            ..Default::default()
        })
    };
    assert!(resolved(None).ends_with("enforcePerClientResources resolved to true (default)"));
    assert!(resolved(Some(false)).ends_with("resolved to false (explicit)"));
}

#[tokio::test]
async fn stores_nothing_without_configured_resources() {
    let (instance, _) = boot(options(Vec::new())).await;
    assert_eq!(read(&instance, "https://nope.example.com").await, None);
}

#[tokio::test]
async fn keeps_existing_rows_unless_told_otherwise() {
    let identifier = "https://api.example.com/insert-only";
    let (instance, _) = boot(options(vec![configured(identifier)])).await;
    rename(&instance, identifier, "Admin edited").await;
    let renamed = OAuthResourceInput {
        name: Some("Config rename attempt".into()),
        ..identifier.into()
    };
    seed(&instance, renamed, ResourceSeedMode::InsertOnly).await;
    let row = read(&instance, identifier).await.unwrap();
    assert_eq!(row["name"], "Admin edited");
}

#[tokio::test]
async fn merges_or_overwrites_existing_rows() {
    let identifier = "https://api.example.com/existing";
    let (instance, _) = boot(options(vec![configured(identifier)])).await;
    let shorter = || OAuthResourceInput {
        access_token_ttl: Some(120),
        ..identifier.into()
    };
    seed(&instance, shorter(), ResourceSeedMode::Merge).await;
    assert_fields(
        &read(&instance, identifier).await.unwrap(),
        &json!({ "name": "Original", "accessTokenTtl": 120, "allowedScopes": ["a", "b"] }),
    );
    seed(&instance, shorter(), ResourceSeedMode::Overwrite).await;
    assert_fields(
        &read(&instance, identifier).await.unwrap(),
        &json!({ "name": identifier, "accessTokenTtl": 120, "allowedScopes": null }),
    );
}

#[tokio::test]
async fn caches_only_the_resources_it_is_told_to() {
    for is_cached in [false, true] {
        let identifier = "https://api.example.com/cached";
        let options = OAuthOptions {
            cached_resources: is_cached.then(|| identifier.into()).into_iter().collect(),
            ..options(vec![identifier.into()])
        };
        let (instance, provider) = boot(options).await;
        let context = instance.auth.context().await.unwrap();
        let name = || async {
            let resource = get_resource(&context, &provider, identifier).await;
            resource.unwrap().unwrap().name
        };
        assert_eq!(name().await, identifier);
        rename(&instance, identifier, "Mutated externally").await;
        let expected = if is_cached {
            identifier
        } else {
            "Mutated externally"
        };
        assert_eq!(name().await, expected);
        invalidate_resource_cache(&provider, identifier);
        assert_eq!(name().await, "Mutated externally");
    }
}
