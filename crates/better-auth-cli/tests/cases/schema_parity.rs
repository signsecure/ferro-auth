//! Compares the bundled plugin schemas with those of the real plugin crates.
use super::*;
use better_auth_adapters::{
    SqliteAdapter,
    migrations::{inspect, sqlite_migrations},
};
use better_auth_core::{
    db::{schema_check::schema_check_for, *},
    types::{BetterAuthOptions, Plugin},
};
use better_auth_oauth_provider::{oauth_device_authorization, oauth_provider, types::OAuthOptions};
use better_auth_plugins_auth::{JwtPlugin, PhoneNumberPlugin, TwoFactorPlugin, UsernamePlugin};
use better_auth_plugins_org::{
    admin::{AdminOptions, admin},
    organization::{DynamicAccessControlOptions, OrganizationOptions, TeamOptions, organization},
};
use better_auth_plugins_web::{
    DeviceAuthorizationOptions, LastLoginMethodOptions, SiwePluginOptions, anonymous,
    device_authorization, last_login_method, siwe,
};
use better_auth_scim::{ScimOptions, scim};
use better_auth_stripe::{
    InMemoryStripeClient, OrganizationStripeOptions, StripeOptions, SubscriptionOptions, stripe,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Case = (Value, Arc<dyn Plugin>);

fn organization_case(teams: bool, dynamic_access_control: bool) -> Case {
    (
        json!({
            "id":"organization",
            "teams":{"enabled":teams},
            "dynamicAccessControl":{"enabled":dynamic_access_control}
        }),
        organization(OrganizationOptions {
            teams: TeamOptions {
                enabled: teams,
                ..Default::default()
            },
            dynamic_access_control: DynamicAccessControlOptions {
                enabled: dynamic_access_control,
                ..Default::default()
            },
            ..Default::default()
        }),
    )
}
fn last_login_method_case(store_in_database: bool) -> Case {
    (
        json!({"id":"last-login-method","storeInDatabase":store_in_database}),
        Arc::new(last_login_method(LastLoginMethodOptions {
            store_in_database,
            ..Default::default()
        })),
    )
}
fn stripe_case(subscription: bool, organization: bool) -> Case {
    let mut options = StripeOptions::new(InMemoryStripeClient::new(), "whsec_test");
    options.subscription = Some(SubscriptionOptions {
        enabled: subscription,
        ..Default::default()
    });
    options.organization = Some(OrganizationStripeOptions {
        enabled: organization,
        ..Default::default()
    });
    (
        json!({
            "id":"stripe",
            "subscription":{"enabled":subscription},
            "organization":{"enabled":organization}
        }),
        stripe(options),
    )
}
/// The plugins whose schema does not depend on an option.
fn fixed_cases() -> Vec<Case> {
    vec![
        (json!("admin"), admin(AdminOptions::default()).unwrap()),
        (json!("two-factor"), Arc::new(TwoFactorPlugin::default())),
        (json!("username"), Arc::new(UsernamePlugin::default())),
        (
            json!("phone-number"),
            Arc::new(PhoneNumberPlugin::default()),
        ),
        (json!("anonymous"), Arc::new(anonymous(Default::default()))),
        (json!("jwt"), Arc::new(JwtPlugin::default())),
        (
            json!("siwe"),
            Arc::new(siwe(SiwePluginOptions::new("example.com"))),
        ),
        (
            json!("api-key"),
            better_auth_api_key::api_key(Default::default()),
        ),
        (
            json!("passkey"),
            better_auth_passkey::passkey(Default::default()),
        ),
        (
            json!("oauth-provider"),
            Arc::new(
                oauth_provider(OAuthOptions {
                    login_page: "/login".into(),
                    consent_page: "/consent".into(),
                    ..Default::default()
                })
                .unwrap(),
            ),
        ),
        (json!("sso"), better_auth_sso::sso(Default::default())),
        (
            json!("scim"),
            scim(ScimOptions {
                managed_secret: Some("a".repeat(32)),
                ..Default::default()
            })
            .unwrap(),
        ),
    ]
}
fn device_authorization_case() -> Case {
    (
        json!("device-authorization"),
        Arc::new(device_authorization(DeviceAuthorizationOptions::default())),
    )
}
fn oauth_device_authorization_case() -> Case {
    (
        json!("oauth-device-authorization"),
        Arc::new(oauth_device_authorization(DeviceAuthorizationOptions::default()).unwrap()),
    )
}
/// Every plugin with its default options.
fn default_cases() -> Vec<Case> {
    let mut cases = fixed_cases();
    cases.extend([
        organization_case(false, false),
        device_authorization_case(),
        last_login_method_case(false),
        stripe_case(true, false),
    ]);
    cases
}
/// Every plugin with every option that adds tables or columns.
fn full_cases() -> Vec<Case> {
    let mut cases = fixed_cases();
    cases.extend([
        organization_case(true, true),
        oauth_device_authorization_case(),
        last_login_method_case(true),
        stripe_case(true, true),
    ]);
    cases
}
fn split(cases: Vec<Case>) -> (Value, BetterAuthOptions) {
    let (plugins, real): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    (
        json!({"database":"auth.db","plugins":plugins}),
        BetterAuthOptions {
            plugins: real,
            ..Default::default()
        },
    )
}

/// One line per table, column and index, with all that affects migrations and
/// generated code. The default of an option that is not set is spelled out.
fn describe(schema: &BetterAuthPluginDBSchema) -> BTreeSet<String> {
    let mut lines = BTreeSet::new();
    for (key, table) in schema {
        lines.insert(format!(
            "{key}: name={} migrated={}",
            table.model_name.as_deref().unwrap_or(key),
            table.disable_migration != Some(true)
        ));
        for (name, f) in &table.fields {
            let default = match &f.default_value {
                None => "none".to_owned(),
                Some(FieldDefault::Value(value)) => format!("{value:?}"),
                Some(FieldDefault::Function(_)) => "computed".to_owned(),
            };
            let reference = f.references.as_ref().map(|r| {
                let on_delete = r.on_delete.unwrap_or(OnDelete::Cascade).as_str();
                format!("{}.{} on delete {on_delete}", r.model, r.field)
            });
            lines.insert(format!(
                "{key}.{name}: column={} type={:?} required={} unique={} index={} bigint={} sortable={} default={default} on_update={} references={reference:?}",
                f.column_name(name),
                f.field_type,
                f.required != Some(false),
                f.unique == Some(true),
                f.index == Some(true),
                f.bigint == Some(true),
                f.sortable == Some(true),
                f.on_update.is_some(),
            ));
        }
        for index in table.indexes.iter().flatten() {
            lines.insert(format!(
                "{key} index {:?}: name={:?} unique={}",
                index.fields,
                index.name,
                index.unique == Some(true)
            ));
        }
    }
    lines
}

#[test]
fn bundled_schemas_match_the_plugins() {
    let mut cases = full_cases();
    cases.extend([
        organization_case(false, false),
        organization_case(true, false),
        organization_case(false, true),
        device_authorization_case(),
        last_login_method_case(false),
        stripe_case(true, false),
        stripe_case(false, true),
        stripe_case(false, false),
        (
            json!({"id":"username","displayUsername":false}),
            Arc::new(UsernamePlugin {
                display_username: false,
                ..Default::default()
            }),
        ),
        (
            json!({"id":"two-factor","twoFactorTable":"mfa"}),
            Arc::new(TwoFactorPlugin {
                table_name: Some("mfa".into()),
                ..Default::default()
            }),
        ),
    ]);
    let mut drift = String::new();
    for (config, plugin) in cases {
        let parsed = parse_config(&json!({"plugins":[config]})).unwrap();
        let bundled = describe(&parsed.auth.plugins[0].schema().unwrap());
        let real = describe(&plugin.schema().unwrap_or_default());
        for line in real.difference(&bundled) {
            drift += &format!("{config}\n  plugin {line}\n");
        }
        for line in bundled.difference(&real) {
            drift += &format!("{config}\n  CLI    {line}\n");
        }
    }
    assert!(drift.is_empty(), "schema drift:\n{drift}");
}

/// Migrates a new database with the CLI, then checks it as the server would.
async fn migrate_and_check(cases: Vec<Case>) {
    let dir = tempdir().unwrap();
    let (auth, options) = split(cases);
    config(dir.path(), auth);
    success(dir.path(), &["migrate", "--yes"]);

    let db = SqliteAdapter::open(dir.path().join("auth.db")).unwrap();
    let live = db.with_connection(inspect).await.unwrap();
    let live: BTreeMap<_, BTreeSet<_>> = live
        .tables
        .iter()
        .map(|t| (&t.name, t.columns.iter().map(|c| &c.name).collect()))
        .collect();
    for (key, table) in get_auth_tables(&options).unwrap() {
        let columns = live
            .get(&table.model_name)
            .unwrap_or_else(|| panic!("missing table {key}"));
        let expected = table.fields.iter().map(|(name, f)| f.column_name(name));
        let expected: BTreeSet<_> = expected.chain(["id"]).collect();
        let columns: BTreeSet<_> = columns.iter().map(|c| c.as_str()).collect();
        assert_eq!(columns, expected, "columns of {key}");
    }

    // Covers types and nullability.
    let options = Arc::new(options);
    let adapter = db.adapter(options.clone()).unwrap() as Arc<dyn DbAdapter>;
    let check = schema_check_for(&adapter).unwrap();
    check.check().unwrap().await.unwrap();
    // Covers indexes.
    let pending = sqlite_migrations(&db, &options).await.unwrap();
    assert!(pending.schema_problems.is_empty());
    assert_eq!(pending.compile_migrations(), "");
}
#[tokio::test]
async fn migrated_database_fits_default_plugins() {
    migrate_and_check(default_cases()).await;
}
#[tokio::test]
async fn migrated_database_fits_all_plugin_options() {
    migrate_and_check(full_cases()).await;
}

#[test]
fn every_generator_accepts_all_plugins() {
    let (auth, _) = split(full_cases());
    for adapter in ["prisma", "drizzle", "seaorm", "sql"] {
        for dialect in ["sqlite", "mysql", "postgresql"] {
            let mut auth = auth.clone();
            auth["adapter"] = json!(adapter);
            auth["dialect"] = json!(dialect);
            let code = render(auth).to_lowercase().replace('_', "");
            for table in ["walletaddress", "teammember", "organizationrole"] {
                assert!(code.contains(table), "{adapter} {dialect} {table}");
            }
        }
    }
}
