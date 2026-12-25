//! Ported from `test-utils/test-utils.test.ts`.

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestInstance;
use better_auth_core::db::DbRecord;
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::record;
use better_auth_core::types::{HttpMethod, Plugin, SameSite, User};
use better_auth_plugins_org::test_utils::{
    LoginResult, TestAuthOptions, TestCookie, TestHelpers, TestUtils, TestUtilsOptions, test_utils,
};
use chrono::{DateTime, Duration, Utc};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use crate::common::{TestPlugin, assert_matches, empty_instance, instance, session};

async fn helpers(test: &TestInstance) -> TestHelpers {
    let context = test.auth.context().await.unwrap();
    context.test().expect("the plugin is enabled")
}

async fn with(plugins: Vec<Arc<dyn Plugin>>) -> (TestInstance, TestHelpers) {
    let test = instance(|options| options.plugins = plugins).await;
    let helpers = helpers(&test).await;
    (test, helpers)
}

async fn basic() -> (TestInstance, TestHelpers) {
    with(vec![test_utils(TestUtilsOptions::default())]).await
}

async fn saved_user(helpers: &TestHelpers) -> User {
    let user = helpers.create_user(DbRecord::new()).unwrap();
    helpers.save_user(&user).await.unwrap()
}

fn cookie(headers: &HeaderMap) -> &str {
    headers["cookie"].to_str().unwrap()
}

/// Headers that a browser with these cookies sends.
fn headers_of(cookies: &[TestCookie]) -> HeaderMap {
    let cookies = cookies.iter().map(|it| format!("{}={}", it.name, it.value));
    let cookies: Vec<_> = cookies.collect();
    let cookies = HeaderValue::try_from(cookies.join("; ")).unwrap();
    HeaderMap::from_iter([(http::header::COOKIE, cookies)])
}

mod basic_functionality {
    use super::*;

    #[tokio::test]
    async fn exposes_test_helpers_on_the_context() {
        let (test, helpers) = basic().await;
        assert!(helpers.create_user(DbRecord::new()).is_ok());
        // Only when the plugin is enabled.
        let without = instance(|_| {}).await;
        assert!(without.auth.context().await.unwrap().test().is_none());
        // It adds no endpoints.
        let names = |test: &TestInstance| test.auth.api().endpoints().len();
        assert_eq!(names(&test), names(&without));
    }

    #[tokio::test]
    async fn does_not_expose_organization_helpers_without_the_plugin() {
        let (_, helpers) = basic().await;
        assert!(helpers.organizations().is_none());
    }

    #[tokio::test]
    async fn does_not_expose_codes_without_the_option() {
        let (_, helpers) = basic().await;
        assert!(helpers.otps().is_none());
    }
}

mod user_factories {
    use super::*;

    #[tokio::test]
    async fn creates_a_user_with_default_values() {
        let (_, helpers) = basic().await;
        let user = helpers.create_user(DbRecord::new()).unwrap();
        assert!(!user.id.is_empty());
        assert!(user.email.ends_with("@example.com"));
        assert_eq!(user.name, "Test User");
        assert!(user.email_verified);
        assert!(user.created_at <= Utc::now());
        assert_eq!(user.updated_at, user.created_at);
    }

    #[tokio::test]
    async fn creates_a_user_with_overrides() {
        let (_, helpers) = basic().await;
        let user = helpers.create_user(record! {
            "email" => "custom@test.com",
            "name" => "Custom User",
            "emailVerified" => false,
        });
        let user = user.unwrap();
        assert_eq!(user.email, "custom@test.com");
        assert_eq!(user.name, "Custom User");
        assert!(!user.email_verified);
    }

    #[tokio::test]
    async fn allows_custom_fields() {
        let (_, helpers) = basic().await;
        let user = helpers.create_user(record! {
            "email" => "plugin@test.com",
            "customField" => "custom value",
        });
        let user = user.unwrap();
        assert_eq!(user.email, "plugin@test.com");
        assert_eq!(user.additional_fields["customField"], "custom value");
    }
}

#[tokio::test]
async fn saves_and_deletes_a_user() {
    let (test, helpers) = basic().await;
    let user = helpers.create_user(record! { "email" => "test-save@example.com" });
    let user = user.unwrap();
    let saved = helpers.save_user(&user).await.unwrap();
    assert_eq!(saved.id, user.id);
    assert_eq!(saved.email, user.email);
    let headers = helpers.get_auth_headers(TestAuthOptions::new(&user.id));
    let headers = headers.await.unwrap();
    assert!(cookie(&headers).contains("session_token"));
    helpers.delete_user(&user.id).await.unwrap();
    assert_eq!(session(&test, &headers).await, Value::Null);
}

mod auth_helpers {
    use super::*;

    #[tokio::test]
    async fn logs_in() {
        let (_, helpers) = basic().await;
        let user = saved_user(&helpers).await;
        let result = helpers.login(TestAuthOptions::new(&user.id)).await;
        let LoginResult {
            session,
            user: signed_in,
            headers,
            cookies,
            token,
        } = result.unwrap();
        assert_eq!(session.user_id, user.id);
        assert_eq!(signed_in.id, user.id);
        assert!(cookie(&headers).contains("session_token"));
        assert!(cookies[0].name.contains("session_token"));
        assert!(!cookies[0].value.is_empty());
        assert!(!token.is_empty());
        assert_eq!(token, session.token);

        let nobody = helpers.login(TestAuthOptions::new("nobody")).await;
        let error = nobody.unwrap_err().to_string();
        assert_eq!(error, "User not found: nobody");
    }

    #[tokio::test]
    async fn gets_auth_headers_for_a_user() {
        let (test, helpers) = basic().await;
        let user = saved_user(&helpers).await;
        let headers = helpers.get_auth_headers(TestAuthOptions::new(&user.id));
        let headers = headers.await.unwrap();
        assert!(cookie(&headers).contains("session_token"));
        assert_eq!(session(&test, &headers).await["user"]["id"], user.id);
    }

    #[tokio::test]
    async fn gets_cookies_for_a_browser() {
        let (_, helpers) = basic().await;
        let user = saved_user(&helpers).await;
        let cookies = helpers.get_cookies(TestAuthOptions::new(&user.id), None);
        let cookies = cookies.await.unwrap();
        assert!(!cookies.is_empty());
        let cookie = &cookies[0];
        assert!(cookie.name.contains("session_token"));
        assert!(!cookie.value.is_empty());
        assert_eq!(cookie.domain, "localhost");
        assert_eq!(cookie.path, "/");
        assert!(cookie.http_only);
        assert_eq!(cookie.same_site, SameSite::Lax);
        assert!(cookie.expires.unwrap() > Utc::now().timestamp());
    }

    #[tokio::test]
    async fn allows_a_custom_domain_for_cookies() {
        let (_, helpers) = basic().await;
        let user = saved_user(&helpers).await;
        let options = TestAuthOptions::new(&user.id);
        let cookies = helpers.get_cookies(options, Some("custom.example.com"));
        assert_eq!(cookies.await.unwrap()[0].domain, "custom.example.com");
    }
}

mod additional_session_fields {
    use super::*;

    async fn with_fields() -> (TestInstance, TestHelpers) {
        let hidden = || DBFieldAttribute::string().required(true).input(false);
        let test = empty_instance(|options| {
            let fixture = TestPlugin::new("session-fixture");
            options.plugins = vec![
                test_utils(TestUtilsOptions::default()),
                fixture.field("session", "pluginToken", hidden()).build(),
            ];
            let label = DBFieldAttribute::string().default_value("default");
            options.session.model.additional_fields = [
                ("providerToken".to_owned(), hidden()),
                ("label".to_owned(), label),
            ]
            .into();
        })
        .await;
        let helpers = helpers(&test).await;
        (test, helpers)
    }

    /// Checks that a helper saves the fields. Upstream runs one test per helper.
    async fn check(helper: &str) {
        let (test, helpers) = with_fields().await;
        let user = saved_user(&helpers).await;
        let provider = format!("token-{helper}");
        let plugin = format!("plugin-{helper}");
        let expected = json!({ "providerToken": provider, "pluginToken": plugin, "label": "" });
        let options = TestAuthOptions::new(&user.id).session(record! {
            "providerToken" => provider,
            "pluginToken" => plugin,
            "label" => "",
        });
        let headers = match helper {
            "login" => {
                let result = helpers.login(options).await.unwrap();
                let session = serde_json::to_value(result.session).unwrap();
                assert_matches(&session, &expected);
                result.headers
            }
            "get_auth_headers" => helpers.get_auth_headers(options).await.unwrap(),
            _ => headers_of(&helpers.get_cookies(options, None).await.unwrap()),
        };
        let session = session(&test, &headers).await;
        assert_eq!(session["user"]["id"], user.id);
        assert_matches(&session["session"], &expected);
    }

    #[tokio::test]
    async fn login_saves_required_fields_and_overrides_defaults() {
        check("login").await;
    }

    #[tokio::test]
    async fn get_auth_headers_saves_required_fields_and_overrides_defaults() {
        check("get_auth_headers").await;
    }

    #[tokio::test]
    async fn get_cookies_saves_required_fields_and_overrides_defaults() {
        check("get_cookies").await;
    }

    #[tokio::test]
    async fn keeps_defaults_and_generates_standard_fields() {
        let (test, helpers) = with_fields().await;
        let user = saved_user(&helpers).await;
        let epoch = DateTime::UNIX_EPOCH;
        let options = TestAuthOptions::new(&user.id).session(record! {
            "providerToken" => "fixture-token",
            "pluginToken" => "plugin-token",
            "id" => "supplied-id",
            "userId" => "another-user",
            "token" => "supplied-token",
            "expiresAt" => epoch,
            "createdAt" => epoch,
            "updatedAt" => epoch,
            "ipAddress" => "192.0.2.1",
            "userAgent" => "supplied-agent",
        });
        let result = helpers.login(options).await.unwrap();
        let created = serde_json::to_value(&result.session).unwrap();
        assert_matches(
            &created,
            &json!({
                "userId": user.id,
                "providerToken": "fixture-token",
                "pluginToken": "plugin-token",
                "label": "default",
                "ipAddress": "",
                "userAgent": "",
            }),
        );
        assert_ne!(result.session.id, "supplied-id");
        assert_ne!(result.token, "supplied-token");
        let recently = Utc::now() - Duration::minutes(1);
        assert!(result.session.expires_at > Utc::now());
        assert!(result.session.created_at > recently);
        assert!(result.session.updated_at > recently);
        let session = session(&test, &result.headers).await;
        assert_eq!(session["user"]["id"], user.id);
    }
}

mod otp_capture {
    use super::*;

    /// Stands in for the email OTP plugin, which is in another crate.
    fn email_otp() -> Arc<dyn Plugin> {
        TestPlugin::new("email-otp")
            .endpoint(
                "sendVerificationOTP",
                "/email-otp/send-verification-otp",
                HttpMethod::Post,
                |ctx| async move {
                    let email = ctx.body["email"].as_str().unwrap();
                    let adapter = ctx.context.require_internal_adapter()?;
                    let verification = record! {
                        "identifier" => format!("sign-in-otp-{email}"),
                        "value" => "123456:0",
                        "expiresAt" => Utc::now() + Duration::minutes(5),
                    };
                    adapter.create_verification_value(verification).await?;
                    Ok(json!({ "success": true }))
                },
            )
            .build()
    }

    async fn capturing() -> (TestInstance, TestHelpers) {
        let options = TestUtilsOptions { capture_otp: true };
        with(vec![test_utils(options), email_otp()]).await
    }

    #[tokio::test]
    async fn exposes_codes_when_the_option_is_on() {
        let (_, helpers) = capturing().await;
        assert!(helpers.otps().is_some());
    }

    #[tokio::test]
    async fn captures_codes_when_they_are_created() {
        let (test, helpers) = capturing().await;
        let user = saved_user(&helpers).await;
        let body = json!({ "email": user.email, "type": "sign-in" });
        let sent = test.call("sendVerificationOTP", ApiInput::new().body(body));
        sent.await.unwrap();
        let codes = helpers.otps().unwrap();
        assert_eq!(codes.get(&user.email).as_deref(), Some("123456"));
        codes.clear();
        assert_eq!(codes.get(&user.email), None);
    }
}

#[tokio::test]
async fn works_for_authenticated_requests() {
    let (test, helpers) = basic().await;
    let user = helpers.create_user(record! {
        "email" => "integration@example.com",
        "name" => "Integration Test User",
    });
    let user = helpers.save_user(&user.unwrap()).await.unwrap();
    let result = helpers.login(TestAuthOptions::new(&user.id)).await.unwrap();
    let session = session(&test, &result.headers).await;
    assert_eq!(session["user"]["id"], user.id);
    assert_eq!(session["user"]["name"], "Integration Test User");
}

mod with_the_organization_plugin {
    use better_auth_core::db::DbValue;
    use better_auth_core::db::adapter::{CreateArgs, Where};
    use better_auth_plugins_org::organization::{
        DynamicAccessControlOptions, OrganizationOptions, TeamOptions, organization,
    };
    use better_auth_plugins_org::test_utils::OrganizationHelpers;

    use super::*;
    use crate::common::{memory, rows, text};

    async fn setup() -> (TestInstance, TestHelpers, OrganizationHelpers) {
        let plugin = organization(OrganizationOptions::default());
        let (test, helpers) = with(vec![test_utils(TestUtilsOptions::default()), plugin]).await;
        let organizations = helpers.organizations().expect("the plugin is enabled");
        (test, helpers, organizations)
    }

    #[tokio::test]
    async fn exposes_organization_helpers() {
        let (_, helpers, _) = setup().await;
        assert!(helpers.organizations().is_some());
    }

    #[tokio::test]
    async fn creates_an_organization_with_default_values() {
        let (_, _, organizations) = setup().await;
        let organization = organizations.create_organization(DbRecord::new());
        assert!(!text(&organization, "id").is_empty());
        assert_eq!(text(&organization, "name"), "Test Organization");
        assert!(text(&organization, "slug").starts_with("test-organization-"));
        assert!(matches!(organization["createdAt"], DbValue::Date(_)));
    }

    #[tokio::test]
    async fn creates_an_organization_with_overrides() {
        let (_, _, organizations) = setup().await;
        let organization = organizations.create_organization(record! {
            "name" => "Custom Org",
            "slug" => "custom-org",
        });
        assert_eq!(text(&organization, "name"), "Custom Org");
        assert_eq!(text(&organization, "slug"), "custom-org");
    }

    #[tokio::test]
    async fn saves_and_deletes_an_organization() {
        let (test, helpers, organizations) = setup().await;
        let user = saved_user(&helpers).await;
        let name = record! { "name" => "Test Org for Delete" };
        let organization = organizations.create_organization(name);
        let id = text(&organization, "id").to_owned();
        let saved = organizations.save_organization(organization.clone()).await;
        let saved = saved.unwrap();
        assert_eq!(saved["id"], organization["id"]);
        assert_eq!(saved["name"], organization["name"]);
        let member = organizations.add_member(&user.id, &id, None).await.unwrap();
        assert_eq!(text(&member, "role"), "member");
        organizations.delete_organization(&id).await.unwrap();
        assert!(rows(&test, "organization", []).await.is_empty());
        let of_organization = [Where::eq("organizationId", id)];
        assert!(rows(&test, "member", of_organization).await.is_empty());
        helpers.delete_user(&user.id).await.unwrap();
    }

    #[tokio::test]
    async fn deletes_teams_and_roles_without_foreign_keys() {
        let plugin = organization(OrganizationOptions {
            teams: TeamOptions {
                enabled: true,
                ..Default::default()
            },
            dynamic_access_control: DynamicAccessControlOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let test = instance(|options| {
            options.plugins = vec![test_utils(TestUtilsOptions::default()), plugin];
            memory(options);
        })
        .await;
        let helpers = test.auth.context().await.unwrap().test().unwrap();
        let organizations = helpers.organizations().unwrap();
        let organization = organizations.create_organization(DbRecord::new());
        let organization = organizations.save_organization(organization).await;
        let organization = organization.unwrap();
        let id = text(&organization, "id");
        let db = test.db().await;
        let team = record! { "organizationId" => id, "name" => "x", "createdAt" => Utc::now() };
        let team = db.create(CreateArgs::new("team", team)).await.unwrap();
        let member = record! { "teamId" => text(&team, "id"), "userId" => "someone" };
        let role = record! { "organizationId" => id, "role" => "x", "permission" => "{}" };
        for (table, row) in [("teamMember", member), ("organizationRole", role)] {
            db.create(CreateArgs::new(table, row)).await.unwrap();
        }
        organizations.delete_organization(id).await.unwrap();
        for table in ["organization", "team", "teamMember", "organizationRole"] {
            assert!(rows(&test, table, []).await.is_empty(), "{table}");
        }
    }

    #[tokio::test]
    async fn adds_a_member_to_an_organization() {
        let (_, helpers, organizations) = setup().await;
        let user = saved_user(&helpers).await;
        let organization = organizations.create_organization(DbRecord::new());
        let organization = organizations.save_organization(organization).await;
        let organization = organization.unwrap();
        let id = text(&organization, "id");
        let member = organizations.add_member(&user.id, id, Some("admin"));
        let member = member.await.unwrap();
        assert_eq!(text(&member, "userId"), user.id);
        assert_eq!(text(&member, "organizationId"), id);
        assert_eq!(text(&member, "role"), "admin");
        organizations.delete_organization(id).await.unwrap();
        helpers.delete_user(&user.id).await.unwrap();
    }
}
