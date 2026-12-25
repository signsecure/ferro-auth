//! Ported from `.upstream/better-auth/packages/api-key/src/org-api-key.test.ts`.

use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, get_test_instance};
use better_auth_access::{create_access_control, merge_statements, statements};
use better_auth_api_key::{
    API_KEY_ERROR_CODES, ApiKeyConfigurationOptions, ApiKeyOptions, ApiKeyReferenceType,
    api_key_configs,
};
use better_auth_core::db::DbValue;
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, HookData, HookDecision};
use better_auth_plugins_org::organization::{
    OrganizationOptions, admin_ac, default_statements, member_ac, organization, owner_ac,
};
use http::HeaderMap;
use indexmap::IndexMap;
use serde_json::json;

fn verify_email_on_create(options: &mut BetterAuthOptions) {
    options.database_hooks.user.create.before =
        Some(AsyncCallback::from_async(|mut hook: HookData| async move {
            hook.data
                .insert("emailVerified".to_owned(), DbValue::Bool(true));
            Ok(HookDecision::Replace(hook.data))
        }));
}

async fn setup_basic_org() -> TestInstance {
    let mut options = BetterAuthOptions::default();
    options
        .plugins
        .push(organization(OrganizationOptions::default()));
    options.plugins.push(api_key_configs(
        vec![
            ApiKeyConfigurationOptions {
                config_id: Some("user-keys".to_owned()),
                default_prefix: Some("usr_".to_owned()),
                references: Some(ApiKeyReferenceType::User),
                ..Default::default()
            },
            ApiKeyConfigurationOptions {
                config_id: Some("org-keys".to_owned()),
                default_prefix: Some("org_".to_owned()),
                references: Some(ApiKeyReferenceType::Organization),
                ..Default::default()
            },
        ],
        ApiKeyOptions::default(),
    ));
    verify_email_on_create(&mut options);
    get_test_instance(options).await
}

async fn setup_custom_roles_org() -> TestInstance {
    let ac_statements = merge_statements(
        &default_statements(),
        &statements! { "apiKey" => ["create", "read", "update", "delete"] },
    );
    let ac = create_access_control(ac_statements);

    let owner_role = ac.new_role(merge_statements(
        owner_ac().statements(),
        &statements! { "apiKey" => ["create", "read", "update", "delete"] },
    ));
    let admin_role = ac.new_role(merge_statements(
        admin_ac().statements(),
        &statements! { "apiKey" => ["create", "read", "update", "delete"] },
    ));
    let member_role = ac.new_role(merge_statements(
        member_ac().statements(),
        &statements! { "apiKey" => ["read"] },
    ));
    let restricted_role = ac.new_role(member_ac().statements().clone());

    let roles = IndexMap::from([
        ("owner".to_owned(), owner_role),
        ("admin".to_owned(), admin_role),
        ("member".to_owned(), member_role),
        ("restricted".to_owned(), restricted_role),
    ]);

    let mut options = BetterAuthOptions::default();
    options.plugins.push(organization(OrganizationOptions {
        ac: Some(ac),
        roles: Some(roles),
        ..Default::default()
    }));
    options.plugins.push(api_key_configs(
        vec![ApiKeyConfigurationOptions {
            config_id: Some("org-keys".to_owned()),
            default_prefix: Some("org_".to_owned()),
            references: Some(ApiKeyReferenceType::Organization),
            ..Default::default()
        }],
        ApiKeyOptions::default(),
    ));
    verify_email_on_create(&mut options);
    get_test_instance(options).await
}

async fn create_user_and_invite(
    instance: &TestInstance,
    owner_headers: &HeaderMap,
    org_id: &str,
    role: &str,
    suffix: &str,
) -> HeaderMap {
    let email = format!("{role}-{suffix}@test.com");
    instance
        .call(
            "signUpEmail",
            ApiInput::new().body(json!({
                "email": email,
                "password": "password123",
                "name": format!("{role} User"),
            })),
        )
        .await
        .expect("signUpEmail");

    let invitation = instance
        .call(
            "createInvitation",
            ApiInput::new()
                .body(json!({
                    "organizationId": org_id,
                    "email": email,
                    "role": role,
                }))
                .headers(owner_headers.clone()),
        )
        .await
        .expect("createInvitation")
        .into_json();

    let signed_in = instance.sign_in_with_user(&email, "password123").await;
    instance
        .call(
            "acceptInvitation",
            ApiInput::new()
                .body(json!({ "invitationId": invitation["id"] }))
                .headers(signed_in.headers.clone()),
        )
        .await
        .expect("acceptInvitation");

    signed_in.headers
}

#[tokio::test]
async fn organization_owner_has_full_crud_access_to_api_keys() {
    let instance = setup_basic_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Owner CRUD Org", "slug": "owner-crud-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    // Create
    let create_res = instance
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": org_id }),
        )
        .headers(&owner.headers)
        .await;
    assert!(create_res.is_ok(), "{}", create_res.text());
    let created = create_res.json();
    assert_eq!(created["referenceId"], org_id);
    assert_eq!(created["configId"], "org-keys");
    let key_id = created["id"].as_str().unwrap();

    // List
    let list_res = instance
        .get("/api-key/list")
        .query("organizationId", org_id)
        .headers(&owner.headers)
        .await;
    assert!(list_res.is_ok());
    assert!(!list_res.json()["apiKeys"].as_array().unwrap().is_empty());

    // Get
    let get_res = instance
        .get("/api-key/get")
        .query("id", key_id)
        .query("configId", "org-keys")
        .headers(&owner.headers)
        .await;
    assert!(get_res.is_ok());
    assert_eq!(get_res.json()["id"], key_id);

    // Update
    let update_res = instance
        .post(
            "/api-key/update",
            json!({ "keyId": key_id, "configId": "org-keys", "name": "Updated Key" }),
        )
        .headers(&owner.headers)
        .await;
    assert!(update_res.is_ok());
    assert_eq!(update_res.json()["name"], "Updated Key");

    // Delete
    let del_res = instance
        .post(
            "/api-key/delete",
            json!({ "keyId": key_id, "configId": "org-keys" }),
        )
        .headers(&owner.headers)
        .await;
    assert!(del_res.is_ok());
    assert_eq!(del_res.json()["success"], true);
}

#[tokio::test]
async fn non_member_is_denied_access_to_organization_api_keys() {
    let instance = setup_basic_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Non Member Org", "slug": "non-member-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    let org_key = instance
        .call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "configId": "org-keys", "organizationId": org_id }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let key_id = org_key["id"].as_str().unwrap();

    instance
        .call(
            "signUpEmail",
            ApiInput::new().body(json!({
                "email": "non-member@test.com",
                "password": "password123",
                "name": "Non Member",
            })),
        )
        .await
        .unwrap();
    let non_member = instance
        .sign_in_with_user("non-member@test.com", "password123")
        .await;

    let list_res = instance
        .get("/api-key/list")
        .query("organizationId", org_id)
        .headers(&non_member.headers)
        .await;
    assert_eq!(list_res.status(), 403);
    assert_eq!(
        list_res.code(),
        API_KEY_ERROR_CODES.USER_NOT_MEMBER_OF_ORGANIZATION.code
    );

    let create_res = instance
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": org_id }),
        )
        .headers(&non_member.headers)
        .await;
    assert_eq!(create_res.status(), 403);

    let get_res = instance
        .get("/api-key/get")
        .query("id", key_id)
        .query("configId", "org-keys")
        .headers(&non_member.headers)
        .await;
    assert_eq!(get_res.status(), 403);

    let update_res = instance
        .post(
            "/api-key/update",
            json!({ "keyId": key_id, "configId": "org-keys", "name": "Hacked" }),
        )
        .headers(&non_member.headers)
        .await;
    assert_eq!(update_res.status(), 403);

    let delete_res = instance
        .post(
            "/api-key/delete",
            json!({ "keyId": key_id, "configId": "org-keys" }),
        )
        .headers(&non_member.headers)
        .await;
    assert_eq!(delete_res.status(), 403);
}

#[tokio::test]
async fn member_without_api_key_permissions_is_denied_with_default_roles() {
    let instance = setup_basic_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Default Roles Org", "slug": "default-roles-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    let member_headers =
        create_user_and_invite(&instance, &owner.headers, org_id, "member", "def").await;

    let list_res = instance
        .get("/api-key/list")
        .query("organizationId", org_id)
        .headers(&member_headers)
        .await;
    assert_eq!(list_res.status(), 403);
    assert_eq!(
        list_res.code(),
        API_KEY_ERROR_CODES.INSUFFICIENT_API_KEY_PERMISSIONS.code
    );
}

#[tokio::test]
async fn separates_user_and_org_keys_when_listing_and_verifies_org_keys() {
    let instance = setup_basic_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Separate Org", "slug": "separate-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    let user_key = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "configId": "user-keys", "userId": owner.user_id() })),
        )
        .await
        .unwrap()
        .into_json();

    let org_key = instance
        .call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "configId": "org-keys", "organizationId": org_id }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();

    let user_list = instance
        .get("/api-key/list")
        .headers(&owner.headers)
        .await
        .json();
    let user_ids: Vec<&str> = user_list["apiKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|k| k["id"].as_str())
        .collect();
    assert!(user_ids.contains(&user_key["id"].as_str().unwrap()));
    assert!(!user_ids.contains(&org_key["id"].as_str().unwrap()));

    let org_list = instance
        .get("/api-key/list")
        .query("organizationId", org_id)
        .headers(&owner.headers)
        .await
        .json();
    let org_ids: Vec<&str> = org_list["apiKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|k| k["id"].as_str())
        .collect();
    assert!(org_ids.contains(&org_key["id"].as_str().unwrap()));
    assert!(!org_ids.contains(&user_key["id"].as_str().unwrap()));

    let verified = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({
                "key": org_key["key"],
                "configId": "org-keys",
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["key"]["configId"], "org-keys");
    assert_eq!(verified["key"]["referenceId"], org_id);
}

#[tokio::test]
async fn custom_roles_admin_member_and_restricted_enforce_permissions() {
    let instance = setup_custom_roles_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Custom Roles Org", "slug": "custom-roles-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    // Admin has full CRUD
    let admin_headers =
        create_user_and_invite(&instance, &owner.headers, org_id, "admin", "1").await;
    let created = instance
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": org_id }),
        )
        .headers(&admin_headers)
        .await;
    assert!(created.is_ok());
    let admin_key_id = created.json()["id"].as_str().unwrap().to_owned();

    assert!(
        instance
            .get("/api-key/list")
            .query("organizationId", org_id)
            .headers(&admin_headers)
            .await
            .is_ok()
    );
    let updated = instance
        .post(
            "/api-key/update",
            json!({ "keyId": admin_key_id, "configId": "org-keys", "name": "Admin Updated" }),
        )
        .headers(&admin_headers)
        .await;
    assert!(updated.is_ok());
    assert_eq!(updated.json()["name"], "Admin Updated");
    assert!(
        instance
            .post(
                "/api-key/delete",
                json!({ "keyId": admin_key_id, "configId": "org-keys" }),
            )
            .headers(&admin_headers)
            .await
            .is_ok()
    );

    // Owner creates a key for read-only member & restricted tests
    let org_key = instance
        .call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "configId": "org-keys", "organizationId": org_id }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_key_id = org_key["id"].as_str().unwrap();

    // Member has read-only
    let member_headers =
        create_user_and_invite(&instance, &owner.headers, org_id, "member", "2").await;
    assert!(
        instance
            .get("/api-key/list")
            .query("organizationId", org_id)
            .headers(&member_headers)
            .await
            .is_ok()
    );
    assert!(
        instance
            .get("/api-key/get")
            .query("id", org_key_id)
            .query("configId", "org-keys")
            .headers(&member_headers)
            .await
            .is_ok()
    );
    let m_create = instance
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": org_id }),
        )
        .headers(&member_headers)
        .await;
    assert_eq!(m_create.status(), 403);
    assert_eq!(
        m_create.code(),
        API_KEY_ERROR_CODES.INSUFFICIENT_API_KEY_PERMISSIONS.code
    );
    assert_eq!(
        instance
            .post(
                "/api-key/update",
                json!({ "keyId": org_key_id, "configId": "org-keys", "name": "Hacked" }),
            )
            .headers(&member_headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        instance
            .post(
                "/api-key/delete",
                json!({ "keyId": org_key_id, "configId": "org-keys" }),
            )
            .headers(&member_headers)
            .await
            .status(),
        403
    );

    // Restricted has no permissions
    let restricted_headers =
        create_user_and_invite(&instance, &owner.headers, org_id, "restricted", "3").await;
    assert_eq!(
        instance
            .get("/api-key/list")
            .query("organizationId", org_id)
            .headers(&restricted_headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        instance
            .get("/api-key/get")
            .query("id", org_key_id)
            .query("configId", "org-keys")
            .headers(&restricted_headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        instance
            .post(
                "/api-key/create",
                json!({ "configId": "org-keys", "organizationId": org_id }),
            )
            .headers(&restricted_headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        instance
            .post(
                "/api-key/update",
                json!({ "keyId": org_key_id, "configId": "org-keys", "name": "Hacked" }),
            )
            .headers(&restricted_headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        instance
            .post(
                "/api-key/delete",
                json!({ "keyId": org_key_id, "configId": "org-keys" }),
            )
            .headers(&restricted_headers)
            .await
            .status(),
        403
    );
}

#[tokio::test]
async fn returns_error_when_organization_plugin_is_not_installed() {
    let mut options = BetterAuthOptions::default();
    options.plugins.push(api_key_configs(
        vec![ApiKeyConfigurationOptions {
            config_id: Some("org-keys".to_owned()),
            default_prefix: Some("org_".to_owned()),
            references: Some(ApiKeyReferenceType::Organization),
            ..Default::default()
        }],
        ApiKeyOptions::default(),
    ));
    let instance = get_test_instance(options).await;
    let user = instance.sign_in_with_test_user().await;

    let res = instance
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": "fake-org-id" }),
        )
        .headers(&user.headers)
        .await;
    assert_eq!(res.status(), 500);
    assert_eq!(
        res.code(),
        API_KEY_ERROR_CODES.ORGANIZATION_PLUGIN_REQUIRED.code
    );
}

#[tokio::test]
async fn rejects_accessing_org_key_with_wrong_config_id() {
    let instance = setup_basic_org().await;
    let owner = instance.sign_in_with_test_user().await;

    let org = instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Wrong Config Org", "slug": "wrong-config-org" }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_id = org["id"].as_str().unwrap();

    let org_key = instance
        .call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "configId": "org-keys", "organizationId": org_id }))
                .headers(owner.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();

    let get_res = instance
        .get("/api-key/get")
        .query("id", org_key["id"].as_str().unwrap())
        .query("configId", "user-keys")
        .headers(&owner.headers)
        .await;
    assert_eq!(get_res.status(), 404);
}
