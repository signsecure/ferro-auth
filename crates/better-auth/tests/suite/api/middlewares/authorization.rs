//! Ported from `api/middlewares/authorization.test.ts`. The organization
//! plugin is not part of this crate, so a stand-in declares its member table.

use better_auth::api::ApiInput;
use better_auth::api::middlewares::{
    IdSource, OrgRoleConfig, ResourceOwnershipConfig, VerifiedMember, VerifiedResource,
    require_org_role, require_resource_ownership,
};
use better_auth::api::routes::session::session_middleware;
use better_auth_core::db::adapter::CreateArgs;
use better_auth_core::db::schema::{DBFieldAttribute, PluginTableSchema};
use better_auth_core::record;
use better_auth_core::types::HttpMethod;
use http::StatusCode;
use serde_json::json;

use crate::common::{Browser, TestPlugin, api_error, empty_instance, endpoint_with};

#[tokio::test]
async fn allows_members_whose_multi_role_membership_includes_an_allowed_role() {
    let mut organization = TestPlugin::new("organization");
    let fields = ["organizationId", "userId", "role"];
    let member = PluginTableSchema::new(fields.map(|name| (name, DBFieldAttribute::string())));
    organization.schema = Some([("member".to_owned(), member)].into_iter().collect());
    let check = endpoint_with(
        "/test-check-org-admin",
        HttpMethod::Get,
        vec![
            session_middleware(),
            require_org_role(OrgRoleConfig {
                org_id_param: "organizationId".into(),
                org_id_source: IdSource::Query,
                allowed_roles: vec!["admin".into()],
            }),
        ],
        |_| async {
            assert!(VerifiedResource::current().is_none());
            // The endpoint need not read the membership again.
            let member = VerifiedMember::current().expect("it was verified");
            Ok(json!({ "role": member.0["role"].as_str() }))
        },
    );
    let plugin = TestPlugin::new("test-authorization-plugin").endpoint("checkOrgAdmin", check);
    let test = empty_instance(|options| {
        options.plugins = vec![organization.build(), plugin.build()];
    })
    .await;

    let mut browser = Browser::new(&test);
    let signed_up = browser
        .sign_up("member@test.com", "Multi Role Member")
        .await;
    let user_id = signed_up.json()["user"]["id"].as_str().unwrap().to_owned();
    for (organization, role) in [("org-1", "member,admin"), ("org-2", "member")] {
        let row = record! {
            "organizationId" => organization,
            "userId" => user_id.as_str(),
            "role" => role,
        };
        test.db()
            .await
            .create(CreateArgs::new("member", row))
            .await
            .unwrap();
    }

    let check = |organization: &str| {
        let input = ApiInput::new().headers(browser.headers.clone());
        test.call("checkOrgAdmin", input.query("organizationId", organization))
    };
    let allowed = check("org-1").await.unwrap();
    assert_eq!(allowed.json(), &json!({ "role": "member,admin" }));
    assert!(VerifiedMember::current().is_none());
    for organization in ["org-2", "org-3"] {
        let error = api_error(check(organization).await);
        assert_eq!(error.status, StatusCode::FORBIDDEN);
    }
}

/// Not part of the upstream suite.
#[tokio::test]
async fn passes_the_verified_resource_on_to_the_endpoint() {
    let mut notes = TestPlugin::new("notes");
    let fields = ["userId", "text"].map(|name| (name, DBFieldAttribute::string()));
    let note = PluginTableSchema::new(fields);
    notes.schema = Some([("note".to_owned(), note)].into_iter().collect());
    let config = ResourceOwnershipConfig::new("note", "noteId", IdSource::Query);
    let read = endpoint_with(
        "/note",
        HttpMethod::Get,
        vec![session_middleware(), require_resource_ownership(config)],
        |_| async {
            let note = VerifiedResource::current().expect("it was verified");
            Ok(json!({ "text": note.0["text"].as_str() }))
        },
    );
    let notes = notes.endpoint("note", read);
    let test = empty_instance(|options| options.plugins = vec![notes.build()]).await;

    let mut browsers = Vec::new();
    for name in ["ada", "bob"] {
        let mut browser = Browser::new(&test);
        let signed_up = browser.sign_up(&format!("{name}@test.com"), name).await;
        let user_id = signed_up.json()["user"]["id"].as_str().unwrap().to_owned();
        let row = record! { "userId" => user_id, "text" => name };
        let note = test.db().await.create(CreateArgs::new("note", row)).await;
        let id = note.unwrap()["id"].as_str().unwrap().to_owned();
        browsers.push((browser, id, name));
    }
    // Requests at the same time do not see each other's resource.
    let mut own = browsers.clone();
    let [(ada, ada_note, _), (bob, bob_note, _)] = &mut own[..] else {
        unreachable!()
    };
    let (ada_path, bob_path) = (
        format!("/note?noteId={ada_note}"),
        format!("/note?noteId={bob_note}"),
    );
    let (a, b) = tokio::join!(ada.get(&ada_path), bob.get(&bob_path));
    assert_eq!(a.json()["text"], "ada");
    assert_eq!(b.json()["text"], "bob");
    assert_eq!(ada.get(&bob_path).await.status(), 403);
}
