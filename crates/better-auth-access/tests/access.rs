//! Faithful port of `packages/better-auth/src/plugins/access/access.test.ts`
//! plus multi-role and serialization tests.

use better_auth_access::{
    AccessControl, AccessError, ActionRequest, AuthorizeResult, Connector, Role, Statements,
    create_access_control, has_permission, has_permission_for_admin_role_list,
    has_permission_for_role_list, has_permission_for_role_names, has_permission_subset,
    merge_statements, parse_admin_role_list, parse_organization_role_list, parse_role_list,
    permission_request, statements,
};
use indexmap::IndexMap;
use serde_json::json;

fn fixture_ac_and_role() -> (Statements, AccessControl, Role) {
    let s = statements! {
        "project" => ["create", "update", "delete", "delete-many"],
        "ui" => ["view", "edit", "comment", "hide"],
    };
    let ac = create_access_control(s.clone());
    let role1 = ac.new_role(statements! {
        "project" => ["create", "update", "delete"],
        "ui" => ["view", "edit", "comment"],
    });
    (s, ac, role1)
}

fn fixture_loose_role() -> Role {
    let loose_statements = statements! {
        "project" => ["create", "update", "delete"],
    };
    let loose_ac = create_access_control(loose_statements.clone());
    loose_ac.new_role(loose_statements)
}

#[test]
fn should_allow_passing_defined_statements_directly_into_new_role() {
    let (s, ac, _) = fixture_ac_and_role();
    let role2 = ac.new_role(s);
    let response = role2.authorize_and(&permission_request! {
        "project" => ["create"],
    });
    assert!(response.is_success());
}

#[test]
fn should_preserve_exact_role_statement_types() {
    let (_, ac, _) = fixture_ac_and_role();
    let role2 = ac.new_role(statements! {
        "project" => ["create", "update"],
        "ui" => ["view"],
    });

    assert_eq!(role2.statements()["project"], vec!["create", "update"]);
    assert_eq!(role2.statements()["ui"], vec!["view"]);

    let failed_response = role2.authorize_and(&permission_request! {
        "project" => ["delete-many"],
    });
    assert!(!failed_response.is_success());
}

#[test]
fn should_reject_invalid_role_statements() {
    let (_, ac, _) = fixture_ac_and_role();

    // "publish" is not part of the project statement.
    let err_action = ac.try_new_role(statements! {
        "project" => ["publish"],
    });
    assert_eq!(
        err_action,
        Err(AccessError::UnknownAction {
            resource: "project".to_string(),
            action: "publish".to_string(),
        })
    );

    // "billing" is not a configured resource.
    let err_resource = ac.try_new_role(statements! {
        "billing" => ["read"],
    });
    assert_eq!(
        err_resource,
        Err(AccessError::UnknownResource("billing".to_string()))
    );
}

#[test]
fn should_accept_dynamic_role_records() {
    let (_, ac, _) = fixture_ac_and_role();
    let mut dynamic_statements: Statements = IndexMap::new();
    dynamic_statements.insert("project".to_string(), vec!["create".to_string()]);
    dynamic_statements.insert("ui".to_string(), vec!["view".to_string()]);

    let dynamic_role = ac.new_role(dynamic_statements);
    let response = dynamic_role.authorize_and(&permission_request! {
        "project" => ["create"],
    });
    assert!(response.is_success());
}

#[test]
fn should_validate_permissions() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize_and(&permission_request! {
        "project" => ["create"],
    });
    assert!(response.is_success());

    let failed_response = role1.authorize_and(&permission_request! {
        "project" => ["delete-many"],
    });
    assert!(!failed_response.is_success());
}

#[test]
fn should_validate_multiple_resource_permissions() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize_and(&permission_request! {
        "project" => ["create"],
        "ui" => ["view"],
    });
    assert!(response.is_success());

    let failed_response = role1.authorize_and(&permission_request! {
        "project" => ["delete-many"],
        "ui" => ["view"],
    });
    assert!(!failed_response.is_success());
}

#[test]
fn should_validate_multiple_resource_multiple_permissions() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize_and(&permission_request! {
        "project" => ["create", "delete"],
        "ui" => ["view", "edit"],
    });
    assert!(response.is_success());

    let failed_response = role1.authorize_and(&permission_request! {
        "project" => ["create", "delete-many"],
        "ui" => ["view", "edit"],
    });
    assert!(!failed_response.is_success());
}

#[test]
fn should_validate_using_or_connector() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize(
        &permission_request! {
            "project" => ["create", "delete-many"],
            "ui" => ["view", "edit"],
        },
        Connector::Or,
    );
    assert!(response.is_success());
}

#[test]
fn should_validate_using_or_connector_for_a_specific_resource() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize_and(&permission_request! {
        "project" => ActionRequest::or(["create", "delete-many"]),
        "ui" => ["view", "edit"],
    });
    assert!(response.is_success());

    let failed_response = role1.authorize_and(&permission_request! {
        "project" => ActionRequest::or(["create", "delete-many"]),
        "ui" => ["view", "edit", "hide"],
    });
    assert!(!failed_response.is_success());
}

#[test]
fn should_fail_when_resource_requested_with_empty_action_list_array_form() {
    let (_, _, role1) = fixture_ac_and_role();

    let response_and = role1.authorize_and(&permission_request! {
        "project" => Vec::<String>::new(),
    });
    assert!(!response_and.is_success());

    let response_or = role1.authorize(
        &permission_request! {
            "project" => Vec::<String>::new(),
        },
        Connector::Or,
    );
    assert!(!response_or.is_success());
}

#[test]
fn should_fail_when_resource_requested_with_empty_action_list_object_form() {
    let (_, _, role1) = fixture_ac_and_role();

    let response_and = role1.authorize_and(&permission_request! {
        "project" => ActionRequest::and(Vec::<String>::new()),
    });
    assert!(!response_and.is_success());

    let response_or = role1.authorize_and(&permission_request! {
        "project" => ActionRequest::or(Vec::<String>::new()),
    });
    assert!(!response_or.is_success());
}

#[test]
fn should_fail_when_every_requested_resource_is_empty_under_or_across_multiple_resources() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1.authorize(
        &permission_request! {
            "project" => Vec::<String>::new(),
            "ui" => Vec::<String>::new(),
        },
        Connector::Or,
    );
    assert!(!response.is_success());
}

#[test]
fn should_continue_evaluating_remaining_resources_under_or_when_earlier_resource_is_unknown() {
    let loose_role = fixture_loose_role();

    let response = loose_role.authorize(
        &permission_request! {
            "audit" => ["read"],
            "project" => ["create"],
        },
        Connector::Or,
    );
    assert!(response.is_success());
}

#[test]
fn should_still_fail_under_or_when_no_resource_matches_including_unknown_ones() {
    let loose_role = fixture_loose_role();

    let response = loose_role.authorize(
        &permission_request! {
            "audit" => ["read"],
            "project" => ["delete-many"],
        },
        Connector::Or,
    );
    assert!(!response.is_success());
}

#[test]
fn should_fail_under_and_when_resource_is_unknown_to_the_role() {
    let loose_role = fixture_loose_role();

    let response = loose_role.authorize_and(&permission_request! {
        "audit" => ["read"],
        "project" => ["create"],
    });
    assert!(!response.is_success());
    assert!(response.error().unwrap().contains("audit"));
}

#[test]
fn should_preserve_unauthorized_error_formats_for_unknown_and_denied_resources() {
    let loose_role = fixture_loose_role();

    let unknown_resource = loose_role.authorize_and(&permission_request! {
        "audit" => ["read"],
    });
    let denied_action = loose_role.authorize_and(&permission_request! {
        "project" => ["delete-many"],
    });

    assert_eq!(
        unknown_resource,
        AuthorizeResult::Error("You are not allowed to access resource: audit".to_string())
    );
    assert_eq!(
        denied_action,
        AuthorizeResult::Error("unauthorized to access resource \"project\"".to_string())
    );
}

#[test]
fn should_preserve_and_behavior_for_unknown_action_connectors() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1
        .try_authorize_json(
            &json!({
                "project": { "actions": ["create", "delete-many"], "connector": "XOR" }
            }),
            Connector::And,
        )
        .unwrap();

    assert!(!response.is_success());
}

#[test]
fn should_return_unauthorized_response_for_non_string_action_values() {
    let (_, _, role1) = fixture_ac_and_role();

    let response = role1
        .try_authorize_json(
            &json!({
                "project": ["create", 1]
            }),
            Connector::And,
        )
        .unwrap();

    assert_eq!(
        response,
        AuthorizeResult::Error("unauthorized to access resource \"project\"".to_string())
    );
}

#[test]
fn should_fail_on_empty_request_and_invalid_raw_action_request() {
    let (_, _, role1) = fixture_ac_and_role();

    let empty_and = role1.authorize_and(&permission_request! {});
    assert_eq!(
        empty_and,
        AuthorizeResult::Error("Not authorized".to_string())
    );

    let empty_or = role1.authorize(&permission_request! {}, Connector::Or);
    assert_eq!(
        empty_or,
        AuthorizeResult::Error("Not authorized".to_string())
    );

    let invalid = role1.try_authorize_json(&json!({ "project": "create" }), Connector::And);
    assert!(invalid.is_err());
    assert_eq!(
        invalid.unwrap_err().message,
        "Invalid access control request"
    );
}

#[test]
fn should_check_permissions_across_multiple_roles_for_admin_and_organization() {
    let (_, ac, _) = fixture_ac_and_role();
    let viewer = ac.new_role(statements! {
        "ui" => ["view"],
    });
    let editor = ac.new_role(statements! {
        "project" => ["create", "update"],
        "ui" => ["view", "edit"],
    });
    let mut registry = IndexMap::new();
    registry.insert("viewer".to_string(), viewer.clone());
    registry.insert("editor".to_string(), editor.clone());

    let req = permission_request! {
        "project" => ["create"],
    };

    // Single viewer role cannot create projects
    assert!(!has_permission(&[&viewer], &req, Connector::And).is_success());
    // Multi-role user with viewer + editor can create projects
    assert!(has_permission(&[&viewer, &editor], &req, Connector::And).is_success());
    // Comma-separated role list matching admin/organization plugins
    assert!(
        has_permission_for_role_list("viewer, editor", &registry, &req, Connector::And)
            .is_success()
    );
    assert!(
        !has_permission_for_role_list("viewer,unknown", &registry, &req, Connector::And)
            .is_success()
    );
    assert!(
        has_permission_for_role_names(&["unknown", "editor"], &registry, &req, Connector::And)
            .is_success()
    );
    assert!(
        has_permission_subset(
            &[&viewer, &editor],
            &statements! { "project" => ["update"] },
            Connector::And
        )
        .is_success()
    );

    assert_eq!(
        parse_role_list("user, admin , ,owner"),
        vec!["user", "admin", "owner"]
    );

    let merged = merge_statements(
        viewer.statements(),
        &statements! {
            "ui" => ["view", "comment"],
            "project" => ["create"],
        },
    );
    assert_eq!(merged["ui"], vec!["view", "comment"]);
    assert_eq!(merged["project"], vec!["create"]);
}

#[test]
fn should_serialize_and_deserialize_authorize_result_matching_upstream_shape() {
    assert_eq!(
        serde_json::to_value(AuthorizeResult::Success).unwrap(),
        json!({ "success": true })
    );
    assert_eq!(
        serde_json::to_value(AuthorizeResult::Error("denied".to_string())).unwrap(),
        json!({ "success": false, "error": "denied" })
    );
    assert_eq!(
        serde_json::from_value::<AuthorizeResult>(json!({ "success": true })).unwrap(),
        AuthorizeResult::Success
    );
    assert_eq!(
        serde_json::from_value::<AuthorizeResult>(json!({ "success": false, "error": "denied" }))
            .unwrap(),
        AuthorizeResult::Error("denied".to_string())
    );
}

#[test]
fn should_reject_contradictory_authorize_result_payloads() {
    // success: true with an error string is contradictory
    assert!(
        serde_json::from_value::<AuthorizeResult>(json!({
            "success": true,
            "error": "contradictory"
        }))
        .is_err()
    );

    // success: false without an error string is invalid
    assert!(serde_json::from_value::<AuthorizeResult>(json!({ "success": false })).is_err());

    // success: false with explicit null error is invalid
    assert!(
        serde_json::from_value::<AuthorizeResult>(json!({
            "success": false,
            "error": null
        }))
        .is_err()
    );
}

#[test]
fn should_distinguish_admin_and_organization_role_list_parsing() {
    // Admin plugin: plain .split(','), no trimming, preserves whitespace & empty segments
    assert_eq!(
        parse_admin_role_list("user, admin , ,owner"),
        vec!["user", " admin ", " ", "owner"]
    );
    assert_eq!(parse_admin_role_list("admin,user"), vec!["admin", "user"]);

    // Organization plugin: trims whitespace and drops empty segments
    assert_eq!(
        parse_organization_role_list("user, admin , ,owner"),
        vec!["user", "admin", "owner"]
    );

    let (_, ac, _) = fixture_ac_and_role();
    let editor = ac.new_role_unchecked(statements! {
        "project" => ["create"],
    });
    let mut registry = IndexMap::new();
    registry.insert("editor".to_string(), editor);
    let req = permission_request! { "project" => ["create"] };

    // Padded " editor" matches organization role list (trimmed) but NOT admin role list (untrimmed)
    assert!(
        has_permission_for_role_list("viewer, editor", &registry, &req, Connector::And)
            .is_success()
    );
    assert!(
        !has_permission_for_admin_role_list("viewer, editor", &registry, &req, Connector::And)
            .is_success()
    );
    assert!(
        has_permission_for_admin_role_list("viewer,editor", &registry, &req, Connector::And)
            .is_success()
    );
}
