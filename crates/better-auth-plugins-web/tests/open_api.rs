//! Integration tests for `open_api` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/open-api/open-api.test.ts`.

use std::collections::HashSet;
use std::sync::Arc;

use better_auth::test_utils::{TestConfig, get_test_instance, get_test_instance_with};
use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType};
use better_auth_core::types::{BetterAuthOptions, ModelOptions, UserOptions};
use better_auth_plugins_web::anonymous::anonymous;
use better_auth_plugins_web::device_authorization::device_authorization;
use better_auth_plugins_web::open_api::{OpenAPIOptions, ScalarTheme, open_api};
use better_auth_plugins_web::siwe::{SiwePluginOptions, siwe};
use indexmap::IndexMap;
use serde_json::{Value, json};

fn assert_no_nullable(v: &Value, path: &str) {
    match v {
        Value::Object(map) => {
            assert!(
                !map.contains_key("nullable"),
                "Found deprecated OpenAPI 3.0 'nullable' property at {path}"
            );
            for (k, child) in map {
                assert_no_nullable(child, &format!("{path}.{k}"));
            }
        }
        Value::Array(arr) => {
            for (i, child) in arr.iter().enumerate() {
                assert_no_nullable(child, &format!("{path}[{i}]"));
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn open_api_schema_models_additional_fields_and_paths() {
    let mut additional_fields = IndexMap::new();
    additional_fields.insert(
        "role".to_owned(),
        DBFieldAttribute::string()
            .required(true)
            .default_value("user"),
    );
    additional_fields.insert(
        "preferences".to_owned(),
        DBFieldAttribute::string().required(false),
    );
    additional_fields.insert(
        "tags".to_owned(),
        DBFieldAttribute::new(DBFieldType::StringArray).required(false),
    );
    additional_fields.insert(
        "scores".to_owned(),
        DBFieldAttribute::new(DBFieldType::NumberArray).required(true),
    );
    additional_fields.insert(
        "metadata".to_owned(),
        DBFieldAttribute::json().required(false),
    );
    additional_fields.insert(
        "nickname".to_owned(),
        DBFieldAttribute::string().required(true),
    );

    let test = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                model: ModelOptions {
                    additional_fields,
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![
                Arc::new(open_api(Default::default())),
                Arc::new(anonymous(Default::default())),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test.get("/open-api/generate-schema").await;
    assert_eq!(res.status(), 200);
    let raw_text = res.text();
    assert!(!raw_text.contains("[Circular ref"));
    let schema: Value = serde_json::from_str(&raw_text).expect("valid OpenAPI JSON");

    // 1. OpenAPI 3.1.x version & no deprecated `nullable`
    assert!(schema["openapi"].as_str().unwrap().starts_with("3.1."));
    assert_no_nullable(&schema["paths"]["/sign-in/social"], "/sign-in/social");

    // 2. Model `id` fields are required and readOnly; runtime defaults omitted
    let schemas = &schema["components"]["schemas"];
    assert_eq!(
        schemas["User"]["properties"]["id"],
        json!({ "type": "string", "readOnly": true })
    );
    assert!(
        schemas["User"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("id"))
    );
    assert_eq!(
        schemas["User"]["properties"]["emailVerified"],
        json!({ "type": "boolean", "default": false, "readOnly": true })
    );
    assert!(
        schemas["User"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("emailVerified"))
    );
    assert_eq!(
        schemas["Session"]["properties"]["id"],
        json!({ "type": "string", "readOnly": true })
    );
    assert!(
        schemas["User"]["properties"]["createdAt"]
            .get("default")
            .is_none()
    );
    assert!(
        schemas["User"]["properties"]["updatedAt"]
            .get("default")
            .is_none()
    );

    // 3. Additional fields in User schema (string, array, required, default)
    assert_eq!(
        schemas["User"]["properties"]["role"],
        json!({ "type": "string", "default": "user" })
    );
    assert_eq!(
        schemas["User"]["properties"]["preferences"],
        json!({ "type": "string" })
    );
    assert_eq!(
        schemas["User"]["properties"]["tags"],
        json!({ "type": "array", "items": { "type": "string" } })
    );
    assert_eq!(
        schemas["User"]["properties"]["scores"],
        json!({ "type": "array", "items": { "type": "number" } })
    );
    let user_req = schemas["User"]["required"].as_array().unwrap();
    assert!(user_req.contains(&json!("role")));
    assert!(user_req.contains(&json!("scores")));
    assert!(!user_req.contains(&json!("preferences")));
    assert!(!user_req.contains(&json!("tags")));

    // 4. Additional fields on /sign-up/email and /update-user request bodies
    let paths = &schema["paths"];
    let sign_up_schema =
        &paths["/sign-up/email"]["post"]["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        sign_up_schema["properties"]["role"],
        json!({ "type": "string", "default": "user" })
    );
    assert_eq!(sign_up_schema["properties"]["metadata"], json!({}));
    assert_eq!(
        sign_up_schema["properties"]["nickname"],
        json!({ "type": "string" })
    );
    let su_req = sign_up_schema["required"].as_array().unwrap();
    // `role` has a default so not required on sign-up, `nickname` has no default so required
    assert!(!su_req.contains(&json!("role")));
    assert!(!su_req.contains(&json!("preferences")));
    assert!(su_req.contains(&json!("nickname")));

    let update_schema =
        &paths["/update-user"]["post"]["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(update_schema["properties"]["metadata"], json!({}));
    assert_eq!(
        update_schema["properties"]["role"],
        json!({ "type": "string", "default": "user" })
    );

    // 5. Nested `idToken` object schema on /sign-in/social (non-nullable optional fields)
    let social_body =
        &paths["/sign-in/social"]["post"]["requestBody"]["content"]["application/json"]["schema"];
    let id_token = &social_body["properties"]["idToken"];
    assert_eq!(id_token["type"], "object");
    assert_eq!(id_token["properties"]["token"]["type"], "string");
    assert_eq!(id_token["properties"]["accessToken"]["type"], "string");
    assert_eq!(id_token["properties"]["refreshToken"]["type"], "string");
    assert!(
        id_token["required"]
            .as_array()
            .unwrap()
            .contains(&json!("token"))
    );
    assert!(
        id_token["properties"]["accessToken"]
            .get("nullable")
            .is_none()
    );
    assert!(id_token.get("anyOf").is_none());

    // /sign-in/social 200 response requires only ["redirect"]
    let social_resp = &paths["/sign-in/social"]["post"]["responses"]["200"]["content"]["application/json"]
        ["schema"];
    assert_eq!(social_resp["required"], json!(["redirect"]));
    assert_eq!(social_resp["properties"]["redirect"]["type"], "boolean");
    assert!(social_resp["properties"]["redirect"].get("enum").is_none());
    assert!(social_resp["properties"]["token"].is_object());
    assert!(social_resp["properties"]["user"].is_object());
    assert!(social_resp["properties"]["url"].is_object());

    // 6. OpenAPI 3.1 nullable format on /get-session response
    let get_sess_schema =
        &paths["/get-session"]["post"]["responses"]["200"]["content"]["application/json"]["schema"];
    let types = get_sess_schema["type"].as_array().unwrap();
    assert!(types.contains(&json!("object")));
    assert!(types.contains(&json!("null")));
    assert!(get_sess_schema.get("nullable").is_none());

    // 7. Unique operationIds across all methods including multi-method /get-session
    let mut seen_ids = HashSet::new();
    for (_path, item) in paths.as_object().unwrap() {
        for method in ["get", "post", "put", "patch", "delete"] {
            if let Some(id) = item
                .get(method)
                .and_then(|op| op.get("operationId"))
                .and_then(Value::as_str)
            {
                assert!(
                    seen_ids.insert(id.to_owned()),
                    "Duplicate operationId: {id}"
                );
            }
        }
    }
    assert_eq!(paths["/get-session"]["get"]["operationId"], "getSession");
    assert_eq!(
        paths["/get-session"]["post"]["operationId"],
        "getSessionPost"
    );

    // 8. Inferred path parameters for /callback/{id}
    let expected_param = json!({
        "name": "id",
        "in": "path",
        "required": true,
        "schema": { "type": "string" }
    });
    assert!(
        paths["/callback/{id}"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .contains(&expected_param)
    );
    assert!(
        paths["/callback/{id}"]["post"]["parameters"]
            .as_array()
            .unwrap()
            .contains(&expected_param)
    );

    // 9. Media type object field hygiene across all paths (including anonymous plugin routes)
    let allowed_media_fields: HashSet<&str> = ["schema", "example", "examples", "encoding"]
        .into_iter()
        .collect();
    for (p, item) in paths.as_object().unwrap() {
        for method in ["get", "post", "put", "patch", "delete"] {
            let Some(op) = item.get(method) else { continue };
            if let Some(content) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(Value::as_object)
            {
                for (mt, media) in content {
                    for field in media.as_object().unwrap().keys() {
                        assert!(
                            allowed_media_fields.contains(field.as_str())
                                || field.starts_with("x-"),
                            "Unexpected field {field} in {method} {p} requestBody {mt}"
                        );
                    }
                }
            }
            if let Some(resps) = op.get("responses").and_then(Value::as_object) {
                for (status, resp) in resps {
                    if let Some(content) = resp.get("content").and_then(Value::as_object) {
                        for (mt, media) in content {
                            for field in media.as_object().unwrap().keys() {
                                assert!(
                                    allowed_media_fields.contains(field.as_str())
                                        || field.starts_with("x-"),
                                    "Unexpected field {field} in {method} {p} response {status} {mt}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        paths["/delete-anonymous-user"]["post"]["responses"]["400"]["content"]["application/json"]
            ["schema"]["required"],
        json!(["message"])
    );
}

#[tokio::test]
async fn open_api_scalar_reference_page_theme_custom_path_nonce_and_disable() {
    // 1. Default /reference serves Scalar HTML
    let t_default = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(open_api(Default::default()))],
        ..Default::default()
    })
    .await;
    let html_res = t_default.get("/reference").await;
    assert_eq!(html_res.status(), 200);
    assert!(
        html_res
            .header("content-type")
            .unwrap()
            .contains("text/html")
    );
    let html = html_res.text();
    assert!(html.contains("@scalar/api-reference"));
    assert!(html.contains("id=\"api-reference\""));
    assert!(html.contains("\"openapi\":\"3.1.1\""));

    // 2. Custom path, theme, and CSP nonce
    let t_custom = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(open_api(OpenAPIOptions {
            path: Some("/docs".to_owned()),
            theme: Some(ScalarTheme::Purple),
            nonce: Some("csp-nonce-xyz".to_owned()),
            disable_default_reference: false,
        }))],
        ..Default::default()
    })
    .await;
    let custom_res = t_custom.get("/docs").await;
    assert_eq!(custom_res.status(), 200);
    let custom_html = custom_res.text();
    assert!(custom_html.contains("purple"));
    assert!(custom_html.contains("nonce=\"csp-nonce-xyz\""));

    // 3. disableDefaultReference: true returns 404
    let t_disabled = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(open_api(OpenAPIOptions {
            disable_default_reference: true,
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(t_disabled.get("/reference").await.status(), 404);
}

fn assert_no_invalid_json_type(v: &Value, path: &str) {
    match v {
        Value::Object(map) => {
            if let Some(t) = map.get("type").and_then(Value::as_str) {
                assert_ne!(
                    t, "json",
                    "Found invalid OpenAPI 3.1 '\"type\": \"json\"' at {path}"
                );
            }
            for (k, child) in map {
                assert_no_invalid_json_type(child, &format!("{path}.{k}"));
            }
        }
        Value::Array(arr) => {
            for (i, child) in arr.iter().enumerate() {
                assert_no_invalid_json_type(child, &format!("{path}[{i}]"));
            }
        }
        _ => {}
    }
}

/// Regression test for J1: Safe Scalar HTML interpolation rejects hostile CSP nonces
/// and HTML-escapes embedded OpenAPI JSON inside `<script>` so `</script>` cannot break out.
#[tokio::test]
async fn open_api_scalar_html_escapes_hostile_nonce_and_script_breakout() {
    let mut additional_fields = IndexMap::new();
    additional_fields.insert(
        "evil</script><script>alert(1)</script>".to_owned(),
        DBFieldAttribute::string().required(false),
    );

    let test = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                model: ModelOptions {
                    additional_fields,
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![Arc::new(open_api(OpenAPIOptions {
                nonce: Some("\" onload=\"alert(1)".to_owned()),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test.get("/reference").await;
    assert_eq!(res.status(), 200);
    let html = res.text();
    assert!(
        !html.contains("onload=\"alert(1)"),
        "hostile CSP nonce must not inject HTML attributes"
    );
    assert!(
        !html.contains("</script><script>alert(1)</script>"),
        "embedded JSON must escape `</script>` to prevent script-tag breakout"
    );
    assert!(
        html.contains("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"),
        "JSON script payload must contain escaped unicode sequences"
    );
}

/// Regression test for J2: Valid OpenAPI 3.1 schema (no `"type": "json"`) with complete
/// requestBody, query parameters, and response schemas on core endpoints, `/siwe/verify`,
/// and `/device/token`.
#[tokio::test]
async fn open_api_3_1_completeness_no_json_type_and_plugin_contracts() {
    let mut additional_fields = IndexMap::new();
    additional_fields.insert("meta".to_owned(), DBFieldAttribute::json().required(false));

    let test = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                model: ModelOptions {
                    additional_fields,
                    ..Default::default()
                },
                ..Default::default()
            },
            plugins: vec![
                Arc::new(open_api(Default::default())),
                Arc::new(siwe(SiwePluginOptions::new("example.com"))),
                Arc::new(device_authorization(Default::default())),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let schema = test.get("/open-api/generate-schema").await.json();
    assert_no_invalid_json_type(&schema, "$");
    assert_eq!(
        schema["components"]["schemas"]["User"]["properties"]["meta"],
        json!({})
    );

    let paths = &schema["paths"];

    // `/siwe/verify` has complete requestBody and 200 response contract
    let siwe_verify = &paths["/siwe/verify"]["post"];
    let siwe_req = &siwe_verify["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(siwe_req["required"], json!(["message", "signature"]));
    assert_eq!(siwe_req["properties"]["message"]["type"], "string");
    assert_eq!(siwe_req["properties"]["signature"]["type"], "string");
    let siwe_resp = &siwe_verify["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(siwe_resp["required"], json!(["token", "success", "user"]));

    // `/device/token` has complete requestBody and 200 response contract
    let dev_tok = &paths["/device/token"]["post"];
    let dev_req = &dev_tok["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        dev_req["required"],
        json!(["grant_type", "device_code", "client_id"])
    );
    let dev_resp = &dev_tok["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        dev_resp["required"],
        json!(["access_token", "token_type", "expires_in"])
    );

    // Core endpoints have query parameters, requestBody, and response contracts
    let verify_email_params = paths["/verify-email"]["get"]["parameters"]
        .as_array()
        .unwrap();
    assert!(
        verify_email_params
            .iter()
            .any(|p| p["in"] == "query" && p["name"] == "token")
    );
    assert!(
        paths["/change-password"]["post"]["requestBody"]["content"]["application/json"]["schema"]
            ["required"]
            .as_array()
            .unwrap()
            .contains(&json!("newPassword"))
    );
    assert_eq!(
        paths["/sign-in/email"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
            ["required"],
        json!(["user"])
    );
}
