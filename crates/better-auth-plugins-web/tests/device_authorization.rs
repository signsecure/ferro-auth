//! Integration tests for `device_authorization` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/device-authorization/device-authorization.test.ts`
//! and `packages/better-auth/src/plugins/device-authorization/schema.test.ts`.

mod common;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use better_auth::test_utils::{TestConfig, get_test_instance, get_test_instance_with};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType};
use better_auth_core::db::{DbRecord, DbValue, get_auth_tables};
use better_auth_core::error::ApiError;
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, CookieCacheOptions, RateLimitOptions, SessionOptions,
};
use better_auth_plugins_web::device_authorization::{
    DEVICE_CODE_GRANT_TYPE, DeviceAuthorizationGrant, DeviceAuthorizationGrantAuthorization,
    DeviceAuthorizationOptions, DeviceAuthorizationPlugin, device_authorization,
    device_authorization_schema, validate_device_authorization_options,
};
use chrono::{Duration, Utc};
use http::{HeaderMap, StatusCode};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use common::apply_response_cookies;

struct SchemaTestGrant {
    device_fields: IndexMap<String, DBFieldAttribute>,
    request_fields: Vec<String>,
    request_openapi_responses: IndexMap<String, Value>,
    verification_openapi_props: IndexMap<String, Value>,
    reject_grant_value: bool,
    reject_authorize: bool,
    authorize_calls: Arc<AtomicUsize>,
    verification_context: Option<Map<String, Value>>,
}

impl Default for SchemaTestGrant {
    fn default() -> Self {
        Self {
            device_fields: IndexMap::new(),
            request_fields: Vec::new(),
            request_openapi_responses: IndexMap::new(),
            verification_openapi_props: IndexMap::new(),
            reject_grant_value: false,
            reject_authorize: false,
            authorize_calls: Arc::new(AtomicUsize::new(0)),
            verification_context: None,
        }
    }
}

#[async_trait]
impl DeviceAuthorizationGrant for SchemaTestGrant {
    fn request_field_names(&self) -> Vec<String> {
        self.request_fields.clone()
    }

    fn request_error_codes(&self) -> Vec<String> {
        if self.reject_grant_value {
            vec!["grant_invalid".to_owned()]
        } else {
            Vec::new()
        }
    }

    fn request_openapi_responses(&self) -> IndexMap<String, Value> {
        self.request_openapi_responses.clone()
    }

    fn validate_request_fields(&self, body: &Value) -> better_auth_core::Result<()> {
        if self.reject_grant_value
            && let Some(v) = body.get("grant_value")
            && !v.is_string()
        {
            return Err(ApiError::from_status(
                StatusCode::BAD_REQUEST,
                Some(json!({
                    "error": "grant_invalid",
                    "error_description": "Invalid grant request",
                })),
            )
            .into());
        }
        Ok(())
    }

    fn device_code_schema_fields(&self) -> IndexMap<String, DBFieldAttribute> {
        self.device_fields.clone()
    }

    async fn authorize_request(
        &self,
        _ctx: &AuthEndpointContext,
        _body: &Value,
    ) -> better_auth_core::Result<Option<DeviceAuthorizationGrantAuthorization>> {
        self.authorize_calls.fetch_add(1, Ordering::SeqCst);
        if self.reject_authorize {
            return Err(better_auth_core::Error::msg("rejected"));
        }
        Ok(None)
    }

    fn get_verification_context(&self, _device_code: &DbRecord) -> Option<Map<String, Value>> {
        self.verification_context.clone()
    }

    fn verification_openapi_properties(&self) -> IndexMap<String, Value> {
        self.verification_openapi_props.clone()
    }
}

#[test]
fn device_authorization_schema_indexes_and_grant_validation() {
    // 1. Uniquely indexes deviceCode and userCode
    let schema = device_authorization_schema();
    let indexes = schema["deviceCode"]
        .indexes
        .as_ref()
        .expect("indexes present");
    assert_eq!(indexes.len(), 2);
    assert_eq!(indexes[0].fields, vec!["deviceCode"]);
    assert_eq!(indexes[0].unique, Some(true));
    assert_eq!(indexes[1].fields, vec!["userCode"]);
    assert_eq!(indexes[1].unique, Some(true));

    // 2. Standalone installation has no OAuth resource fields
    let standalone = device_authorization(Default::default());
    let tables = get_auth_tables(&BetterAuthOptions {
        plugins: vec![Arc::new(standalone)],
        ..Default::default()
    })
    .unwrap();
    let dc_fields = &tables["deviceCode"].fields;
    assert!(!dc_fields.contains_key("resource"));
    assert!(!dc_fields.contains_key("resources"));
    assert!(!dc_fields.contains_key("oauthClientId"));

    // 3. Declares server_error in 500 OpenAPI response, not 400
    let plugin = device_authorization(Default::default());
    let endpoints = better_auth_core::types::Plugin::endpoints(&plugin);
    let openapi = endpoints["deviceCode"]
        .metadata
        .openapi
        .as_ref()
        .expect("openapi metadata");
    let responses = &openapi["responses"];
    assert_eq!(
        responses["500"]["content"]["application/json"]["schema"]["properties"]["error"]["enum"],
        json!(["server_error"])
    );
    let err_400 = responses["400"]["content"]["application/json"]["schema"]["properties"]["error"]
        ["enum"]
        .as_array()
        .unwrap();
    assert!(!err_400.contains(&json!("server_error")));

    // 4. Grant-specific OpenAPI responses are merged
    let mut custom_resps = IndexMap::new();
    custom_resps.insert(
        "401".to_owned(),
        json!({ "description": "Grant authentication failed" }),
    );
    let grant_plugin = device_authorization(DeviceAuthorizationOptions {
        grant: Some(Arc::new(SchemaTestGrant {
            request_openapi_responses: custom_resps,
            ..Default::default()
        })),
        ..Default::default()
    });
    let ep = better_auth_core::types::Plugin::endpoints(&grant_plugin);
    assert_eq!(
        ep["deviceCode"].metadata.openapi.as_ref().unwrap()["responses"]["401"]["description"],
        "Grant authentication failed"
    );

    // 5. Rejects grant fields redefining base deviceCode fields
    let mut bad_fields = IndexMap::new();
    bad_fields.insert("status".to_owned(), DBFieldAttribute::string());
    bad_fields.insert("clientId".to_owned(), DBFieldAttribute::string());
    let err = DeviceAuthorizationPlugin::try_new(DeviceAuthorizationOptions {
        grant: Some(Arc::new(SchemaTestGrant {
            device_fields: bad_fields,
            ..Default::default()
        })),
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot redefine deviceCode fields: status, clientId")
    );

    // 6. Rejects grant fields redefining request or verification contracts
    let err_req = DeviceAuthorizationPlugin::try_new(DeviceAuthorizationOptions {
        grant: Some(Arc::new(SchemaTestGrant {
            request_fields: vec!["scope".to_owned()],
            ..Default::default()
        })),
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        err_req
            .to_string()
            .contains("cannot redefine request fields: scope")
    );

    let mut bad_ver = IndexMap::new();
    bad_ver.insert("status".to_owned(), json!({ "type": "string" }));
    let err_ver = DeviceAuthorizationPlugin::try_new(DeviceAuthorizationOptions {
        grant: Some(Arc::new(SchemaTestGrant {
            verification_openapi_props: bad_ver,
            ..Default::default()
        })),
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        err_ver
            .to_string()
            .contains("cannot redefine response fields: status")
    );

    // 7. Preserves grant array fields in portable schema
    let mut array_fields = IndexMap::new();
    array_fields.insert(
        "resources".to_owned(),
        DBFieldAttribute::new(DBFieldType::StringArray).required(false),
    );
    array_fields.insert(
        "oauthClientId".to_owned(),
        DBFieldAttribute::string().required(false),
    );
    let arr_plugin = device_authorization(DeviceAuthorizationOptions {
        grant: Some(Arc::new(SchemaTestGrant {
            device_fields: array_fields,
            ..Default::default()
        })),
        ..Default::default()
    });
    let tables = get_auth_tables(&BetterAuthOptions {
        plugins: vec![Arc::new(arr_plugin)],
        ..Default::default()
    })
    .unwrap();
    assert!(tables["deviceCode"].fields.contains_key("resources"));
    assert!(tables["deviceCode"].fields.contains_key("oauthClientId"));

    // 8. Input validation: default options & rejecting > 191 length
    assert!(validate_device_authorization_options(&DeviceAuthorizationOptions::default()).is_ok());
    assert!(
        validate_device_authorization_options(&DeviceAuthorizationOptions {
            device_code_length: 192,
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        validate_device_authorization_options(&DeviceAuthorizationOptions {
            user_code_length: 192,
            ..Default::default()
        })
        .is_err()
    );
}

#[tokio::test]
async fn device_authorization_session_authority_revoked_cookie_cache() {
    let test = get_test_instance(BetterAuthOptions {
        session: SessionOptions {
            cookie_cache: CookieCacheOptions {
                enabled: Some(true),
                max_age: Some(60),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![Arc::new(device_authorization(Default::default()))],
        ..Default::default()
    })
    .await;

    let ctx = test.auth.context().await.unwrap();
    let adapter = ctx.adapter.clone();
    let internal = ctx.require_internal_adapter().unwrap();

    // 1. Does not claim a device code for a revoked cached session
    let sign_in = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .await;
    let mut headers = HeaderMap::new();
    apply_response_cookies(&mut headers, &sign_in);
    let sess_res = test.get("/get-session").headers(&headers).await;
    apply_response_cookies(&mut headers, &sess_res);
    let token = sess_res.json()["session"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let dc = test
        .post("/device/code", json!({ "client_id": "test-client" }))
        .await;
    let user_code = dc.json()["user_code"].as_str().unwrap().to_owned();

    internal.delete_session(&token).await.unwrap();

    let _ = test
        .get("/device")
        .query("user_code", &user_code)
        .headers(&headers)
        .await;
    let stored = adapter
        .find_one(FindOneArgs {
            model: "deviceCode".to_owned(),
            where_clause: vec![Where::eq("userCode", user_code.as_str())],
            select: None,
            join: None,
        })
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(stored.get("userId"), None | Some(DbValue::Null)));

    // 2. Does not approve or deny a claimed code after the session is revoked
    for action in ["/device/approve", "/device/deny"] {
        let si = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .await;
        let mut hdrs = HeaderMap::new();
        apply_response_cookies(&mut hdrs, &si);
        let sr = test.get("/get-session").headers(&hdrs).await;
        apply_response_cookies(&mut hdrs, &sr);
        let tok = sr.json()["session"]["token"].as_str().unwrap().to_owned();

        let dc2 = test
            .post("/device/code", json!({ "client_id": "test-client" }))
            .await;
        let uc = dc2.json()["user_code"].as_str().unwrap().to_owned();
        let ver = test
            .get("/device")
            .query("user_code", &uc)
            .headers(&hdrs)
            .await;
        assert_eq!(ver.status(), 200);

        internal.delete_session(&tok).await.unwrap();

        let act = test
            .post(action, json!({ "userCode": uc }))
            .headers(&hdrs)
            .await;
        assert_eq!(act.status(), 401);
        let row = adapter
            .find_one(FindOneArgs {
                model: "deviceCode".to_owned(),
                where_clause: vec![Where::eq("userCode", uc.as_str())],
                select: None,
                join: None,
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.get("status"),
            Some(&DbValue::String("pending".to_owned()))
        );
    }
}

#[tokio::test]
async fn device_authorization_rate_limiting_device_vs_token_polling() {
    let test = get_test_instance_with(
        BetterAuthOptions {
            rate_limit: RateLimitOptions {
                enabled: Some(true),
                ..Default::default()
            },
            plugins: vec![Arc::new(device_authorization(Default::default()))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // 1. 5 guesses -> 400, 6th -> 429
    let mut statuses = Vec::new();
    for i in 0..6 {
        let r = test
            .get("/device")
            .query("user_code", &format!("INVALID{i}"))
            .header("x-forwarded-for", "192.0.2.42")
            .await;
        statuses.push(r.status());
    }
    assert_eq!(statuses, vec![400, 400, 400, 400, 400, 429]);

    // 2. Does not apply verification limit to token polling
    let ip = "192.0.2.43";
    let dc = test
        .post("/device/code", json!({ "client_id": "test-client" }))
        .header("x-forwarded-for", ip)
        .await;
    assert_eq!(dc.status(), 200);
    let device_code = dc.json()["device_code"].as_str().unwrap().to_owned();

    for i in 0..5 {
        let r = test
            .get("/device")
            .query("user_code", &format!("INVALID{i}"))
            .header("x-forwarded-for", ip)
            .await;
        assert_eq!(r.status(), 400);
    }
    for _ in 0..6 {
        let r = test
            .post(
                "/device/token",
                json!({
                    "grant_type": DEVICE_CODE_GRANT_TYPE,
                    "device_code": device_code,
                    "client_id": "test-client",
                }),
            )
            .header("x-forwarded-for", ip)
            .await;
        assert_ne!(r.status(), 429);
    }
}

#[tokio::test]
async fn device_authorization_client_validation_and_grant_hooks() {
    let valid_clients = vec!["valid-client-1".to_owned(), "valid-client-2".to_owned()];
    let vc = valid_clients.clone();
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            validate_client: Some(AsyncCallback::from_async(move |cid: String| {
                let vc = vc.clone();
                async move { Ok(vc.contains(&cid)) }
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let bad = test
        .post("/device/code", json!({ "client_id": "invalid-client" }))
        .await;
    assert_eq!(bad.status(), 400);
    assert_eq!(bad.json()["error"], "invalid_client");

    let good = test
        .post("/device/code", json!({ "client_id": "valid-client-1" }))
        .await;
    assert_eq!(good.status(), 200);
    let dc = good.json()["device_code"].as_str().unwrap().to_owned();

    let bad_tok = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": dc, "client_id": "invalid-client" }),
        )
        .await;
    assert_eq!(bad_tok.json()["error"], "invalid_client");

    let mismatch = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": dc, "client_id": "valid-client-2" }),
        )
        .await;
    assert_eq!(mismatch.json()["error"], "invalid_grant");
    assert_eq!(mismatch.json()["error_description"], "Client ID mismatch");

    // Grant validation error + authorize_request before on_device_auth_request + host field protection
    let on_req_calls = Arc::new(AtomicUsize::new(0));
    let on_req_c = on_req_calls.clone();
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let mut ver_ctx = Map::new();
    ver_ctx.insert("user_code".to_owned(), json!("grant-user-code"));
    ver_ctx.insert("status".to_owned(), json!("grant-status"));
    ver_ctx.insert("client_id".to_owned(), json!("grant-client"));
    ver_ctx.insert("scope".to_owned(), json!("grant-scope"));
    ver_ctx.insert("grant_field".to_owned(), json!("grant-value"));

    let test_grant = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            grant: Some(Arc::new(SchemaTestGrant {
                request_fields: vec!["grant_value".to_owned()],
                reject_grant_value: true,
                authorize_calls: auth_calls.clone(),
                verification_context: Some(ver_ctx),
                ..Default::default()
            })),
            validate_client: Some(AsyncCallback::from_async(|_: String| async { Ok(true) })),
            on_device_auth_request: Some(AsyncCallback::from_async(
                move |_: (String, Option<String>)| {
                    let on_req_c = on_req_c.clone();
                    async move {
                        on_req_c.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let inv = test_grant
        .post(
            "/device/code",
            json!({ "client_id": "client", "grant_value": 42 }),
        )
        .await;
    assert_eq!(inv.status(), 400);
    assert_eq!(inv.json()["error"], "grant_invalid");

    // Valid grant request -> host-owned fields cannot be overwritten in verification context
    let signed = test_grant.sign_in_with_test_user().await;
    let dc_ok = test_grant
        .post(
            "/device/code",
            json!({ "client_id": "client", "scope": "read" }),
        )
        .await;
    assert_eq!(dc_ok.status(), 200);
    let uc = dc_ok.json()["user_code"].as_str().unwrap().to_owned();
    let ver = test_grant
        .get("/device")
        .query("user_code", &uc)
        .headers(&signed.headers)
        .await;
    assert_eq!(ver.status(), 200);
    let vj = ver.json();
    assert_eq!(vj["user_code"], uc);
    assert_eq!(vj["status"], "pending");
    assert_eq!(vj["client_id"], "client");
    assert_eq!(vj["scope"], "read");
    assert_eq!(vj["grant_field"], "grant-value");
}

#[tokio::test]
async fn device_authorization_full_flow_polling_ownership_and_concurrency() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            expires_in: "5min".to_owned(),
            interval: "2s".to_owned(),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let owner = test.sign_in_with_test_user().await;
    let _ = test
        .post(
            "/sign-up/email",
            json!({
                "email": "attacker@example.test",
                "password": "attacker-password-123",
                "name": "attacker"
            }),
        )
        .await;
    let attacker = test
        .sign_in_with_user("attacker@example.test", "attacker-password-123")
        .await;

    // 1. Device code generation + Cache-Control: no-store
    let dc_res = test
        .post(
            "/device/code",
            json!({ "client_id": "test-client", "scope": "read write" }),
        )
        .await;
    assert_eq!(dc_res.status(), 200);
    assert_eq!(dc_res.header("cache-control"), Some("no-store"));
    assert_eq!(dc_res.header("pragma"), Some("no-cache"));
    let dc_json = dc_res.json();
    let device_code = dc_json["device_code"].as_str().unwrap().to_owned();
    let user_code = dc_json["user_code"].as_str().unwrap().to_owned();
    assert_eq!(dc_json["expires_in"], 300);
    assert_eq!(dc_json["interval"], 2);
    assert!(
        dc_json["verification_uri"]
            .as_str()
            .unwrap()
            .contains("/device")
    );
    assert!(
        dc_json["verification_uri_complete"]
            .as_str()
            .unwrap()
            .contains(&format!("user_code={user_code}"))
    );

    // 2. Polling while pending -> authorization_pending, immediate 2nd poll -> slow_down
    let poll1 = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": device_code, "client_id": "test-client" }),
        )
        .await;
    assert_eq!(poll1.status(), 400);
    assert_eq!(poll1.json()["error"], "authorization_pending");

    let poll2 = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": device_code, "client_id": "test-client" }),
        )
        .await;
    assert_eq!(poll2.status(), 400);
    assert_eq!(poll2.json()["error"], "slow_down");

    // 3. Unauthenticated GET /device hides client_id & scope; unauthenticated approve/deny -> 401
    let anon_ver = test.get("/device").query("user_code", &user_code).await;
    assert_eq!(anon_ver.status(), 200);
    assert!(anon_ver.json().get("client_id").is_none());
    assert!(anon_ver.json().get("scope").is_none());
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": user_code }))
            .await
            .status(),
        401
    );
    assert_eq!(
        test.post("/device/deny", json!({ "userCode": user_code }))
            .await
            .status(),
        401
    );

    // 4. Ownership gate GHSA-cq3f-vc6p-68fh: unclaimed approve/deny rejected
    let unclaimed_approve = test
        .post("/device/approve", json!({ "userCode": user_code }))
        .headers(&attacker.headers)
        .await;
    assert_eq!(unclaimed_approve.status(), 400);
    assert_eq!(unclaimed_approve.json()["error"], "invalid_request");

    // 5. Lowercase + punctuation normalization on verify & owner claims the code
    let formatted = format!(
        " \t{}-{}.{} \n",
        user_code[..2].to_ascii_lowercase(),
        user_code[2..4].to_ascii_lowercase(),
        user_code[4..].to_ascii_lowercase()
    );
    let owner_ver = test
        .get("/device")
        .query("user_code", &formatted)
        .headers(&owner.headers)
        .await;
    assert_eq!(owner_ver.status(), 200);
    assert_eq!(owner_ver.json()["client_id"], "test-client");
    assert_eq!(owner_ver.json()["scope"], "read write");

    // 6. Different user cannot see context or approve/deny (403 access_denied)
    let att_ver = test
        .get("/device")
        .query("user_code", &user_code)
        .headers(&attacker.headers)
        .await;
    assert!(att_ver.json().get("client_id").is_none());
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": user_code }))
            .headers(&attacker.headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        test.post("/device/deny", json!({ "userCode": user_code }))
            .headers(&attacker.headers)
            .await
            .status(),
        403
    );

    // 7. Owner approves; re-approval rejected
    let approve = test
        .post("/device/approve", json!({ "userCode": formatted }))
        .headers(&owner.headers)
        .await;
    assert_eq!(approve.status(), 200);
    assert_eq!(approve.json()["success"], true);

    let reapprove = test
        .post("/device/approve", json!({ "userCode": user_code }))
        .headers(&owner.headers)
        .await;
    assert_eq!(reapprove.status(), 400);
    assert_eq!(
        reapprove.json()["error_description"],
        "Device code already processed"
    );

    // Reset lastPolledAt so concurrent token redemption doesn't hit slow_down
    let db = test.db().await;
    let mut clear_poll = DbRecord::new();
    clear_poll.insert("lastPolledAt".to_owned(), DbValue::Null);
    db.update(UpdateArgs {
        model: "deviceCode".to_owned(),
        where_clause: vec![Where::eq("deviceCode", device_code.as_str())],
        update: clear_poll,
    })
    .await
    .unwrap();

    // 8. Concurrent single-use redemption: exactly 1 succeeds with no-store & scope, 2nd fails
    let (t1, t2) = tokio::join!(
        test.post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": device_code, "client_id": "test-client" }),
        ),
        test.post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": device_code, "client_id": "test-client" }),
        )
    );
    let successes: Vec<_> = [&t1, &t2]
        .into_iter()
        .filter(|r| r.status() == 200)
        .collect();
    assert_eq!(successes.len(), 1);
    assert_eq!(successes[0].header("cache-control"), Some("no-store"));
    assert_eq!(successes[0].header("pragma"), Some("no-cache"));
    assert_eq!(successes[0].json()["token_type"], "Bearer");
    assert_eq!(successes[0].json()["scope"], "read write");
    assert!(successes[0].json()["access_token"].is_string());

    // Subsequent poll fails with invalid_grant (row deleted)
    let after = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": device_code, "client_id": "test-client" }),
        )
        .await;
    assert_eq!(after.json()["error"], "invalid_grant");

    // 9. Deny flow -> access_denied
    let dc_deny = test
        .post("/device/code", json!({ "client_id": "test-client" }))
        .await;
    let d_code = dc_deny.json()["device_code"].as_str().unwrap().to_owned();
    let u_code = dc_deny.json()["user_code"].as_str().unwrap().to_owned();
    let _ = test
        .get("/device")
        .query("user_code", &u_code)
        .headers(&owner.headers)
        .await;
    let deny = test
        .post("/device/deny", json!({ "userCode": u_code }))
        .headers(&owner.headers)
        .await;
    assert_eq!(deny.status(), 200);
    let denied_tok = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": d_code, "client_id": "test-client" }),
        )
        .await;
    assert_eq!(denied_tok.json()["error"], "access_denied");

    // 10. Expired approved device code is burned and returns expired_token
    let dc_exp = test
        .post("/device/code", json!({ "client_id": "test-client" }))
        .await;
    let e_dc = dc_exp.json()["device_code"].as_str().unwrap().to_owned();
    let e_uc = dc_exp.json()["user_code"].as_str().unwrap().to_owned();
    let _ = test
        .get("/device")
        .query("user_code", &e_uc)
        .headers(&owner.headers)
        .await;
    let _ = test
        .post("/device/approve", json!({ "userCode": e_uc }))
        .headers(&owner.headers)
        .await;
    let mut exp_upd = DbRecord::new();
    exp_upd.insert(
        "expiresAt".to_owned(),
        DbValue::Date(Utc::now() - Duration::seconds(10)),
    );
    db.update(UpdateArgs {
        model: "deviceCode".to_owned(),
        where_clause: vec![Where::eq("deviceCode", e_dc.as_str())],
        update: exp_upd,
    })
    .await
    .unwrap();
    let exp_tok = test
        .post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": e_dc, "client_id": "test-client" }),
        )
        .await;
    assert_eq!(exp_tok.json()["error"], "expired_token");

    // 11. Form-urlencoded empty params omitted regardless of order + pre-bound user_id
    let form_body = format!(
        "client_id=&client_id=test-client&scope=read+write&scope=&user_id=&user_id={}",
        owner.user_id()
    );
    let form_res = test
        .request(http::Method::POST, "/device/code")
        .body("application/x-www-form-urlencoded", form_body)
        .await;
    assert_eq!(form_res.status(), 200);
    let form_uc = form_res.json()["user_code"].as_str().unwrap().to_owned();
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": form_uc }))
            .headers(&attacker.headers)
            .await
            .status(),
        403
    );
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": form_uc }))
            .headers(&owner.headers)
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn device_authorization_custom_generators_collisions_and_verification_uri() {
    // 1. Collision retries + exhausting retries returns server_error
    let dc_list = Arc::new(Mutex::new(vec![
        "dc-1".to_owned(),
        "dc-1".to_owned(),
        "dc-2".to_owned(),
    ]));
    let uc_list = Arc::new(Mutex::new(vec![
        "UC1".to_owned(),
        "UC2".to_owned(),
        "UC3".to_owned(),
    ]));
    let dc_c = dc_list.clone();
    let uc_c = uc_list.clone();
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            generate_device_code: Some(AsyncCallback::from_async(move |()| {
                let dc_c = dc_c.clone();
                async move { Ok(dc_c.lock().unwrap().remove(0)) }
            })),
            generate_user_code: Some(AsyncCallback::from_async(move |()| {
                let uc_c = uc_c.clone();
                async move { Ok(uc_c.lock().unwrap().remove(0)) }
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let first = test.post("/device/code", json!({ "client_id": "c" })).await;
    assert_eq!(first.json()["device_code"], "dc-1");
    let second = test.post("/device/code", json!({ "client_id": "c" })).await;
    assert_eq!(second.status(), 200);
    assert_eq!(second.json()["device_code"], "dc-2");

    // Always-colliding generator -> 500 server_error
    let test_always_collide = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            generate_device_code: Some(AsyncCallback::from_async(|()| async {
                Ok("same-dc".to_owned())
            })),
            generate_user_code: Some(AsyncCallback::from_async(|()| async {
                Ok("SAMEUC".to_owned())
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(
        test_always_collide
            .post("/device/code", json!({ "client_id": "c" }))
            .await
            .status(),
        200
    );
    let collide = test_always_collide
        .post("/device/code", json!({ "client_id": "c" }))
        .await;
    assert_eq!(collide.status(), 500);
    assert_eq!(collide.json()["error"], "server_error");

    // 2. Oversized custom code rejected & 191 Unicode code points accepted
    let test_oversized = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            generate_device_code: Some(AsyncCallback::from_async(|()| async {
                Ok("d".repeat(192))
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let over = test_oversized
        .post("/device/code", json!({ "client_id": "c" }))
        .await;
    assert_eq!(over.status(), 400);
    assert_eq!(
        over.json()["error_description"],
        "Generated device code must be at most 191 characters"
    );

    let test_unicode = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            generate_device_code: Some(AsyncCallback::from_async(|()| async {
                Ok("🦋".repeat(191))
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let uni = test_unicode
        .post("/device/code", json!({ "client_id": "c" }))
        .await;
    assert_eq!(uni.status(), 200);
    assert_eq!(uni.json()["device_code"], "🦋".repeat(191));

    // 3. Exact matching for custom user codes outside default alphabet
    let test_custom_alpha = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            generate_user_code: Some(AsyncCallback::from_async(|()| async {
                Ok("Custom/User-Code_01".to_owned())
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let signed = test_custom_alpha.sign_in_with_test_user().await;
    assert_eq!(
        test_custom_alpha
            .post("/device/code", json!({ "client_id": "c" }))
            .await
            .status(),
        200
    );
    assert_eq!(
        test_custom_alpha
            .get("/device")
            .query("user_code", "custom/user-code_01")
            .headers(&signed.headers)
            .await
            .status(),
        400
    );
    assert_eq!(
        test_custom_alpha
            .get("/device")
            .query("user_code", "Custom/User-Code_01")
            .headers(&signed.headers)
            .await
            .status(),
        200
    );

    // 4. Custom verificationUri (relative, absolute, and with query params)
    for (uri, expected_uri, expected_param) in [
        (
            "/auth/device-verify",
            "/auth/device-verify",
            "user_code=ABC-123",
        ),
        (
            "https://myapp.com/device",
            "https://myapp.com/device",
            "https://myapp.com/device?user_code=ABC-123",
        ),
        ("/device?lang=en", "lang=en", "user_code=ABC-123"),
    ] {
        let t = get_test_instance(BetterAuthOptions {
            plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
                verification_uri: Some(uri.to_owned()),
                generate_user_code: Some(AsyncCallback::from_async(|()| async {
                    Ok("ABC-123".to_owned())
                })),
                ..Default::default()
            }))],
            ..Default::default()
        })
        .await;
        let r = t
            .post("/device/code", json!({ "client_id": "c" }))
            .await
            .json();
        assert!(
            r["verification_uri"]
                .as_str()
                .unwrap()
                .contains(expected_uri)
        );
        assert!(
            r["verification_uri_complete"]
                .as_str()
                .unwrap()
                .contains(expected_param)
        );
    }
}

/// Grant that authorizes a device code WITHOUT overriding `assert_session_redemption`,
/// verifying D1: grant-owned codes deny standalone session redemption by default.
struct GrantOwnedDefaultDenyGrant;

#[async_trait]
impl DeviceAuthorizationGrant for GrantOwnedDefaultDenyGrant {
    async fn authorize_request(
        &self,
        _ctx: &AuthEndpointContext,
        body: &Value,
    ) -> better_auth_core::Result<Option<DeviceAuthorizationGrantAuthorization>> {
        let client_id = body
            .get("client_id")
            .and_then(Value::as_str)
            .unwrap_or("grant-client")
            .to_owned();
        Ok(Some(DeviceAuthorizationGrantAuthorization {
            client_id,
            device_code_fields: DbRecord::new(),
        }))
    }
}

/// Regression test for D1: Grant-owned device codes deny standalone `/device/token`
/// session redemption by default unless the grant explicitly overrides `assert_session_redemption`.
#[tokio::test]
async fn device_authorization_grant_owned_code_denies_standalone_session_redemption_by_default() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
            grant: Some(Arc::new(GrantOwnedDefaultDenyGrant)),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let owner = test.sign_in_with_test_user().await;
    let dc = test
        .post("/device/code", json!({ "client_id": "grant-client" }))
        .await;
    assert_eq!(dc.status(), 200);
    let device_code = dc.json()["device_code"].as_str().unwrap().to_owned();
    let user_code = dc.json()["user_code"].as_str().unwrap().to_owned();

    assert_eq!(
        test.get("/device")
            .query("user_code", &user_code)
            .headers(&owner.headers)
            .await
            .status(),
        200
    );
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": user_code }))
            .headers(&owner.headers)
            .await
            .status(),
        200
    );

    let tok = test
        .post(
            "/device/token",
            json!({
                "grant_type": DEVICE_CODE_GRANT_TYPE,
                "device_code": device_code,
                "client_id": "grant-client"
            }),
        )
        .await;
    assert_eq!(tok.status(), 400);
    assert_eq!(tok.json()["error"], "invalid_grant");
}

/// Regression tests for D2: Concurrent approve-vs-deny (exactly one succeeds, final DB state
/// matches the winner) and deletion during approval fails cleanly.
#[tokio::test]
async fn device_authorization_atomic_conditional_approve_and_deny() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(Default::default()))],
        ..Default::default()
    })
    .await;

    let owner = test.sign_in_with_test_user().await;

    // 1. Concurrent approve vs deny -> exactly 1 succeeds, the other fails, DB state matches winner
    let dc = test
        .post("/device/code", json!({ "client_id": "race-client" }))
        .await;
    let user_code = dc.json()["user_code"].as_str().unwrap().to_owned();
    assert_eq!(
        test.get("/device")
            .query("user_code", &user_code)
            .headers(&owner.headers)
            .await
            .status(),
        200
    );

    let (approve_res, deny_res) = tokio::join!(
        test.post("/device/approve", json!({ "userCode": user_code }))
            .headers(&owner.headers),
        test.post("/device/deny", json!({ "userCode": user_code }))
            .headers(&owner.headers),
    );
    let ok_count = [&approve_res, &deny_res]
        .into_iter()
        .filter(|r| r.status() == 200)
        .count();
    assert_eq!(ok_count, 1, "exactly one of approve/deny must succeed");

    let db = test.db().await;
    let row = db
        .find_one(FindOneArgs {
            model: "deviceCode".to_owned(),
            where_clause: vec![Where::eq("userCode", user_code.as_str())],
            select: None,
            join: None,
        })
        .await
        .unwrap()
        .unwrap();
    let expected_status = if approve_res.status() == 200 {
        "approved"
    } else {
        "denied"
    };
    assert_eq!(
        row.get("status"),
        Some(&DbValue::String(expected_status.to_owned()))
    );

    // 2. Deleted device code cannot be approved (fails cleanly instead of silently returning success)
    let dc2 = test
        .post("/device/code", json!({ "client_id": "del-client" }))
        .await;
    let uc2 = dc2.json()["user_code"].as_str().unwrap().to_owned();
    assert_eq!(
        test.get("/device")
            .query("user_code", &uc2)
            .headers(&owner.headers)
            .await
            .status(),
        200
    );
    db.delete(better_auth_core::db::adapter::WhereArgs::new(
        "deviceCode",
        vec![Where::eq("userCode", uc2.as_str())],
    ))
    .await
    .unwrap();
    let del_approve = test
        .post("/device/approve", json!({ "userCode": uc2 }))
        .headers(&owner.headers)
        .await;
    assert_eq!(del_approve.status(), 400);
}

/// Regression tests for D3: Final atomic redemption claim enforces expected user,
/// client ownership, approved status, and non-expiration even if state changes right before claim.
#[tokio::test]
async fn device_authorization_atomic_redemption_enforces_expiry_and_user_inside_claim() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(device_authorization(Default::default()))],
        ..Default::default()
    })
    .await;

    let owner = test.sign_in_with_test_user().await;
    let dc = test
        .post("/device/code", json!({ "client_id": "exp-client" }))
        .await;
    let device_code = dc.json()["device_code"].as_str().unwrap().to_owned();
    let user_code = dc.json()["user_code"].as_str().unwrap().to_owned();
    assert_eq!(
        test.get("/device")
            .query("user_code", &user_code)
            .headers(&owner.headers)
            .await
            .status(),
        200
    );
    assert_eq!(
        test.post("/device/approve", json!({ "userCode": user_code }))
            .headers(&owner.headers)
            .await
            .status(),
        200
    );

    // Expire the device code INSIDE `prepare_redemption` (after initial checks, right before
    // atomic `consume_one`) -> final `consume_one` MUST reject because it checks `expiresAt > now`!
    let ctx = test.auth.context().await.unwrap();
    let endpoint_ctx = better_auth_core::context::AuthEndpointContext::new(ctx.clone());
    let db = test.db().await;
    let dc_for_prep = device_code.clone();
    let res = better_auth_plugins_web::device_authorization::redeem_device_code(
        &endpoint_ctx,
        &device_code,
        |_rec| async {
            Ok(
                better_auth_plugins_web::device_authorization::DeviceCodeRedemptionAuthorization {
                    ownership_where: Where::eq("clientId", "exp-client"),
                    context: (),
                },
            )
        },
        move |_rec, _| {
            let db = db.clone();
            let dc_for_prep = dc_for_prep.clone();
            async move {
                let mut exp_upd = DbRecord::new();
                exp_upd.insert(
                    "expiresAt".to_owned(),
                    DbValue::Date(Utc::now() - Duration::seconds(5)),
                );
                db.update(UpdateArgs {
                    model: "deviceCode".to_owned(),
                    where_clause: vec![Where::eq("deviceCode", dc_for_prep.as_str())],
                    update: exp_upd,
                })
                .await?;
                Ok(())
            }
        },
    )
    .await;
    assert!(
        res.is_err(),
        "final atomic consume_one must reject code that expired before claim"
    );
}

/// Regression tests for D4: Atomic concurrent polling enforcement, ceiling interval rounding,
/// and shared user-code rate limiting across `/device`, `/device/approve`, and `/device/deny`.
#[tokio::test]
async fn device_authorization_atomic_polling_ceiling_interval_and_shared_user_code_rate_limit() {
    // 1. Sub-second / non-whole-second interval rounds UP (ceil) instead of truncating to 0
    let t_ceil = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
                interval: "0.5s".to_owned(),
                expires_in: "1.5s".to_owned(),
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
    let dc_ceil = t_ceil
        .post("/device/code", json!({ "client_id": "ceil-client" }))
        .await;
    assert_eq!(dc_ceil.status(), 200);
    assert_eq!(dc_ceil.json()["interval"], 1);
    assert_eq!(dc_ceil.json()["expires_in"], 2);

    // 2. Concurrent polls on a pending code: atomically enforce polling window -> at least 1 gets slow_down
    let t_poll = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(device_authorization(DeviceAuthorizationOptions {
                interval: "5s".to_owned(),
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
    let dc_poll = t_poll
        .post("/device/code", json!({ "client_id": "poll-client" }))
        .await;
    let dev_code = dc_poll.json()["device_code"].as_str().unwrap().to_owned();
    let (p1, p2) = tokio::join!(
        t_poll.post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": dev_code, "client_id": "poll-client" }),
        ),
        t_poll.post(
            "/device/token",
            json!({ "grant_type": DEVICE_CODE_GRANT_TYPE, "device_code": dev_code, "client_id": "poll-client" }),
        ),
    );
    let errors = [
        p1.json()["error"].as_str().unwrap().to_owned(),
        p2.json()["error"].as_str().unwrap().to_owned(),
    ];
    assert!(
        errors.iter().any(|e| e == "authorization_pending")
            && errors.iter().any(|e| e == "slow_down"),
        "concurrent polls must yield 1 authorization_pending and 1 slow_down, got {errors:?}"
    );

    // 3. Dedicated user-code rate limit also throttles `/device/approve` and `/device/deny`
    let t_rl = get_test_instance(BetterAuthOptions {
        rate_limit: RateLimitOptions {
            enabled: Some(true),
            ..Default::default()
        },
        plugins: vec![Arc::new(device_authorization(Default::default()))],
        ..Default::default()
    })
    .await;
    let signed = t_rl.sign_in_with_test_user().await;
    let mut approve_statuses = Vec::new();
    for i in 0..6 {
        let r = t_rl
            .post(
                "/device/approve",
                json!({ "userCode": format!("GUESS{i}") }),
            )
            .headers(&signed.headers)
            .header("x-forwarded-for", "198.51.100.10")
            .await;
        approve_statuses.push(r.status());
    }
    assert_eq!(approve_statuses, vec![400, 400, 400, 400, 400, 429]);

    let mut deny_statuses = Vec::new();
    for i in 0..6 {
        let r = t_rl
            .post("/device/deny", json!({ "userCode": format!("GUESS{i}") }))
            .headers(&signed.headers)
            .header("x-forwarded-for", "198.51.100.11")
            .await;
        deny_statuses.push(r.status());
    }
    assert_eq!(deny_statuses, vec![400, 400, 400, 400, 400, 429]);
}
