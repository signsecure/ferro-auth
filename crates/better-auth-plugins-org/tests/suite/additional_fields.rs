//! Ported from `additional-fields/additional-fields.test.ts`.
//!
//! Some tests upstream only check what TypeScript infers. Here they check what
//! the endpoints accept and return.

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestInstance;
use better_auth_core::db::DbValue;
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, HookData, HookDecision, Plugin};
use better_auth_plugins_org::additional_fields::{
    AdditionalFields, additional_fields, infer_additional_fields,
};
use chrono::{DateTime, Duration, Utc};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use crate::common::{
    TestPlugin, TestStorage, api_error, instance, ok, options, session, signed_in,
};

/// Stands in for the two factor plugin, which is in another crate.
fn two_factor() -> Arc<dyn Plugin> {
    let enabled = DBFieldAttribute::boolean()
        .required(false)
        .default_value(false)
        .input(false);
    TestPlugin::new("two-factor")
        .field("user", "twoFactorEnabled", enabled)
        .build()
}

fn user_fields() -> AdditionalFields {
    AdditionalFields::default()
        .user(
            "newField",
            DBFieldAttribute::string().default_value("default-value"),
        )
        .user(
            "nonRequiredFiled",
            DBFieldAttribute::string().required(false),
        )
}

async fn test_instance() -> TestInstance {
    instance(|options| {
        options.plugins = vec![two_factor()];
        options.user.model.additional_fields = user_fields().user;
    })
    .await
}

async fn sign_up(test: &TestInstance, email: &str, fields: Value) -> HeaderMap {
    let mut body = json!({ "email": email, "name": "test", "password": "test-password" });
    let fields = fields.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(fields);
    let response = test.post("/sign-up/email", body).await;
    assert!(response.is_ok(), "{}", response.text());
    let mut headers = HeaderMap::new();
    better_auth::test_utils::session_setter(&mut headers, &response);
    headers
}

#[tokio::test]
async fn extends_fields() {
    let test = test_instance().await;
    let headers = test.sign_in_with_test_user().await.headers;
    let user = &session(&test, &headers).await["user"];
    assert_eq!(user["newField"], "default-value");
    assert_eq!(user.get("nonRequiredFiled"), Some(&Value::Null));
}

#[tokio::test]
async fn accepts_additional_fields_on_sign_up() {
    let test = test_instance().await;
    let body = json!({
        "email": "test@test.com",
        "name": "test",
        "password": "test-password",
        "newField": "new-field",
        "nonRequiredFiled": "non-required-field",
    });
    // This email address is taken.
    let result = test.call("signUpEmail", ApiInput::new().body(body)).await;
    assert_eq!(api_error(result).status_code(), 422);

    let headers = sign_up(&test, "test3@test.com", json!({ "newField": "new-field" })).await;
    let user = &session(&test, &headers).await["user"];
    assert_eq!(user["newField"], "new-field");
}

#[tokio::test]
async fn updates_additional_fields() {
    let test = test_instance().await;
    let headers = sign_up(&test, "test5@test.com", json!({ "newField": "new-field" })).await;
    let body = json!({ "name": "test", "newField": "updated-field" });
    ok(test.post("/update-user", body).headers(&headers).await);
    let user = &session(&test, &headers).await["user"];
    assert_eq!(user["newField"], "updated-field");
}

/// The fields can also come from the plugin, next to those of others.
#[tokio::test]
async fn works_with_other_plugins() {
    let test = instance(|options| {
        options.plugins = vec![two_factor(), additional_fields(user_fields())];
    })
    .await;
    let headers = sign_up(&test, "test4@test.com", json!({ "newField": "new-field" })).await;
    let user = session(&test, &headers).await["user"].take();
    assert_eq!(user["newField"], "new-field");
    let body = json!({ "name": "test", "newField": "updated-field" });
    ok(test.post("/update-user", body).headers(&headers).await);
    let user = session(&test, &headers).await["user"].take();
    assert_eq!(user["newField"], "updated-field");
    assert_eq!(user["twoFactorEnabled"], false);
}

#[tokio::test]
async fn infers_the_fields_of_an_instance() {
    let test = test_instance().await;
    let fields = infer_additional_fields(test.auth.options());
    let names: Vec<_> = fields.user.keys().collect();
    assert_eq!(names, ["newField", "nonRequiredFiled"]);
    assert_ne!(fields.user["newField"].required, Some(false));
    assert_eq!(fields.user["nonRequiredFiled"].required, Some(false));
    assert!(fields.session.is_empty());

    let headers = test.sign_in_with_test_user().await.headers;
    let user = session(&test, &headers).await["user"].take();
    for name in ["id", "email", "name", "createdAt", "updatedAt", "newField"] {
        assert!(user[name].is_string(), "{name}");
    }
    assert!(user["emailVerified"].is_boolean());
}

#[tokio::test]
async fn updates_only_session_fields_that_allow_input() {
    let note = DBFieldAttribute::string().required(false).input(false);
    let fields = AdditionalFields::default()
        .session("color", DBFieldAttribute::string().required(false))
        .session("internalNote", note);
    let test = instance(|options| options.plugins = vec![additional_fields(fields)]).await;
    let headers = test.sign_in_with_test_user().await.headers;
    let update = |body| test.post("/update-session", body).headers(&headers);
    let body = ok(update(json!({ "color": "blue" })).await);
    assert_eq!(body["session"]["color"], "blue");
    let response = update(json!({ "internalNote": "hidden" })).await;
    assert_eq!(response.status(), 400);
    let session = session(&test, &headers).await["session"].take();
    assert_eq!(session["color"], "blue");
    assert_eq!(session["internalNote"], Value::Null);
}

#[tokio::test]
async fn shares_fields_without_an_instance() {
    let fields = AdditionalFields::default().user("newField", DBFieldAttribute::string());
    let from_options: BetterAuthOptions = options(|options| {
        options.user.model.additional_fields = fields.user.clone();
    });
    let inferred = infer_additional_fields(&from_options);
    let schema = additional_fields(inferred).schema().unwrap();
    assert_eq!(schema.len(), 1);
    assert!(schema["user"].fields.contains_key("newField"));
}

#[tokio::test]
async fn returns_additional_fields_on_sign_in() {
    let fields = AdditionalFields::default()
        .user("role", DBFieldAttribute::string().default_value("reader"))
        .user("phone", DBFieldAttribute::string().required(false));
    let test = instance(|options| options.plugins = vec![additional_fields(fields)]).await;
    let signed_in = test.sign_in_with_test_user().await;
    assert_eq!(signed_in.user()["role"], "reader");
    assert_eq!(signed_in.user().get("phone"), Some(&Value::Null));
}

fn session_fields(options: &mut BetterAuthOptions) {
    let before = |_: HookData| async {
        let data = record! { "newField2" => "new-field-2" };
        Ok(HookDecision::Replace(data))
    };
    options.database_hooks.session.create.before = Some(AsyncCallback::from_async(before));
    let fields = AdditionalFields::default()
        .session(
            "newField",
            DBFieldAttribute::string().default_value("default-value"),
        )
        .session("newField2", DBFieldAttribute::string());
    options.session.model.additional_fields = fields.session;
}

#[tokio::test]
async fn applies_default_values() {
    let test = instance(session_fields).await;
    let headers = test.sign_in_with_test_user().await.headers;
    let session = session(&test, &headers).await["session"].take();
    assert_eq!(session["newField"], "default-value");
    assert_eq!(session["newField2"], "new-field-2");
}

#[tokio::test]
async fn applies_default_values_with_secondary_storage() {
    let storage = TestStorage::default();
    let test = instance(|options| {
        session_fields(options);
        options.secondary_storage = Some(Arc::new(storage.clone()));
    })
    .await;
    let headers = test.sign_in_with_test_user().await.headers;
    let session = session(&test, &headers).await["session"].take();
    assert_eq!(session["newField"], "default-value");
    assert!(!storage.values.lock().unwrap().is_empty());
}

#[tokio::test]
async fn computes_default_values() {
    let test = instance(|options| {
        let date = || DbValue::from(Utc::now() + Duration::days(1));
        let fields = AdditionalFields::default()
            .user(
                "newField",
                DBFieldAttribute::string()
                    .default_fn(|| "test".into())
                    .required(false),
            )
            .user(
                "dateField",
                DBFieldAttribute::date().default_fn(date).required(false),
            );
        options.user.model.additional_fields = fields.user;
    })
    .await;
    let body = json!({ "email": "test2@test.com", "name": "test", "password": "test-password" });
    let created = test.call("signUpEmail", ApiInput::new().body(body)).await;
    let token = created.unwrap().into_json()["token"].take();
    let bearer = format!("Bearer {}", token.as_str().unwrap());
    let headers = HeaderMap::from_iter([(
        http::header::AUTHORIZATION,
        HeaderValue::try_from(bearer).unwrap(),
    )]);
    let found = test.call("getSession", signed_in(&headers)).await.unwrap();
    let user = found.json()["user"].clone();
    assert_eq!(user["newField"], "test");
    let date = DateTime::parse_from_rfc3339(user["dateField"].as_str().unwrap()).unwrap();
    assert!(date > Utc::now() + Duration::hours(23));
}
