use better_auth::{api::ApiInput, test_utils::*};
use better_auth_core::{
    db::adapter::{FindOneArgs, UpdateArgs, Where},
    record,
    types::*,
};
use better_auth_plugins_auth::*;
use chrono::{Duration, Utc};
use http::HeaderMap;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn options(plugin: impl Plugin) -> BetterAuthOptions {
    BetterAuthOptions {
        plugins: vec![Arc::new(plugin)],
        ..Default::default()
    }
}
async fn instance(plugin: impl Plugin) -> TestInstance {
    Box::pin(get_test_instance(options(plugin))).await
}
fn ok(r: &TestResponse) -> Value {
    assert!(r.is_ok(), "{} {}", r.status(), r.text());
    r.json()
}
fn cookies(r: &TestResponse) -> HeaderMap {
    let mut h = HeaderMap::new();
    cookie_setter(&mut h, r);
    h
}
fn creds(t: &TestInstance) -> Value {
    json!({"email":t.test_user.email,"password":t.test_user.password})
}
async fn login(t: &TestInstance) -> TestResponse {
    t.post("/sign-in/email", creds(t)).await
}
async fn signup(t: &TestInstance, v: Value) -> TestResponse {
    let mut b = json!({"email":"other@example.org","password":t.test_user.password,"name":"Other"});
    b.as_object_mut()
        .unwrap()
        .extend(v.as_object().unwrap().clone());
    t.post("/sign-up/email", b).await
}
async fn context(t: &TestInstance) -> Arc<AuthContext> {
    t.auth.context().await.unwrap()
}
async fn internal(t: &TestInstance) -> Arc<dyn InternalAdapter> {
    context(t).await.require_internal_adapter().unwrap().clone()
}
async fn api(t: &TestInstance, name: &str, b: Value) -> Value {
    t.call(name, ApiInput::new().body(b))
        .await
        .unwrap()
        .into_json()
}
#[derive(Clone, Default)]
struct Inbox(Arc<Mutex<Vec<Delivery>>>);
impl Inbox {
    fn send(&self) -> AsyncCallback<Delivery> {
        let messages = self.clone();
        AsyncCallback::from_async(move |d| {
            messages.0.lock().unwrap().push(d);
            async { Ok(()) }
        })
    }
    fn last(&self) -> Delivery {
        self.0.lock().unwrap().last().unwrap().clone()
    }
    fn code(&self) -> String {
        self.last().code
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}
macro_rules! cases {
    ($f:ident, $($name:ident: $args:expr),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                Box::pin($f($args)).await
            }
        )+
    };
}
mod suite {
    mod bearer;
    mod email_otp;
    mod jwt;
    mod magic_link;
    mod multi_session;
    mod one_time_token;
    mod phone_number;
    mod purpose;
    mod two_factor;
    mod username;
}
fn deny_method(o: &mut BetterAuthOptions, method: ValidateUserInfoMethod) {
    o.user.validate_user_info = Some(AsyncCallback::from_async(
        move |v: ValidateUserInfoParams| {
            let reject = v.source.method == method;
            async move {
                Ok(reject.then(|| ValidateUserInfoRejection {
                    error: "DENIED".into(),
                    error_description: Some("Not eligible".into()),
                }))
            }
        },
    ))
}
async fn seed(t: &TestInstance, k: &str, v: &str) {
    internal(t)
        .await
        .create_verification_value(
            record! {"identifier"=>k,"value"=>v,"expiresAt"=>Utc::now()+Duration::minutes(5)},
        )
        .await
        .unwrap()
        .unwrap();
}
async fn stored(t: &TestInstance, k: &str) -> Option<Verification> {
    internal(t).await.find_verification_value(k).await.unwrap()
}
fn secondary(o: &mut BetterAuthOptions) -> Arc<better_auth_adapters::MemorySecondaryStorage> {
    let cache = Arc::new(better_auth_adapters::MemorySecondaryStorage::new());
    o.secondary_storage = Some(cache.clone());
    cache
}
fn custom_hash() -> Storage {
    Storage::CustomHash(AsyncCallback::from_async(|s: String| async move {
        Ok(format!("hash:{s}"))
    }))
}
fn custom_encryption() -> Storage {
    Storage::CustomEncryption {
        encrypt: AsyncCallback::from_async(|s: String| async move { Ok(format!("enc:{s}")) }),
        decrypt: AsyncCallback::from_async(|s: String| async move {
            Ok(s.strip_prefix("enc:").unwrap().into())
        }),
    }
}
fn extra_fields(o: &mut BetterAuthOptions) {
    use better_auth_core::db::DBFieldAttribute as F;
    o.user
        .model
        .additional_fields
        .insert("city".into(), F::string().required(false));
    o.user.model.additional_fields.insert(
        "protected".into(),
        F::string()
            .required(false)
            .input(false)
            .default_value("default"),
    );
}
fn veto(o: &mut BetterAuthOptions) {
    o.database_hooks.verification.create.before = Some(AsyncCallback::from_async(|_| async {
        Ok(HookDecision::Cancel)
    }));
}
