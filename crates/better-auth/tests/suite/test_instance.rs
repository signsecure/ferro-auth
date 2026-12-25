//! Ported from `test-utils/test-instance.test.ts`. Upstream runs the last two
//! tests against MySQL. Here they run against SQLite, the only database so far.

use better_auth::api::ApiInput;
use better_auth_core::types::{AsyncCallback, PasswordOptions, PasswordVerification};
use serde_json::json;

use crate::common::{Calls, empty_instance, instance};

#[tokio::test]
async fn should_normalize_passwords_with_nfkc() {
    let test = empty_instance(|_| {}).await;
    let credentials = |password: &str| {
        ApiInput::new().body(json!({
            "email": "unicode-password@test.com",
            "name": "Unicode Password",
            "password": password,
        }))
    };
    let full_width = credentials("비밀번호１２３４５６");
    test.call("signUpEmail", full_width).await.unwrap();
    let normalized = credentials("비밀번호123456");
    let output = test.call("signInEmail", normalized).await.unwrap();
    assert_eq!(output.json()["user"]["email"], "unicode-password@test.com");
}

#[tokio::test]
async fn should_preserve_a_caller_provided_password_implementation() {
    let (hashed, verified) = (Calls::new(), Calls::new());
    let password = PasswordOptions {
        hash: Some(AsyncCallback::from_async({
            let hashed = hashed.clone();
            move |password: String| {
                hashed.push(password.clone());
                async move { Ok(format!("custom:{password}")) }
            }
        })),
        verify: Some(AsyncCallback::from_async({
            let verified = verified.clone();
            move |it: PasswordVerification| {
                verified.push((it.hash.clone(), it.password.clone()));
                async move { Ok(it.hash == format!("custom:{}", it.password)) }
            }
        })),
    };
    let test = empty_instance(|options| options.email_and_password.password = password).await;
    let credentials = ApiInput::new().body(json!({
        "email": "custom-password@test.com",
        "name": "Custom Password",
        "password": "test123456",
    }));
    test.call("signUpEmail", credentials.clone()).await.unwrap();
    assert_eq!(hashed.all(), ["test123456"]);
    test.call("signInEmail", credentials).await.unwrap();
    let expected = ("custom:test123456".to_owned(), "test123456".to_owned());
    assert_eq!(verified.all(), [expected]);
}

#[tokio::test]
async fn should_migrate_and_sign_in_the_test_user() {
    let test = instance(|_| {}).await;
    let signed_in = test.sign_in_with_test_user().await;
    assert_eq!(signed_in.user()["email"], test.test_user.email.as_str());
    let session = test.get("/get-session").headers(&signed_in.headers).await;
    assert_eq!(session.json()["user"]["id"], signed_in.user_id());
}

#[tokio::test]
async fn should_give_each_instance_its_own_database() {
    let (first, second) = (instance(|_| {}).await, instance(|_| {}).await);
    let first = first.sign_in_with_test_user().await;
    let second = second.sign_in_with_test_user().await;
    assert_eq!(first.user()["email"], second.user()["email"]);
    assert_ne!(first.user_id(), second.user_id());
}
