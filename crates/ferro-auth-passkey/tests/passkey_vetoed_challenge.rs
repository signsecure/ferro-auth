//! Ported from `.upstream/better-auth/packages/passkey/src/passkey-vetoed-challenge.test.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ferro_auth::test_utils::get_test_instance;
use ferro_auth_core::types::{AsyncCallback, FerroAuthOptions, HookData, HookDecision};
use ferro_auth_passkey::{PasskeyOptions, passkey};

async fn setup() -> (ferro_auth::test_utils::TestInstance, http::HeaderMap) {
    let veto = Arc::new(AtomicBool::new(false));
    let veto_ref = veto.clone();

    let mut opts = FerroAuthOptions {
        base_url: Some("http://localhost:3000".into()),
        ..Default::default()
    };
    opts.database_hooks.verification.create.before =
        Some(AsyncCallback::from_async(move |_data: HookData| {
            let veto_ref = veto_ref.clone();
            async move {
                if veto_ref.load(Ordering::SeqCst) {
                    Ok(HookDecision::Cancel)
                } else {
                    Ok(HookDecision::Continue)
                }
            }
        }));
    opts.plugins.push(passkey(PasskeyOptions::default()));

    let instance = get_test_instance(opts).await;
    let signed_in = instance.sign_in_with_test_user().await;
    veto.store(true, Ordering::SeqCst);
    (instance, signed_in.headers)
}

#[tokio::test]
async fn does_not_return_registration_options_whose_challenge_was_not_stored() {
    let (instance, headers) = setup().await;
    let res = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .await;

    assert_eq!(res.status(), 500);
    assert_eq!(res.code(), "FAILED_TO_CREATE_VERIFICATION");
    assert!(!res.set_cookie().contains("ferro-auth-passkey="));
}

#[tokio::test]
async fn does_not_return_authentication_options_whose_challenge_was_not_stored() {
    let (instance, _headers) = setup().await;
    let res = instance.get("/passkey/generate-authenticate-options").await;

    assert_eq!(res.status(), 500);
    assert_eq!(res.code(), "FAILED_TO_CREATE_VERIFICATION");
    assert!(!res.set_cookie().contains("ferro-auth-passkey="));
}
