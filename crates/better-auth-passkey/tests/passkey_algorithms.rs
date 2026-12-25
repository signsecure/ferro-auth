//! Ported from `.upstream/better-auth/packages/passkey/src/passkey-algorithms.test.ts`.

mod common;

use better_auth::test_utils::{
    TestConfig, cookie_setter, get_test_instance, get_test_instance_with, session_setter,
};
use better_auth_core::types::BetterAuthOptions;
use better_auth_passkey::{PasskeyOptions, PasskeyRegistrationOptions, passkey, try_passkey};
use common::{SoftwareAuthenticator, TestAlg};
use http::HeaderMap;
use serde_json::json;

const ORIGIN: &str = "http://localhost:3000";

async fn register_passkey(
    alg: TestAlg,
    supported_algorithm_ids: Option<Vec<i32>>,
) -> (
    SoftwareAuthenticator,
    better_auth::test_utils::TestInstance,
    Vec<i64>,
    better_auth::test_utils::TestResponse,
    String,
) {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions {
        registration: Some(PasskeyRegistrationOptions {
            supported_algorithm_ids,
            ..Default::default()
        }),
        ..Default::default()
    }));

    let instance = get_test_instance(opts).await;
    let signed_in = instance.sign_in_with_test_user().await;
    let mut headers = signed_in.headers.clone();

    let gen_res = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;
    assert!(gen_res.is_ok(), "{}", gen_res.text());
    cookie_setter(&mut headers, &gen_res);
    let gen_json = gen_res.json();
    let offered: Vec<i64> = gen_json["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["alg"].as_i64())
        .collect();

    let auth = SoftwareAuthenticator::new("localhost", alg);
    let reg_payload = auth.register(gen_json["challenge"].as_str().unwrap(), ORIGIN, true);

    let reg_res = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": reg_payload }),
        )
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;

    (
        auth,
        instance,
        offered,
        reg_res,
        signed_in.user_id().to_owned(),
    )
}

#[tokio::test]
async fn offers_default_algorithms_and_still_accepts_es512_by_default() {
    let (_auth, _inst, offered, reg_res, _uid) = register_passkey(TestAlg::Es512, None).await;
    assert_eq!(offered, vec![-8, -7, -257]);
    assert!(reg_res.is_ok(), "{}", reg_res.text());
}

#[tokio::test]
async fn offers_configured_algorithms_in_preference_order() {
    let (_auth, _inst, offered, reg_res, _uid) =
        register_passkey(TestAlg::Es512, Some(vec![-257, -36])).await;
    assert_eq!(offered, vec![-257, -36]);
    assert!(reg_res.is_ok(), "{}", reg_res.text());
}

#[tokio::test]
async fn registers_es512_es384_eddsa_rs256_and_signs_in() {
    let cases = [
        (TestAlg::Es512, vec![-8, -7, -257, -36], vec![-8, -7, -257]),
        (TestAlg::Es384, vec![-35], vec![-35]),
        (TestAlg::EdDsa, vec![-8], vec![-8]),
        (TestAlg::Rs256, vec![-257], vec![-257]),
        (TestAlg::Rs384, vec![-258], vec![-258]),
        (TestAlg::Rs512, vec![-259], vec![-259]),
        (TestAlg::Ps256, vec![-37], vec![-37]),
        (TestAlg::Ps384, vec![-38], vec![-38]),
        (TestAlg::Ps512, vec![-39], vec![-39]),
    ];

    for (alg, reg_algs, auth_algs) in cases {
        let (authenticator, inst, offered, reg_res, user_id) =
            register_passkey(alg, Some(reg_algs.clone())).await;
        assert_eq!(
            offered,
            reg_algs.iter().map(|&x| x as i64).collect::<Vec<_>>()
        );
        assert!(reg_res.is_ok(), "alg={alg:?} err={}", reg_res.text());

        // Reuse same SQLite database with potentially narrowed policy for authentication
        let adapter = inst.auth.context().await.unwrap().adapter.clone();
        let mut opts2 = BetterAuthOptions {
            database: Some(better_auth_core::types::DatabaseOption::Adapter(adapter)),
            ..Default::default()
        };
        opts2.plugins.push(passkey(PasskeyOptions {
            registration: Some(PasskeyRegistrationOptions {
                supported_algorithm_ids: Some(auth_algs),
                ..Default::default()
            }),
            ..Default::default()
        }));
        let inst2 = get_test_instance_with(
            opts2,
            TestConfig {
                disable_test_user: true,
                ..Default::default()
            },
        )
        .await;

        let mut browser = HeaderMap::new();
        let auth_opts = inst2
            .get("/passkey/generate-authenticate-options")
            .header("origin", ORIGIN)
            .await;
        assert!(auth_opts.is_ok());
        cookie_setter(&mut browser, &auth_opts);

        let challenge = auth_opts.json()["challenge"].as_str().unwrap().to_owned();
        let assertion = authenticator.assert_next(&challenge, ORIGIN, true);

        let sign_in = inst2
            .post(
                "/passkey/verify-authentication",
                json!({ "response": assertion }),
            )
            .headers(&browser)
            .header("origin", ORIGIN)
            .await;
        assert!(sign_in.is_ok(), "alg={alg:?} sign_in={}", sign_in.text());
        session_setter(&mut browser, &sign_in);

        let sess = inst2.get("/get-session").headers(&browser).await.json();
        assert_eq!(sess["user"]["id"], user_id);
        assert_eq!(sess["session"]["userId"], user_id);
    }
}

#[test]
fn refuses_invalid_algorithm_lists_when_plugin_is_created() {
    for ids in [vec![], vec![-48, -7], vec![-47], vec![-7, -7]] {
        let err = try_passkey(PasskeyOptions {
            registration: Some(PasskeyRegistrationOptions {
                supported_algorithm_ids: Some(ids),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("registration.supportedAlgorithmIDs"),
            "unexpected error: {err}"
        );
    }
}

#[tokio::test]
async fn rejects_credential_whose_algorithm_is_excluded() {
    let (_auth, _inst, _offered, reg_res, _uid) =
        register_passkey(TestAlg::Es512, Some(vec![-8, -7, -257])).await;
    assert_eq!(reg_res.status(), 400);
    assert_eq!(reg_res.code(), "FAILED_TO_VERIFY_REGISTRATION");
}
