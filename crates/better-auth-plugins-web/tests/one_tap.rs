//! Integration tests for `one_tap` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/one-tap/one-tap.test.ts`
//! using REAL RS256 signed Google ID tokens verified against a local `axum` JWKS server!

mod common;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use better_auth::test_utils::get_test_instance;
use better_auth_core::db::adapter::{FindManyArgs, Where};
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::{
    AccountLinkingOptions, AccountOptions, AdvancedOptions, AsyncCallback, BetterAuthOptions,
    DatabaseHooks, HookData, HookDecision, ModelHooks, ModelOptions, OperationHooks, UserOptions,
    UserProvisioningSource, ValidateUserInfoMethod,
};
use better_auth_oauth2::{Jwks, OAuth2Tokens, OAuth2UserInfo, ProviderOptions, ProviderUserInfo};
use better_auth_plugins_web::last_login_method::{
    DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME, LastLoginMethodOptions, last_login_method,
};
use better_auth_plugins_web::one_tap::{OneTapOptions, one_tap};
use better_auth_social_providers::providers::{GitHub, GitHubOptions, Google, GoogleOptions};
use chrono::Utc;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use common::{generate_rs256_keypair, sign_rs256_jwt, spawn_mock_server};

struct MockGoogleJwks {
    jwks_url: String,
    private_jwk: better_auth_oauth2::Jwk,
    _handle: tokio::task::JoinHandle<()>,
}

impl MockGoogleJwks {
    async fn start() -> Self {
        let (private_jwk, public_jwk) = generate_rs256_keypair("test-google-key");
        let jwks = Jwks {
            keys: vec![public_jwk],
        };
        let app = Router::new().route(
            "/oauth2/v3/certs",
            get(move || {
                let jwks = jwks.clone();
                async move { axum::Json(jwks) }
            }),
        );
        let (base, handle) = spawn_mock_server(app).await;
        Self {
            jwks_url: format!("{base}/oauth2/v3/certs"),
            private_jwk,
            _handle: handle,
        }
    }

    fn sign_token(&self, aud: &str, overrides: Value) -> String {
        let now = Utc::now().timestamp();
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), json!("https://accounts.google.com"));
        claims.insert("aud".to_owned(), json!(aud));
        claims.insert("iat".to_owned(), json!(now));
        claims.insert("exp".to_owned(), json!(now + 3600));
        claims.insert("email".to_owned(), json!("one-tap-user@example.com"));
        claims.insert("email_verified".to_owned(), json!(true));
        claims.insert("name".to_owned(), json!("One Tap User"));
        claims.insert("picture".to_owned(), json!("https://example.com/photo.jpg"));
        claims.insert("sub".to_owned(), json!("google_oauth_sub_one_tap"));
        if let Value::Object(obj) = overrides {
            for (k, v) in obj {
                if v.is_null() {
                    claims.remove(&k);
                } else {
                    claims.insert(k, v);
                }
            }
        }
        sign_rs256_jwt(&self.private_jwk, claims)
    }
}

fn mark_created_users_verified() -> DatabaseHooks {
    DatabaseHooks {
        user: ModelHooks {
            create: OperationHooks {
                before: Some(AsyncCallback::from_async(|mut data: HookData| async move {
                    data.data
                        .insert("emailVerified".to_owned(), DbValue::Bool(true));
                    Ok(HookDecision::Replace(data.data))
                })),
                after: None,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn one_tap_records_last_login_method_cookie_and_db() {
    let mock = MockGoogleJwks::start().await;
    let id_token = mock.sign_token("test-google-client", json!({}));

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(one_tap(OneTapOptions {
                client_id: Some("test-google-client".to_owned()),
                jwks_url: Some(mock.jwks_url.clone()),
                ..Default::default()
            })),
            Arc::new(last_login_method(LastLoginMethodOptions {
                store_in_database: true,
                ..Default::default()
            })),
        ],
        ..Default::default()
    })
    .await;

    let res = test
        .post("/one-tap/callback", json!({ "idToken": id_token }))
        .await;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.cookies()
            .get(DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("google")
    );
    let token = res.json()["token"].as_str().unwrap().to_owned();
    let sess = test.get("/get-session").bearer(&token).await.json();
    assert_eq!(sess["user"]["lastLoginMethod"], "google");
}

#[tokio::test]
async fn one_tap_implicit_linking_gate_and_identity_resolution() {
    let mock = MockGoogleJwks::start().await;
    let google_opts = || {
        Arc::new(better_auth_social_providers::ProviderBridge::built_in(
            Arc::new(Google::new(GoogleOptions {
                provider: ProviderOptions {
                    client_id: Some("test-client".into()),
                    client_secret: Some("test-secret".into()),
                    ..Default::default()
                },
                ..Default::default()
            })),
        )) as Arc<dyn better_auth_core::types::SocialProvider>
    };

    // 1. Rejects implicit linking when local user is unverified (401)
    let t_unverified = get_test_instance(BetterAuthOptions {
        social_providers: vec![google_opts()],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let _ = t_unverified
        .post(
            "/sign-up/email",
            json!({ "email": "one-tap-user@example.com", "password": "password123", "name": "Unverified" }),
        )
        .await;
    let res = t_unverified
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({})) }),
        )
        .await;
    assert_eq!(res.status(), 401);

    // 2. Allows implicit linking when local user is verified
    let t_verified = get_test_instance(BetterAuthOptions {
        social_providers: vec![google_opts()],
        database_hooks: mark_created_users_verified(),
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let _ = t_verified
        .post(
            "/sign-up/email",
            json!({ "email": "one-tap-user@example.com", "password": "password123", "name": "Verified" }),
        )
        .await;
    let res2 = t_verified
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({})) }),
        )
        .await;
    assert_eq!(res2.status(), 200);

    // 3. Allows linking unverified user when requireLocalEmailVerified: false
    let t_optout = get_test_instance(BetterAuthOptions {
        social_providers: vec![google_opts()],
        account: AccountOptions {
            account_linking: AccountLinkingOptions {
                require_local_email_verified: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let _ = t_optout
        .post(
            "/sign-up/email",
            json!({ "email": "one-tap-user@example.com", "password": "password123", "name": "OptOut" }),
        )
        .await;
    let res3 = t_optout
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({})) }),
        )
        .await;
    assert_eq!(res3.status(), 200);

    // 4. Returns 403 EMAIL_NOT_VERIFIED when provider requires verified email
    let t_req_ver = get_test_instance(BetterAuthOptions {
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(Google::new(
                GoogleOptions {
                    provider: ProviderOptions {
                        client_id: Some("test-client".into()),
                        client_secret: Some("test-secret".into()),
                        require_email_verification: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let res4 = t_req_ver
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({
                    "email": "one-tap-unverified@example.com",
                    "email_verified": false,
                    "sub": "one_tap_unverified_sub"
                }))
            }),
        )
        .await;
    assert_eq!(res4.status(), 403);
    assert_eq!(res4.code(), "EMAIL_NOT_VERIFIED");

    // 5. Returning user does not duplicate Google account & sub wins over email collision
    let t_sub = get_test_instance(BetterAuthOptions {
        social_providers: vec![google_opts()],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let tok_ret = mock.sign_token(
        "test-client",
        json!({ "email": "returning@example.com", "sub": "returning-sub" }),
    );
    assert_eq!(
        t_sub
            .post("/one-tap/callback", json!({ "idToken": tok_ret }))
            .await
            .status(),
        200
    );
    assert_eq!(
        t_sub
            .post("/one-tap/callback", json!({ "idToken": tok_ret }))
            .await
            .status(),
        200
    );
    let db = t_sub.db().await;
    let accts = db
        .find_many(FindManyArgs {
            model: "account".to_owned(),
            where_clause: vec![
                Where::eq("providerId", "google"),
                Where::eq("accountId", "returning-sub"),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(accts.len(), 1);

    // Sub owner A vs email collision user B
    let ctx = t_sub.auth.context().await.unwrap();
    let internal = ctx.require_internal_adapter().unwrap();
    let mut ua = DbRecord::new();
    ua.insert("name".to_owned(), DbValue::String("Sub Owner A".to_owned()));
    ua.insert(
        "email".to_owned(),
        DbValue::String("sub-a@example.com".to_owned()),
    );
    let user_a = internal
        .create_user(
            ua,
            UserProvisioningSource {
                method: ValidateUserInfoMethod::Other("test".to_owned()),
                oauth: None,
                sso: None,
            },
        )
        .await
        .unwrap();
    let mut acc_a = DbRecord::new();
    acc_a.insert("userId".to_owned(), DbValue::String(user_a.id.clone()));
    acc_a.insert(
        "providerId".to_owned(),
        DbValue::String("google".to_owned()),
    );
    acc_a.insert(
        "accountId".to_owned(),
        DbValue::String("shared-sub-a".to_owned()),
    );
    internal.create_account(acc_a).await.unwrap();

    let mut ub = DbRecord::new();
    ub.insert(
        "name".to_owned(),
        DbValue::String("Email Match B".to_owned()),
    );
    ub.insert(
        "email".to_owned(),
        DbValue::String("collision-b@example.com".to_owned()),
    );
    let user_b = internal
        .create_user(
            ub,
            UserProvisioningSource {
                method: ValidateUserInfoMethod::Other("test".to_owned()),
                oauth: None,
                sso: None,
            },
        )
        .await
        .unwrap();

    let res_sub = t_sub
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({
                    "email": "collision-b@example.com",
                    "sub": "shared-sub-a"
                }))
            }),
        )
        .await;
    assert_eq!(res_sub.status(), 200);
    assert_eq!(res_sub.json()["user"]["id"], user_a.id);
    assert_ne!(res_sub.json()["user"]["id"], user_b.id);

    // 6. disableImplicitLinking blocks linking even for verified local user
    let t_no_link = get_test_instance(BetterAuthOptions {
        social_providers: vec![google_opts()],
        database_hooks: mark_created_users_verified(),
        account: AccountOptions {
            account_linking: AccountLinkingOptions {
                disable_implicit_linking: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let _ = t_no_link
        .post(
            "/sign-up/email",
            json!({ "email": "one-tap-user@example.com", "password": "password123", "name": "NoLink" }),
        )
        .await;
    assert_eq!(
        t_no_link
            .post(
                "/one-tap/callback",
                json!({ "idToken": mock.sign_token("test-client", json!({})) }),
            )
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn one_tap_origin_audience_hd_disable_signup_and_profile_mapping() {
    let mock = MockGoogleJwks::start().await;

    // 1. callbackURL origin validation
    let t_origin = get_test_instance(BetterAuthOptions {
        advanced: AdvancedOptions {
            disable_origin_check: Some(false),
            ..Default::default()
        },
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            client_id: Some("test-client".to_owned()),
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let bad_cb = t_origin
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({})),
                "callbackURL": "https://untrusted.example/callback"
            }),
        )
        .await;
    assert_eq!(bad_cb.status(), 403);
    let rel_cb = t_origin
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({})),
                "callbackURL": "/dashboard"
            }),
        )
        .await;
    assert_eq!(rel_cb.status(), 200);

    // 2. Audience enforcement & missing email
    let t_no_cid = get_test_instance(BetterAuthOptions {
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(GitHub::new(
                GitHubOptions::from(ProviderOptions {
                    client_id: Some("gh".into()),
                    client_secret: Some("gh".into()),
                    ..Default::default()
                }),
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let missing_cid = t_no_cid
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("any", json!({})) }),
        )
        .await;
    assert_eq!(missing_cid.status(), 400);
    assert!(
        missing_cid.json()["message"]
            .as_str()
            .unwrap()
            .contains("Google client ID is required")
    );

    let missing_email = t_origin
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({ "email": null })) }),
        )
        .await;
    assert_eq!(missing_email.status(), 400);
    assert!(
        missing_email.json()["message"]
            .as_str()
            .unwrap()
            .contains("Email not available in token")
    );

    // Wrong audience fails signature/audience verification
    let wrong_aud = t_origin
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("other-client", json!({})) }),
        )
        .await;
    assert_eq!(wrong_aud.status(), 400);

    // 3. Hosted domain (`hd`): exact match, mismatch, missing, wildcard
    let t_hd = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            client_id: Some("test-client".to_owned()),
            hd: Some("company.com".to_owned()),
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(
        t_hd.post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({ "hd": "other.com", "sub": "hd1" })) }),
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        t_hd.post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({ "sub": "hd2" })) }),
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        t_hd.post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({ "hd": "company.com", "sub": "hd3" })) }),
        )
        .await
        .status(),
        200
    );

    let t_hd_wild = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            client_id: Some("test-client".to_owned()),
            hd: Some("*".to_owned()),
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(
        t_hd_wild
            .post(
                "/one-tap/callback",
                json!({ "idToken": mock.sign_token("test-client", json!({ "sub": "hd4" })) }),
            )
            .await
            .status(),
        400
    );
    assert_eq!(
        t_hd_wild
            .post(
                "/one-tap/callback",
                json!({ "idToken": mock.sign_token("test-client", json!({ "hd": "any.org", "sub": "hd5" })) }),
            )
            .await
            .status(),
        200
    );

    // 4. disableSignUp on provider & plugin (including deprecated disableSignup alias)
    let t_dis_prov = get_test_instance(BetterAuthOptions {
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(Google::new(
                GoogleOptions {
                    provider: ProviderOptions {
                        client_id: Some("test-client".into()),
                        client_secret: Some("test-secret".into()),
                        disable_sign_up: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            disable_sign_up: false,
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let dis_r = t_dis_prov
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("test-client", json!({ "email": "dis@example.com", "sub": "dis-sub" })) }),
        )
        .await;
    assert_eq!(dis_r.status(), 401);
    assert_eq!(dis_r.json()["message"], "signup disabled");

    let t_dis_plug = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            client_id: Some("test-client".to_owned()),
            disable_signup: true,
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(
        t_dis_plug
            .post(
                "/one-tap/callback",
                json!({ "idToken": mock.sign_token("test-client", json!({ "email": "dis2@example.com", "sub": "dis2-sub" })) }),
            )
            .await
            .status(),
        401
    );

    // 5. mapProfileToUser, custom getUserInfo, overrideUserInfoOnSignIn
    let mut add_fields = IndexMap::new();
    add_fields.insert(
        "firstName".to_owned(),
        DBFieldAttribute::string().required(false),
    );
    let t_map = get_test_instance(BetterAuthOptions {
        user: UserOptions {
            model: ModelOptions {
                additional_fields: add_fields,
                ..Default::default()
            },
            ..Default::default()
        },
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(Google::new(
                GoogleOptions {
                    provider: ProviderOptions {
                        client_id: Some("test-client".into()),
                        client_secret: Some("test-secret".into()),
                        override_user_info_on_sign_in: true,
                        map_profile_to_user: Some(Arc::new(|profile: Value| {
                            Box::pin(async move {
                                let mut map = Map::new();
                                if let Some(gn) = profile.get("given_name") {
                                    map.insert("firstName".to_owned(), gn.clone());
                                }
                                let name = profile
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("User");
                                map.insert("name".to_owned(), json!(format!("Mapped {name}")));
                                Ok(map)
                            })
                        })),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let mapped1 = t_map
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({
                    "email": "mapper@example.com",
                    "sub": "mapper-sub",
                    "name": "Initial",
                    "given_name": "Mary Jane"
                }))
            }),
        )
        .await;
    assert_eq!(mapped1.status(), 200);
    assert_eq!(mapped1.json()["user"]["name"], "Mapped Initial");
    assert_eq!(mapped1.json()["user"]["firstName"], "Mary Jane");

    let mapped2 = t_map
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({
                    "email": "mapper@example.com",
                    "sub": "mapper-sub",
                    "name": "Renamed",
                    "given_name": "Mary Jane"
                }))
            }),
        )
        .await;
    assert_eq!(mapped2.status(), 200);
    assert_eq!(mapped2.json()["user"]["name"], "Mapped Renamed");

    // Custom getUserInfo preserves verified sub as accountId
    let t_get_ui = get_test_instance(BetterAuthOptions {
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(Google::new(
                GoogleOptions {
                    provider: ProviderOptions {
                        client_id: Some("test-client".into()),
                        client_secret: Some("test-secret".into()),
                        get_user_info: Some(Arc::new(|_tokens: OAuth2Tokens| {
                            Box::pin(async move {
                                Ok(Some(ProviderUserInfo {
                                    user: OAuth2UserInfo {
                                        name: Some("From Override".to_owned()),
                                        email: Some("override@example.com".to_owned()),
                                        image: None,
                                        email_verified: true,
                                    },
                                    data: json!({ "sub": "spoofed-ignored" }),
                                }))
                            })
                        })),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let ui_res = t_get_ui
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("test-client", json!({
                    "email": "override@example.com",
                    "sub": "verified-real-sub"
                }))
            }),
        )
        .await;
    assert_eq!(ui_res.status(), 200);
    assert_eq!(ui_res.json()["user"]["name"], "From Override");
    let uid = ui_res.json()["user"]["id"].as_str().unwrap().to_owned();
    let accts = t_get_ui
        .db()
        .await
        .find_many(FindManyArgs {
            model: "account".to_owned(),
            where_clause: vec![Where::eq("userId", uid.as_str())],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        accts[0].get("accountId"),
        Some(&DbValue::String("verified-real-sub".to_owned()))
    );
}

/// Regression test for F1: Google provider-level `hd` restriction MUST be enforced even when
/// BOTH a custom `jwks_url` override AND a custom `get_user_info` profile resolver are configured.
#[tokio::test]
async fn one_tap_preserves_google_provider_hd_across_custom_jwks_and_custom_profile_resolver() {
    let mock = MockGoogleJwks::start().await;

    let test = get_test_instance(BetterAuthOptions {
        social_providers: vec![Arc::new(
            better_auth_social_providers::ProviderBridge::built_in(Arc::new(Google::new(
                GoogleOptions {
                    hd: Some("corp.example.com".to_owned()),
                    provider: ProviderOptions {
                        client_id: Some("hd-client".into()),
                        client_secret: Some("hd-secret".into()),
                        get_user_info: Some(Arc::new(|_tokens: OAuth2Tokens| {
                            Box::pin(async move {
                                Ok(Some(ProviderUserInfo {
                                    user: OAuth2UserInfo {
                                        name: Some("Custom Resolver User".to_owned()),
                                        email: Some("custom@corp.example.com".to_owned()),
                                        image: None,
                                        email_verified: true,
                                    },
                                    data: json!({ "sub": "custom-ignored" }),
                                }))
                            })
                        })),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ))),
        )],
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            jwks_url: Some(mock.jwks_url.clone()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    // Wrong hosted domain MUST be rejected BEFORE custom get_user_info runs!
    let wrong_hd = test
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("hd-client", json!({
                    "hd": "evil.example.com",
                    "sub": "wrong-hd-sub"
                }))
            }),
        )
        .await;
    assert_eq!(wrong_hd.status(), 400);

    // Missing hosted domain MUST also be rejected!
    let missing_hd = test
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("hd-client", json!({
                    "sub": "missing-hd-sub"
                }))
            }),
        )
        .await;
    assert_eq!(missing_hd.status(), 400);

    // Matching hosted domain succeeds!
    let matching_hd = test
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("hd-client", json!({
                    "hd": "corp.example.com",
                    "sub": "valid-hd-sub"
                }))
            }),
        )
        .await;
    assert_eq!(matching_hd.status(), 200);
    assert_eq!(matching_hd.json()["user"]["name"], "Custom Resolver User");
}

/// Regression test for F2: Opt-in server-issued single-use nonce challenge mode rejects
/// missing, wrong, reused, and expired nonces while allowing a valid single-use nonce.
#[tokio::test]
async fn one_tap_server_issued_single_use_nonce_challenge_mode() {
    let mock = MockGoogleJwks::start().await;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(one_tap(OneTapOptions {
            client_id: Some("nonce-client".to_owned()),
            jwks_url: Some(mock.jwks_url.clone()),
            require_server_nonce: true,
            nonce_ttl_seconds: Some(300),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    // 1. Missing nonce rejected
    let missing = test
        .post(
            "/one-tap/callback",
            json!({ "idToken": mock.sign_token("nonce-client", json!({})) }),
        )
        .await;
    assert_eq!(missing.status(), 400);

    // 2. Unknown/wrong nonce rejected
    let wrong = test
        .post(
            "/one-tap/callback",
            json!({
                "idToken": mock.sign_token("nonce-client", json!({ "nonce": "unissued-nonce" })),
                "nonce": "unissued-nonce"
            }),
        )
        .await;
    assert_eq!(wrong.status(), 400);

    // 3. Valid server-issued nonce succeeds ONCE, then reuse is rejected!
    let issued = test.post("/one-tap/nonce", json!({})).await;
    assert_eq!(issued.status(), 200);
    let nonce = issued.json()["nonce"].as_str().unwrap().to_owned();
    assert!(!nonce.is_empty());

    let tok = mock.sign_token(
        "nonce-client",
        json!({ "nonce": nonce, "sub": "nonce-sub-1", "email": "nonce1@example.com" }),
    );
    let ok = test
        .post(
            "/one-tap/callback",
            json!({ "idToken": tok, "nonce": nonce }),
        )
        .await;
    assert_eq!(ok.status(), 200);

    let reused = test
        .post(
            "/one-tap/callback",
            json!({ "idToken": tok, "nonce": nonce }),
        )
        .await;
    assert_eq!(reused.status(), 400);

    // 4. Expired server-issued nonce is rejected
    let issued2 = test.post("/one-tap/nonce", json!({})).await;
    let exp_nonce = issued2.json()["nonce"].as_str().unwrap().to_owned();
    let mut exp_upd = DbRecord::new();
    exp_upd.insert(
        "expiresAt".to_owned(),
        DbValue::Date(Utc::now() - chrono::Duration::seconds(60)),
    );
    test.db()
        .await
        .update(better_auth_core::db::adapter::UpdateArgs {
            model: "verification".to_owned(),
            where_clause: vec![Where::eq(
                "identifier",
                format!("one-tap-nonce:{exp_nonce}"),
            )],
            update: exp_upd,
        })
        .await
        .unwrap();
    let exp_tok = mock.sign_token(
        "nonce-client",
        json!({ "nonce": exp_nonce, "sub": "nonce-sub-2", "email": "nonce2@example.com" }),
    );
    let expired = test
        .post(
            "/one-tap/callback",
            json!({ "idToken": exp_tok, "nonce": exp_nonce }),
        )
        .await;
    assert_eq!(expired.status(), 400);
}
