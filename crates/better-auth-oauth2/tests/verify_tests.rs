//! Complete port of `packages/core/src/oauth2/verify.test.ts`.
//!
//! Exercises scope validation, RFC 6750 insufficient_scope errors (positive and negative),
//! JOSE error translation, JWKS cache issuer isolation, TTL expiration & same-kid key rotation,
//! function & URL source caching, kid-miss refetch cooldown, singleflight concurrent refetch,
//! kid-less invalid token cooldown, kid-less concurrent refetch retry, cached & uncached
//! timeouts, stale-if-error 10-minute window, malformed cached set recovery & non-JWK entries,
//! kid-less stale vs fresh refresh failure, unknown-kid joining in-flight refetch across expiry,
//! slow failure crossing max-stale, late-landing key set races (all variants), non-stale
//! `get_jwks`/`validate_token`, outage errors without introspection fall-through, and remote
//! introspection with RFC 9068 `typ: "at+jwt"` against real local `axum` servers.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use better_auth_oauth2::error::{JoseError, OAuth2Error};
use better_auth_oauth2::jws::{
    Jwk, JwtHeader, RawJwks, SigningKeyMaterial, generate_jwk_keypair, sign_jws,
};
use better_auth_oauth2::validate_authorization_code::{
    ValidateTokenOptions, validate_token, validate_token_with_cache,
};
use better_auth_oauth2::verify::{
    AccessTokenJwtVerifyOptions, JwksCache, JwksCacheKey, JwksFetchCallbackError, JwksFetchFn,
    JwksSource, ResourceRequestInput, VerifyAccessTokenOptions, VerifyAccessTokenRemote,
    VerifyAccessTokenRequestOptions, VerifyJwsAccessTokenOptions, create_insufficient_scope_error,
    get_jwks, is_insufficient_scope_error, verify_access_token_request, verify_bearer_token,
    verify_jws_access_token,
};
use chrono::Utc;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "https://api.example.com/v1";

struct TestKey {
    priv_jwk: Jwk,
    pub_jwk: Jwk,
    kid: String,
    alg: String,
}

fn new_key(kid: &str) -> TestKey {
    let (priv_jwk, mut pub_jwk) = generate_jwk_keypair("ES256").unwrap();
    pub_jwk.kid = Some(kid.to_string());
    pub_jwk.alg = Some("ES256".to_string());
    TestKey {
        priv_jwk,
        pub_jwk,
        kid: kid.to_string(),
        alg: "ES256".to_string(),
    }
}

fn new_key_with_alg(kid: &str, alg: &str) -> TestKey {
    let (priv_jwk, mut pub_jwk) = generate_jwk_keypair(alg).unwrap();
    pub_jwk.kid = Some(kid.to_string());
    pub_jwk.alg = Some(alg.to_string());
    TestKey {
        priv_jwk,
        pub_jwk,
        kid: kid.to_string(),
        alg: alg.to_string(),
    }
}

fn sign_token_with_alg(
    priv_jwk: &Jwk,
    alg: &str,
    kid: Option<&str>,
    extra: Map<String, Value>,
    exp_override: Option<i64>,
    typ: Option<&str>,
) -> String {
    let now = Utc::now().timestamp();
    let mut payload = Map::new();
    payload.insert("sub".into(), json!("user-123"));
    payload.insert("iss".into(), json!(ISSUER));
    payload.insert("aud".into(), json!(AUDIENCE));
    payload.insert("iat".into(), json!(now));
    payload.insert("exp".into(), json!(exp_override.unwrap_or(now + 3600)));
    for (k, v) in extra {
        payload.insert(k, v);
    }
    sign_jws(
        &JwtHeader {
            alg: Some(alg.to_string()),
            kid: kid.map(ToString::to_string),
            typ: typ.map(ToString::to_string),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(priv_jwk),
    )
    .unwrap()
}

fn sign_token(
    priv_jwk: &Jwk,
    kid: Option<&str>,
    extra: Map<String, Value>,
    exp_override: Option<i64>,
    typ: Option<&str>,
) -> String {
    sign_token_with_alg(priv_jwk, "ES256", kid, extra, exp_override, typ)
}

fn jwks_val(keys: &[Jwk]) -> RawJwks {
    RawJwks(json!({ "keys": keys }))
}

fn default_access_verify_opts() -> AccessTokenJwtVerifyOptions {
    AccessTokenJwtVerifyOptions::new(vec![ISSUER.to_string()], vec![AUDIENCE.to_string()])
}

fn base_verify_opts(
    jwks_fetch: Option<JwksFetchFn>,
    jwks_cache_key: Option<JwksCacheKey>,
    cache: Option<Arc<JwksCache>>,
) -> VerifyAccessTokenOptions {
    VerifyAccessTokenOptions {
        verify_options: default_access_verify_opts(),
        required_scopes: None,
        is_scope_satisfied: None,
        jwks_url: None,
        jwks_fetch,
        jwks_cache_key,
        remote_verify: None,
        cache,
    }
}

fn assert_unauthorized(err: OAuth2Error, expected_msg: &str) {
    match err {
        OAuth2Error::Unauthorized {
            message,
            error,
            error_description,
        } => {
            assert_eq!(message, expected_msg);
            assert_eq!(error.as_deref(), Some("invalid_token"));
            assert_eq!(error_description.as_deref(), Some(expected_msg));
        }
        other => panic!("expected Unauthorized({expected_msg}), got {other:?}"),
    }
}

async fn futures_join_all<F: std::future::Future>(futs: Vec<F>) -> Vec<F::Output> {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    struct All<F: std::future::Future> {
        futs: Vec<Option<Pin<Box<F>>>>,
        out: Vec<Option<F::Output>>,
    }
    impl<F: std::future::Future> std::future::Future for All<F> {
        type Output = Vec<F::Output>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = unsafe { self.get_unchecked_mut() };
            let mut done = true;
            for i in 0..this.futs.len() {
                if let Some(fut) = this.futs[i].as_mut() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(v) => {
                            this.out[i] = Some(v);
                            this.futs[i] = None;
                        }
                        Poll::Pending => done = false,
                    }
                }
            }
            if done {
                Poll::Ready(this.out.iter_mut().map(|o| o.take().unwrap()).collect())
            } else {
                Poll::Pending
            }
        }
    }
    let len = futs.len();
    All {
        futs: futs.into_iter().map(|f| Some(Box::pin(f))).collect(),
        out: (0..len).map(|_| None).collect(),
    }
    .await
}

/// Spawns a local axum JWKS server backed by a mutable response closure/state.
async fn spawn_dynamic_jwks_server(
    keys: Arc<Mutex<Vec<Jwk>>>,
    fail: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
) -> String {
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let keys = Arc::clone(&keys);
            let fail = Arc::clone(&fail);
            let hits = Arc::clone(&hits);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                if fail.load(Ordering::SeqCst) {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "upstream down").into_response();
                }
                let cur = keys.lock().unwrap().clone();
                axum::Json(json!({ "keys": cur })).into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/jwks")
}

#[tokio::test]
async fn scope_validation_and_insufficient_scope_errors() {
    let k = new_key("scope-k1");
    let pub_jwk = k.pub_jwk.clone();
    let jwks_fn: JwksFetchFn = Arc::new(move || {
        let j = pub_jwk.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });

    // Report every missing scope at once
    let mut extra = Map::new();
    extra.insert("scope".into(), json!("files:read"));
    let tok = sign_token(&k.priv_jwk, Some(&k.kid), extra, None, None);
    let mut opts = base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new()));
    opts.required_scopes = Some(vec![
        "files:read".into(),
        "files:write".into(),
        "files:delete".into(),
    ]);
    let err = verify_bearer_token(&tok, &opts).await.unwrap_err();
    match &err {
        OAuth2Error::InsufficientScope { scope, .. } => {
            assert_eq!(scope, "files:write files:delete");
        }
        other => panic!("expected InsufficientScope, got {other:?}"),
    }
    assert!(is_insufficient_scope_error(&err));

    // Positive & negative is_insufficient_scope_error checks
    let valid_err = create_insufficient_scope_error(&["files:write".into()], None).unwrap();
    assert!(is_insufficient_scope_error(&valid_err));
    assert_eq!(
        valid_err.to_string(),
        "access token is missing required scope: files:write"
    );
    assert!(!is_insufficient_scope_error(&OAuth2Error::unauthorized(
        "insufficient_scope"
    )));
    assert!(!is_insufficient_scope_error(
        &OAuth2Error::InternalServerError("insufficient_scope".into())
    ));
    assert!(!is_insufficient_scope_error(
        &OAuth2Error::InsufficientScope {
            scope: "files:write\"".into(),
            description: "bad".into(),
        }
    ));
    assert!(!is_insufficient_scope_error(
        &OAuth2Error::InsufficientScope {
            scope: String::new(),
            description: "empty".into(),
        }
    ));

    let boundary =
        create_insufficient_scope_error(&["files:write".into()], Some(" !#[]~")).unwrap();
    assert!(is_insufficient_scope_error(&boundary));
    assert_eq!(boundary.to_string(), " !#[]~");

    for bad_desc in ["", "bad \"quote\"", "bad\\slash", "bad\r\ncontrol", "café"] {
        assert!(
            create_insufficient_scope_error(&["files:write".into()], Some(bad_desc)).is_err(),
            "bad_desc={bad_desc:?}"
        );
    }

    // Invalid required scopes rejected before verification / fetch
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_calls);
    let counting_fn: JwksFetchFn = Arc::new(move || {
        fc.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(None) })
    });
    let mut bad_scope_opts = base_verify_opts(Some(counting_fn), None, Some(JwksCache::new()));
    bad_scope_opts.required_scopes = Some(vec!["files:read invalid".into()]);
    assert!(
        verify_bearer_token("not-a-jwt", &bad_scope_opts)
            .await
            .unwrap_err()
            .to_string()
            .contains("invalid required scope")
    );
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);

    assert!(
        verify_access_token_request(
            &ResourceRequestInput {
                authorization_header: None,
                dpop_proof_jwt: None,
                method: "GET".into(),
                url: AUDIENCE.into(),
            },
            &VerifyAccessTokenRequestOptions {
                base: bad_scope_opts,
                dpop: None,
            },
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("invalid required scope")
    );

    // M3: Empty issuer or empty audience fails closed
    let mut empty_iss = base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new()));
    empty_iss.verify_options.issuer = vec![];
    assert!(matches!(
        verify_bearer_token(&tok, &empty_iss).await.unwrap_err(),
        OAuth2Error::InvalidConfig(_)
    ));
    let mut empty_aud = base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new()));
    empty_aud.verify_options.audience = vec![String::new()];
    assert!(matches!(
        verify_bearer_token(&tok, &empty_aud).await.unwrap_err(),
        OAuth2Error::InvalidConfig(_)
    ));

    // Malformed scope claim rejected as invalid_token
    for bad_scope in [json!(null), json!([]), json!({ "read": true }), json!(42)] {
        let mut ex = Map::new();
        ex.insert("scope".into(), bad_scope);
        let t = sign_token(&k.priv_jwk, Some(&k.kid), ex, None, None);
        let err = verify_bearer_token(
            &t,
            &base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new())),
        )
        .await
        .unwrap_err();
        assert_unauthorized(err, "access token scope claim is invalid");
    }

    // Absent scope claim -> empty set -> insufficient_scope
    let t_no_scope = sign_token(&k.priv_jwk, Some(&k.kid), Map::new(), None, None);
    let mut opts_req = base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new()));
    opts_req.required_scopes = Some(vec!["files:read".into()]);
    let err = verify_bearer_token(&t_no_scope, &opts_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InsufficientScope { ref scope, .. } if scope == "files:read")
    );

    // Empty-string `azp` must NOT populate `client_id`
    let mut ex_empty_azp = Map::new();
    ex_empty_azp.insert("azp".into(), json!(""));
    let t_empty_azp = sign_token(&k.priv_jwk, Some(&k.kid), ex_empty_azp, None, None);
    let payload = verify_bearer_token(
        &t_empty_azp,
        &base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new())),
    )
    .await
    .unwrap();
    assert!(payload.get("client_id").is_none());

    // Custom matcher receives deduplicated granted scopes
    let mut ex_dup = Map::new();
    ex_dup.insert("scope".into(), json!("files:read files:read files:write"));
    let t_dup = sign_token(&k.priv_jwk, Some(&k.kid), ex_dup, None, None);
    let mut opts_custom = base_verify_opts(Some(jwks_fn.clone()), None, Some(JwksCache::new()));
    opts_custom.required_scopes = Some(vec!["files".into()]);
    opts_custom.is_scope_satisfied = Some(Arc::new(|req, granted| {
        granted.len() == 2 && granted.iter().any(|s| s.starts_with(&format!("{req}:")))
    }));
    let payload = verify_bearer_token(&t_dup, &opts_custom).await.unwrap();
    assert_eq!(payload["sub"], "user-123");

    // Default exact scope membership rejects prefix
    let mut opts_exact = base_verify_opts(Some(jwks_fn), None, Some(JwksCache::new()));
    opts_exact.required_scopes = Some(vec!["files".into()]);
    assert!(matches!(
        verify_bearer_token(&t_dup, &opts_exact).await.unwrap_err(),
        OAuth2Error::InsufficientScope { ref scope, .. } if scope == "files"
    ));

    // CRLF injection in required scopes rejected
    opts_exact.required_scopes = Some(vec!["files:read\r\nX-Test: injected".into()]);
    assert!(
        verify_bearer_token(&t_dup, &opts_exact)
            .await
            .unwrap_err()
            .to_string()
            .contains("invalid required scope")
    );
}

#[tokio::test]
async fn jose_error_translation_kidless_and_expired_tokens() {
    let k1 = new_key("k1");
    let k2 = new_key("k2");

    // Wrong audience -> unauthorized
    let mut ex_aud = Map::new();
    ex_aud.insert("aud".into(), json!("https://api.example.com/other"));
    let t_aud = sign_token(&k1.priv_jwk, Some(&k1.kid), ex_aud, None, None);
    let p1 = k1.pub_jwk.clone();
    let f1: JwksFetchFn = Arc::new(move || {
        let j = p1.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });
    assert_unauthorized(
        verify_bearer_token(
            &t_aud,
            &base_verify_opts(Some(f1.clone()), None, Some(JwksCache::new())),
        )
        .await
        .unwrap_err(),
        "invalid access token",
    );

    // Signature mismatch with matching kid -> unauthorized
    let t_sig = sign_token(&k1.priv_jwk, Some(&k1.kid), Map::new(), None, None);
    let mut wrong_pub = k2.pub_jwk.clone();
    wrong_pub.kid = Some(k1.kid.clone());
    let f_wrong: JwksFetchFn = Arc::new(move || {
        let j = wrong_pub.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });
    assert_unauthorized(
        verify_bearer_token(
            &t_sig,
            &base_verify_opts(Some(f_wrong), None, Some(JwksCache::new())),
        )
        .await
        .unwrap_err(),
        "invalid access token",
    );

    // No matching key -> unauthorized
    let p2 = k2.pub_jwk.clone();
    let f2: JwksFetchFn = Arc::new(move || {
        let j = p2.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });
    assert_unauthorized(
        verify_bearer_token(
            &t_sig,
            &base_verify_opts(Some(f2), None, Some(JwksCache::new())),
        )
        .await
        .unwrap_err(),
        "invalid access token",
    );

    // Kid-less JWS verifies
    let t_kidless = sign_token(&k1.priv_jwk, None, Map::new(), None, None);
    let payload = verify_bearer_token(
        &t_kidless,
        &base_verify_opts(Some(f1.clone()), None, Some(JwksCache::new())),
    )
    .await
    .unwrap();
    assert_eq!(payload["sub"], "user-123");

    // Empty-string `kid` treated as absent (verifies against single key in set)
    let t_empty_kid = sign_token(&k1.priv_jwk, Some(""), Map::new(), None, None);
    let payload = verify_bearer_token(
        &t_empty_kid,
        &base_verify_opts(Some(f1.clone()), None, Some(JwksCache::new())),
    )
    .await
    .unwrap();
    assert_eq!(payload["sub"], "user-123");

    // Expired token -> "token expired"
    let t_exp = sign_token(
        &k1.priv_jwk,
        Some(&k1.kid),
        Map::new(),
        Some(Utc::now().timestamp() - 60),
        None,
    );
    assert_unauthorized(
        verify_bearer_token(
            &t_exp,
            &base_verify_opts(Some(f1), None, Some(JwksCache::new())),
        )
        .await
        .unwrap_err(),
        "token expired",
    );

    // Malformed JWKS (`{"keys": {}}`) stays JoseError::JwksInvalid (infrastructure error)
    let f_bad_jwks: JwksFetchFn =
        Arc::new(|| Box::pin(async { Ok(Some(RawJwks(json!({ "keys": {} })))) }));
    let err = verify_bearer_token(
        &t_sig,
        &base_verify_opts(Some(f_bad_jwks), None, Some(JwksCache::new())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OAuth2Error::Jose(JoseError::JwksInvalid(_))));
}

#[tokio::test]
async fn jwks_cache_isolation_same_kid_ttl_rotation_function_sources_and_sanitization() {
    let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clk = Arc::clone(&clock_ms);
    let cache = JwksCache::with_clock(Arc::new(move || clk.load(Ordering::SeqCst)));

    // 1. Issuer isolation with colliding kid via real axum URLs
    let key_a = new_key("shared-kid");
    let key_b = new_key("shared-kid");
    let pub_a = key_a.pub_jwk.clone();
    let pub_b = key_b.pub_jwk.clone();

    let app = Router::new()
        .route(
            "/a/jwks",
            get(move || {
                let j = pub_a.clone();
                async move { axum::Json(json!({ "keys": [j] })) }
            }),
        )
        .route(
            "/b/jwks",
            get(move || {
                let j = pub_b.clone();
                async move { axum::Json(json!({ "keys": [j] })) }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut ex_b = Map::new();
    ex_b.insert("iss".into(), json!("https://issuer-b.example.com"));
    ex_b.insert("aud".into(), json!("https://issuer-b.example.com"));
    let tok_b = sign_token(&key_b.priv_jwk, Some("shared-kid"), ex_b, None, None);
    let mut opts_b = base_verify_opts(None, None, Some(Arc::clone(&cache)));
    opts_b.jwks_url = Some(format!("{base}/b/jwks"));
    opts_b.verify_options = AccessTokenJwtVerifyOptions::new(
        vec!["https://issuer-b.example.com".into()],
        vec!["https://issuer-b.example.com".into()],
    );
    assert_eq!(
        verify_bearer_token(&tok_b, &opts_b).await.unwrap()["iss"],
        "https://issuer-b.example.com"
    );

    // Token signed with B's key carrying A's claims & colliding kid must fail against A's JWKS
    let tok_b_as_a = sign_token(&key_b.priv_jwk, Some("shared-kid"), Map::new(), None, None);
    let mut opts_a = base_verify_opts(None, None, Some(Arc::clone(&cache)));
    opts_a.jwks_url = Some(format!("{base}/a/jwks"));
    assert_unauthorized(
        verify_bearer_token(&tok_b_as_a, &opts_a).await.unwrap_err(),
        "invalid access token",
    );

    // 2. Rotated key with SAME kid after cache TTL expires (URL source)
    let rot_old = new_key("rotating-kid");
    let rot_new = new_key("rotating-kid");
    let rot_keys = Arc::new(Mutex::new(vec![rot_old.pub_jwk.clone()]));
    let rot_fail = Arc::new(AtomicBool::new(false));
    let rot_hits = Arc::new(AtomicUsize::new(0));
    let rot_url = spawn_dynamic_jwks_server(
        Arc::clone(&rot_keys),
        Arc::clone(&rot_fail),
        Arc::clone(&rot_hits),
    )
    .await;

    let mut rot_opts = base_verify_opts(None, None, Some(Arc::clone(&cache)));
    rot_opts.jwks_url = Some(rot_url.clone());

    let old_tok = sign_token(
        &rot_old.priv_jwk,
        Some("rotating-kid"),
        Map::new(),
        None,
        None,
    );
    assert_eq!(
        verify_bearer_token(&old_tok, &rot_opts).await.unwrap()["sub"],
        "user-123"
    );
    // Rotate key material while keeping the exact same kid
    *rot_keys.lock().unwrap() = vec![rot_new.pub_jwk.clone()];
    // Advance clock 6 minutes (past 5-min TTL)
    clock_ms.fetch_add(6 * 60 * 1000, Ordering::SeqCst);
    assert_unauthorized(
        verify_bearer_token(&old_tok, &rot_opts).await.unwrap_err(),
        "invalid access token",
    );
    let new_tok = sign_token(
        &rot_new.priv_jwk,
        Some("rotating-kid"),
        Map::new(),
        None,
        None,
    );
    assert_eq!(
        verify_bearer_token(&new_tok, &rot_opts).await.unwrap()["sub"],
        "user-123"
    );
    assert_eq!(rot_hits.load(Ordering::SeqCst), 2);

    // 3. Kid-less invalid tokens do NOT repeatedly refetch fresh JWKS source (URL source)
    let kl_valid = new_key("kl-valid");
    let kl_invalid = new_key("kl-invalid");
    let kl_keys = Arc::new(Mutex::new(vec![kl_valid.pub_jwk.clone()]));
    let kl_hits = Arc::new(AtomicUsize::new(0));
    let kl_url = spawn_dynamic_jwks_server(
        Arc::clone(&kl_keys),
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&kl_hits),
    )
    .await;
    let kl_cache = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clock_ms);
        move || c.load(Ordering::SeqCst)
    }));
    let valid_kl_tok = sign_token(&kl_valid.priv_jwk, None, Map::new(), None, None);
    let invalid_kl_tok = sign_token(&kl_invalid.priv_jwk, None, Map::new(), None, None);
    assert_eq!(
        verify_jws_access_token(
            &valid_kl_tok,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Url(kl_url.clone()),
                jwks_cache_key: None,
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&kl_cache)),
            }
        )
        .await
        .unwrap()["sub"],
        "user-123"
    );
    assert!(
        verify_jws_access_token(
            &invalid_kl_tok,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Url(kl_url.clone()),
                jwks_cache_key: None,
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&kl_cache)),
            }
        )
        .await
        .is_err()
    );
    assert!(
        verify_jws_access_token(
            &invalid_kl_tok,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Url(kl_url.clone()),
                jwks_cache_key: None,
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&kl_cache)),
            }
        )
        .await
        .is_err()
    );
    assert_eq!(kl_hits.load(Ordering::SeqCst), 2);

    // 4. Function source without cache key is invoked every time and does not pollute URL cache
    let fn_cache = JwksCache::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let pub_a2 = key_a.pub_jwk.clone();
    let fn_src: JwksFetchFn = Arc::new(move || {
        c.fetch_add(1, Ordering::SeqCst);
        let j = pub_a2.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });
    let tok_a = sign_token(&key_a.priv_jwk, Some("shared-kid"), Map::new(), None, None);
    for _ in 0..3 {
        verify_jws_access_token(
            &tok_a,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Function(fn_src.clone()),
                jwks_cache_key: None,
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&fn_cache)),
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(fn_cache.url_entry_count(), 0);

    // 5. Function source WITH jwksCacheKey caches across calls and isolates by key
    let ck_a = JwksCacheKey::new();
    let ck_b = JwksCacheKey::new();
    let count_a = Arc::new(AtomicUsize::new(0));
    let count_b = Arc::new(AtomicUsize::new(0));
    let ca = Arc::clone(&count_a);
    let cb = Arc::clone(&count_b);
    let pa = key_a.pub_jwk.clone();
    let pb = key_b.pub_jwk.clone();
    let fa: JwksFetchFn = Arc::new(move || {
        ca.fetch_add(1, Ordering::SeqCst);
        let j = pa.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });
    let fb: JwksFetchFn = Arc::new(move || {
        cb.fetch_add(1, Ordering::SeqCst);
        let j = pb.clone();
        Box::pin(async move { Ok(Some(jwks_val(&[j]))) })
    });

    for _ in 0..3 {
        verify_jws_access_token(
            &tok_a,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Function(fa.clone()),
                jwks_cache_key: Some(ck_a),
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&cache)),
            },
        )
        .await
        .unwrap();
    }
    let tok_b2 = sign_token(&key_b.priv_jwk, Some("shared-kid"), Map::new(), None, None);
    verify_jws_access_token(
        &tok_b2,
        VerifyJwsAccessTokenOptions {
            jwks_source: JwksSource::Function(fb.clone()),
            jwks_cache_key: Some(ck_b),
            verify_options: default_access_verify_opts(),
            cache: Some(Arc::clone(&cache)),
        },
    )
    .await
    .unwrap();
    assert_eq!(count_a.load(Ordering::SeqCst), 1);
    assert_eq!(count_b.load(Ordering::SeqCst), 1);

    // 6. Network TypeError sanitized; custom errors preserved
    let net_err_fn: JwksFetchFn = Arc::new(|| {
        Box::pin(async {
            Err(JwksFetchCallbackError::NetworkTypeError(
                "fetch failed for https://internal.example/private-jwks".into(),
            ))
        })
    });
    let err = verify_jws_access_token(
        &tok_a,
        VerifyJwsAccessTokenOptions {
            jwks_source: JwksSource::Function(net_err_fn),
            jwks_cache_key: None,
            verify_options: default_access_verify_opts(),
            cache: Some(Arc::clone(&cache)),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.to_string(), "JWKS fetch failed");

    let custom_err_fn: JwksFetchFn = Arc::new(|| {
        Box::pin(async {
            Err(JwksFetchCallbackError::Other(
                "custom JWKS provider failed".into(),
            ))
        })
    });
    let err = verify_jws_access_token(
        &tok_a,
        VerifyJwsAccessTokenOptions {
            jwks_source: JwksSource::Function(custom_err_fn),
            jwks_cache_key: None,
            verify_options: default_access_verify_opts(),
            cache: Some(Arc::clone(&cache)),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.to_string(), "custom JWKS provider failed");
}

#[tokio::test]
async fn refetch_cooldown_singleflight_and_kidless_retry_for_both_url_and_function_sources() {
    for use_url in [true, false] {
        let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
        let clk = Arc::clone(&clock_ms);
        let cache =
            JwksCache::with_clock_and_timeout(Arc::new(move || clk.load(Ordering::SeqCst)), 200);

        let orig = new_key("orig");
        let keys_state = Arc::new(Mutex::new(vec![orig.pub_jwk.clone()]));
        let fetches = Arc::new(AtomicUsize::new(0));
        let ck = JwksCacheKey::new();

        let source = if use_url {
            let url = spawn_dynamic_jwks_server(
                Arc::clone(&keys_state),
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&fetches),
            )
            .await;
            JwksSource::Url(url)
        } else {
            let ks = Arc::clone(&keys_state);
            let fc = Arc::clone(&fetches);
            JwksSource::Function(Arc::new(move || {
                fc.fetch_add(1, Ordering::SeqCst);
                let cur = ks.lock().unwrap().clone();
                Box::pin(async move { Ok(Some(jwks_val(&cur))) })
            }))
        };
        let opt_ck = if use_url { None } else { Some(ck) };

        let verify_tok = |tok: String| {
            let src = source.clone();
            let c = Arc::clone(&cache);
            async move {
                verify_jws_access_token(
                    &tok,
                    VerifyJwsAccessTokenOptions {
                        jwks_source: src,
                        jwks_cache_key: opt_ck,
                        verify_options: default_access_verify_opts(),
                        cache: Some(c),
                    },
                )
                .await
            }
        };

        // 1. Seed cache
        verify_tok(sign_token(
            &orig.priv_jwk,
            Some("orig"),
            Map::new(),
            None,
            None,
        ))
        .await
        .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "use_url={use_url}");

        // 2. 10 made-up kids -> at most 1 refetch during cooldown (2 fetches total)
        let forger = new_key("forger");
        for i in 0..10 {
            let t = sign_token(
                &forger.priv_jwk,
                Some(&format!("made-up-{i}")),
                Map::new(),
                None,
                None,
            );
            assert_eq!(
                verify_tok(t).await.unwrap_err().jose_code(),
                Some("ERR_JWKS_NO_MATCHING_KEY"),
                "use_url={use_url}"
            );
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "use_url={use_url}");

        // 3. Newly published kid fails during cooldown, succeeds after 30s cooldown (3 fetches)
        let rotated = new_key("rotated");
        *keys_state.lock().unwrap() = vec![rotated.pub_jwk.clone()];
        let rot_tok = sign_token(&rotated.priv_jwk, Some("rotated"), Map::new(), None, None);
        assert_eq!(
            verify_tok(rot_tok.clone()).await.unwrap_err().jose_code(),
            Some("ERR_JWKS_NO_MATCHING_KEY")
        );
        clock_ms.fetch_add(30_000, Ordering::SeqCst);
        // 5 concurrent verifications share ONE refetch!
        let handles = (0..5).map(|_| verify_tok(rot_tok.clone())).collect();
        for res in futures_join_all(handles).await {
            assert_eq!(res.unwrap()["sub"], "user-123");
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 3, "use_url={use_url}");

        // 4. Kid-less token retries against a set refetched meanwhile by another concurrent request
        let rotated2 = new_key("rotated-2");
        *keys_state.lock().unwrap() = vec![rotated2.pub_jwk.clone()];
        clock_ms.fetch_add(30_000, Ordering::SeqCst);
        let tok_without_kid = sign_token(&rotated2.priv_jwk, None, Map::new(), None, None);
        let tok_with_kid = sign_token(
            &rotated2.priv_jwk,
            Some("rotated-2"),
            Map::new(),
            None,
            None,
        );
        let results =
            futures_join_all(vec![verify_tok(tok_without_kid), verify_tok(tok_with_kid)]).await;
        assert_eq!(results[0].as_ref().unwrap()["sub"], "user-123");
        assert_eq!(results[1].as_ref().unwrap()["sub"], "user-123");
        assert_eq!(fetches.load(Ordering::SeqCst), 4, "use_url={use_url}");
    }
}

#[tokio::test]
async fn timeouts_for_both_cached_and_uncached_sources() {
    for is_cached in [true, false] {
        let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
        let clk = Arc::clone(&clock_ms);
        let cache =
            JwksCache::with_clock_and_timeout(Arc::new(move || clk.load(Ordering::SeqCst)), 80);

        let key = new_key("timeout-k");
        let tok = sign_token(&key.priv_jwk, Some("timeout-k"), Map::new(), None, None);
        let call_num = Arc::new(AtomicUsize::new(0));
        let cn = Arc::clone(&call_num);
        let p_ok = key.pub_jwk.clone();
        let hanging_fn: JwksFetchFn = Arc::new(move || {
            let n = cn.fetch_add(1, Ordering::SeqCst);
            let j = p_ok.clone();
            Box::pin(async move {
                if n == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(Some(jwks_val(&[j])))
            })
        });
        let ck = if is_cached {
            Some(JwksCacheKey::new())
        } else {
            None
        };

        let err = verify_jws_access_token(
            &tok,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Function(hanging_fn.clone()),
                jwks_cache_key: ck,
                verify_options: default_access_verify_opts(),
                cache: Some(Arc::clone(&cache)),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.jose_code(), Some("ERR_JWKS_TIMEOUT"));

        // Advance past timeout lease so replacement fetch runs
        clock_ms.fetch_add(81, Ordering::SeqCst);
        let ok = verify_jws_access_token(
            &tok,
            VerifyJwsAccessTokenOptions {
                jwks_source: JwksSource::Function(hanging_fn),
                jwks_cache_key: ck,
                verify_options: default_access_verify_opts(),
                cache: Some(cache),
            },
        )
        .await
        .unwrap();
        assert_eq!(ok["sub"], "user-123");
        assert_eq!(call_num.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn kidless_token_with_late_landing_set_while_replacement_in_flight() {
    // Port of: "should verify a token without kid when a late fetch's set has/lacks its key
    // while a replacement is in flight"
    for late_has_key in [true, false] {
        let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
        let clk = Arc::clone(&clock_ms);
        let cache =
            JwksCache::with_clock_and_timeout(Arc::new(move || clk.load(Ordering::SeqCst)), 120);

        let original = new_key("orig");
        let rotated = new_key("rot");
        let orig_tok = sign_token(&original.priv_jwk, Some("orig"), Map::new(), None, None);
        let with_kid = sign_token(&rotated.priv_jwk, Some("rot"), Map::new(), None, None);
        let without_kid = sign_token(&rotated.priv_jwk, None, Map::new(), None, None);

        let (late_tx, late_rx) = oneshot::channel::<RawJwks>();
        let (rep_tx, rep_rx) = oneshot::channel::<RawJwks>();
        let late_rx = Arc::new(Mutex::new(Some(late_rx)));
        let rep_rx = Arc::new(Mutex::new(Some(rep_rx)));
        let call_n = Arc::new(AtomicUsize::new(0));
        let orig_pub = original.pub_jwk.clone();

        let fn_src: JwksFetchFn = {
            let call_n = Arc::clone(&call_n);
            let late_rx = Arc::clone(&late_rx);
            let rep_rx = Arc::clone(&rep_rx);
            Arc::new(move || {
                let n = call_n.fetch_add(1, Ordering::SeqCst);
                let op = orig_pub.clone();
                let lrx = Arc::clone(&late_rx);
                let rrx = Arc::clone(&rep_rx);
                Box::pin(async move {
                    match n {
                        0 => Ok(Some(jwks_val(&[op]))),
                        1 => {
                            let rx = lrx.lock().unwrap().take().unwrap();
                            Ok(Some(rx.await.unwrap()))
                        }
                        _ => {
                            let rx = rrx.lock().unwrap().take().unwrap();
                            Ok(Some(rx.await.unwrap()))
                        }
                    }
                })
            })
        };
        let ck = JwksCacheKey::new();
        let make_opts = || VerifyJwsAccessTokenOptions {
            jwks_source: JwksSource::Function(fn_src.clone()),
            jwks_cache_key: Some(ck),
            verify_options: default_access_verify_opts(),
            cache: Some(Arc::clone(&cache)),
        };

        // 1. Seed cache with original key
        verify_jws_access_token(&orig_tok, make_opts())
            .await
            .unwrap();

        // 2. First refetch starts for `with_kid` and stays in flight
        let first_handle = tokio::spawn({
            let tok = with_kid.clone();
            let opts = make_opts();
            async move { verify_jws_access_token(&tok, opts).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 3. Advance clock past cooldown + timeout lease so a replacement fetch starts
        clock_ms.fetch_add(31_000, Ordering::SeqCst);
        let second_handle = tokio::spawn({
            let tok = with_kid.clone();
            let opts = make_opts();
            async move { verify_jws_access_token(&tok, opts).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 4. Now late fetch lands with either `rotated` or `original` while replacement is still in flight
        let late_key = if late_has_key {
            rotated.pub_jwk.clone()
        } else {
            original.pub_jwk.clone()
        };
        let _ = late_tx.send(jwks_val(&[late_key]));

        // 5. Kid-less verification runs: if late set had the key, it must complete
        //    BEFORE the replacement fetch is released; if late set lacked it, it waits
        //    for the replacement fetch.
        let without_kid_handle = tokio::spawn({
            let tok = without_kid.clone();
            let opts = make_opts();
            async move { verify_jws_access_token(&tok, opts).await }
        });

        let wk_res = if late_has_key {
            let res = tokio::time::timeout(Duration::from_secs(2), without_kid_handle)
                .await
                .expect("kidless verification must complete from late-landing set without waiting for replacement")
                .unwrap();
            let _ = rep_tx.send(jwks_val(std::slice::from_ref(&rotated.pub_jwk)));
            res
        } else {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = rep_tx.send(jwks_val(std::slice::from_ref(&rotated.pub_jwk)));
            without_kid_handle.await.unwrap()
        };
        assert_eq!(wk_res.unwrap()["sub"], "user-123");

        let first_res = first_handle.await.unwrap();
        let second_res = second_handle.await.unwrap();
        if late_has_key {
            assert_eq!(first_res.unwrap()["sub"], "user-123");
        } else {
            assert_eq!(
                first_res.unwrap_err().jose_code(),
                Some("ERR_JWKS_NO_MATCHING_KEY")
            );
        }
        assert_eq!(second_res.unwrap()["sub"], "user-123");
    }
}

#[tokio::test]
async fn stale_if_error_malformed_recovery_non_jwk_entries_kidless_and_joining_refetch() {
    // 1. Basic stale-if-error window, cooldown, unknown kid, and max-stale expiry
    let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clk = Arc::clone(&clock_ms);
    let cache =
        JwksCache::with_clock_and_timeout(Arc::new(move || clk.load(Ordering::SeqCst)), 100);

    let key = new_key("stale-k1");
    let unknown_key = new_key("unknown-k2");
    let token = sign_token(&key.priv_jwk, Some("stale-k1"), Map::new(), None, None);
    let unknown_token = sign_token(
        &unknown_key.priv_jwk,
        Some("unknown-k2"),
        Map::new(),
        None,
        None,
    );

    let should_fail = Arc::new(AtomicBool::new(false));
    let fetches = Arc::new(AtomicUsize::new(0));
    let ck = JwksCacheKey::new();

    let fn_src: JwksFetchFn = {
        let sf = Arc::clone(&should_fail);
        let fc = Arc::clone(&fetches);
        let pk = key.pub_jwk.clone();
        Arc::new(move || {
            fc.fetch_add(1, Ordering::SeqCst);
            let fail = sf.load(Ordering::SeqCst);
            let j = pk.clone();
            Box::pin(async move {
                if fail {
                    Err(JwksFetchCallbackError::NetworkTypeError(
                        "fetch failed".into(),
                    ))
                } else {
                    Ok(Some(jwks_val(&[j])))
                }
            })
        })
    };

    let opts = base_verify_opts(Some(fn_src.clone()), Some(ck), Some(Arc::clone(&cache)));

    // Seed cache
    assert_eq!(
        verify_bearer_token(&token, &opts).await.unwrap()["sub"],
        "user-123"
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Past 5m TTL, within 10m max-stale; refetch fails -> serves stale!
    clock_ms.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    should_fail.store(true, Ordering::SeqCst);
    assert_eq!(
        verify_bearer_token(&token, &opts).await.unwrap()["sub"],
        "user-123"
    );
    // Inside cooldown -> no extra refetch
    assert_eq!(
        verify_bearer_token(&token, &opts).await.unwrap()["sub"],
        "user-123"
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Unknown kid inside cooldown stays outage error without extra fetch
    let err = verify_bearer_token(&unknown_token, &opts)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "JWKS fetch failed");
    assert_eq!(fetches.load(Ordering::SeqCst), 2);

    // Past 10m max-stale -> fails with JWKS fetch failed
    clock_ms.store(1_700_000_000_000 + 10 * 60 * 1000 + 1000, Ordering::SeqCst);
    let err = verify_bearer_token(&token, &opts).await.unwrap_err();
    assert_eq!(err.to_string(), "JWKS fetch failed");

    // 2. Malformed cached JWKS (`{"keys": {}}`) recovers when refetched after TTL
    let clk2 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache2 = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clk2);
        move || c.load(Ordering::SeqCst)
    }));
    let step = Arc::new(AtomicUsize::new(0));
    let pk2 = key.pub_jwk.clone();
    let recover_fn: JwksFetchFn = {
        let st = Arc::clone(&step);
        Arc::new(move || {
            let n = st.fetch_add(1, Ordering::SeqCst);
            let j = pk2.clone();
            Box::pin(async move {
                if n == 0 {
                    Ok(Some(RawJwks(json!({ "keys": {} }))))
                } else {
                    Ok(Some(jwks_val(&[j])))
                }
            })
        })
    };
    let ck2 = JwksCacheKey::new();
    let opts2 = base_verify_opts(Some(recover_fn), Some(ck2), Some(Arc::clone(&cache2)));
    assert!(verify_bearer_token(&token, &opts2).await.is_err());
    clk2.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    assert_eq!(
        verify_bearer_token(&token, &opts2).await.unwrap()["sub"],
        "user-123"
    );

    // 3. Expired set with non-JWK entries (`{"keys": [null, 42]}`):
    //    first fails ERR_JWKS_INVALID; after TTL when refetch fails, reports outage error (NOT Unauthorized)
    let clk3 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache3 = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clk3);
        move || c.load(Ordering::SeqCst)
    }));
    let step3 = Arc::new(AtomicUsize::new(0));
    let non_jwk_fn: JwksFetchFn = {
        let st = Arc::clone(&step3);
        Arc::new(move || {
            let n = st.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    Ok(Some(RawJwks(json!({ "keys": [null, 42] }))))
                } else {
                    Err(JwksFetchCallbackError::NetworkTypeError(
                        "fetch failed".into(),
                    ))
                }
            })
        })
    };
    let ck3 = JwksCacheKey::new();
    let opts3 = base_verify_opts(Some(non_jwk_fn), Some(ck3), Some(Arc::clone(&cache3)));
    let err1 = verify_bearer_token(&token, &opts3).await.unwrap_err();
    assert_eq!(err1.jose_code(), Some("ERR_JWKS_INVALID"));
    clk3.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    let err2 = verify_bearer_token(&token, &opts3).await.unwrap_err();
    assert!(matches!(err2, OAuth2Error::JwksFetchFailed(_)));
    assert_eq!(err2.to_string(), "JWKS fetch failed");
    assert_eq!(step3.load(Ordering::SeqCst), 2);

    // 4. Kid-less invalid token against stale set on refresh failure -> Unauthorized (NOT fetch failure)
    let clk4 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache4 = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clk4);
        move || c.load(Ordering::SeqCst)
    }));
    let fail4 = Arc::new(AtomicBool::new(false));
    let pk4 = key.pub_jwk.clone();
    let fn4: JwksFetchFn = {
        let f = Arc::clone(&fail4);
        Arc::new(move || {
            let fail = f.load(Ordering::SeqCst);
            let j = pk4.clone();
            Box::pin(async move {
                if fail {
                    Err(JwksFetchCallbackError::NetworkTypeError(
                        "fetch failed".into(),
                    ))
                } else {
                    Ok(Some(jwks_val(&[j])))
                }
            })
        })
    };
    let ck4 = JwksCacheKey::new();
    let opts4 = base_verify_opts(Some(fn4), Some(ck4), Some(Arc::clone(&cache4)));
    let valid_kl = sign_token(&key.priv_jwk, None, Map::new(), None, None);
    let invalid_kl = sign_token(&unknown_key.priv_jwk, None, Map::new(), None, None);
    assert_eq!(
        verify_bearer_token(&valid_kl, &opts4).await.unwrap()["sub"],
        "user-123"
    );
    clk4.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    fail4.store(true, Ordering::SeqCst);
    assert_unauthorized(
        verify_bearer_token(&invalid_kl, &opts4).await.unwrap_err(),
        "invalid access token",
    );

    // 5. Kid-less token only gets its own error while expired set is serving (fresh stays outage)
    let clk5 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache5 = JwksCache::with_clock_and_timeout(
        Arc::new({
            let c = Arc::clone(&clk5);
            move || c.load(Ordering::SeqCst)
        }),
        5_000,
    );
    let es_key = new_key_with_alg("es-k", "ES256");
    let ed_key = new_key_with_alg("ed-k", "EdDSA");
    let es_tok = sign_token_with_alg(&es_key.priv_jwk, &es_key.alg, None, Map::new(), None, None);
    let ed_tok = sign_token_with_alg(&ed_key.priv_jwk, &ed_key.alg, None, Map::new(), None, None);

    let refetch_notify = Arc::new(Notify::new());
    let fetches5 = Arc::new(AtomicUsize::new(0));
    let fn5: JwksFetchFn = {
        let fc = Arc::clone(&fetches5);
        let notify = Arc::clone(&refetch_notify);
        let pub_es = es_key.pub_jwk.clone();
        Arc::new(move || {
            let n = fc.fetch_add(1, Ordering::SeqCst);
            let notify = Arc::clone(&notify);
            let j = pub_es.clone();
            Box::pin(async move {
                if n == 0 {
                    Ok(Some(jwks_val(&[j])))
                } else {
                    notify.notified().await;
                    Err(JwksFetchCallbackError::NetworkTypeError(
                        "fetch failed".into(),
                    ))
                }
            })
        })
    };
    let ck5 = JwksCacheKey::new();
    let opts5 = base_verify_opts(Some(fn5), Some(ck5), Some(Arc::clone(&cache5)));
    assert_eq!(
        verify_bearer_token(&es_tok, &opts5).await.unwrap()["sub"],
        "user-123"
    );

    // 1s before expiry, incompatible kid-less token starts refetch
    clk5.fetch_add(5 * 60 * 1000 - 1_000, Ordering::SeqCst);
    let while_fresh = tokio::spawn({
        let tok = ed_tok.clone();
        let o = opts5.clone();
        async move { verify_bearer_token(&tok, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 2s later (past TTL, inside refetch cooldown), second kid-less token serves stale & joins refetch
    clk5.fetch_add(2_000, Ordering::SeqCst);
    let while_stale = tokio::spawn({
        let tok = ed_tok.clone();
        let o = opts5.clone();
        async move { verify_bearer_token(&tok, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    refetch_notify.notify_waiters();
    let fresh_err = while_fresh.await.unwrap().unwrap_err();
    let stale_err = while_stale.await.unwrap().unwrap_err();
    assert_eq!(fresh_err.to_string(), "JWKS fetch failed");
    assert_unauthorized(stale_err, "invalid access token");
    assert_eq!(fetches5.load(Ordering::SeqCst), 2);

    // 6. Joining an in-flight refetch for an unknown kid once the set has expired
    let clk6 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache6 = JwksCache::with_clock_and_timeout(
        Arc::new({
            let c = Arc::clone(&clk6);
            move || c.load(Ordering::SeqCst)
        }),
        5_000,
    );
    let old6 = new_key("old6");
    let new6 = new_key("new6");
    let old6_tok = sign_token(&old6.priv_jwk, Some("old6"), Map::new(), None, None);
    let new6_tok = sign_token(&new6.priv_jwk, Some("new6"), Map::new(), None, None);

    let notify6 = Arc::new(Notify::new());
    let fetches6 = Arc::new(AtomicUsize::new(0));
    let fn6: JwksFetchFn = {
        let fc = Arc::clone(&fetches6);
        let n6 = Arc::clone(&notify6);
        let po = old6.pub_jwk.clone();
        let pn = new6.pub_jwk.clone();
        Arc::new(move || {
            let n = fc.fetch_add(1, Ordering::SeqCst);
            let n6 = Arc::clone(&n6);
            let po = po.clone();
            let pn = pn.clone();
            Box::pin(async move {
                if n == 0 {
                    Ok(Some(jwks_val(&[po])))
                } else {
                    n6.notified().await;
                    Ok(Some(jwks_val(&[po, pn])))
                }
            })
        })
    };
    let ck6 = JwksCacheKey::new();
    let opts6 = base_verify_opts(Some(fn6), Some(ck6), Some(Arc::clone(&cache6)));
    assert_eq!(
        verify_bearer_token(&old6_tok, &opts6).await.unwrap()["sub"],
        "user-123"
    );

    clk6.fetch_add(5 * 60 * 1000 - 1_000, Ordering::SeqCst);
    let req1 = tokio::spawn({
        let tok = new6_tok.clone();
        let o = opts6.clone();
        async move { verify_bearer_token(&tok, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    clk6.fetch_add(2_000, Ordering::SeqCst);
    let req2 = tokio::spawn({
        let tok = new6_tok.clone();
        let o = opts6.clone();
        async move { verify_bearer_token(&tok, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    notify6.notify_waiters();
    assert_eq!(req1.await.unwrap().unwrap()["sub"], "user-123");
    assert_eq!(req2.await.unwrap().unwrap()["sub"], "user-123");
    assert_eq!(fetches6.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn slow_failure_crossing_max_stale_and_late_landing_key_set_races() {
    // 1. Slow failing fetch crossing max-stale window -> ERR_JWKS_TIMEOUT (no stale fallback)
    let clk = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache = JwksCache::with_clock_and_timeout(
        Arc::new({
            let c = Arc::clone(&clk);
            move || c.load(Ordering::SeqCst)
        }),
        80,
    );
    let key = new_key("max-stale-k");
    let tok = sign_token(&key.priv_jwk, Some("max-stale-k"), Map::new(), None, None);
    let calls = Arc::new(AtomicUsize::new(0));
    let fn_hang: JwksFetchFn = {
        let calls = Arc::clone(&calls);
        let pk = key.pub_jwk.clone();
        Arc::new(move || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let j = pk.clone();
            Box::pin(async move {
                if n == 0 {
                    Ok(Some(jwks_val(&[j])))
                } else {
                    std::future::pending::<()>().await;
                    unreachable!()
                }
            })
        })
    };
    let ck = JwksCacheKey::new();
    let opts = base_verify_opts(Some(fn_hang), Some(ck), Some(Arc::clone(&cache)));
    assert_eq!(
        verify_bearer_token(&tok, &opts).await.unwrap()["sub"],
        "user-123"
    );

    // 2s before max-stale expires; while fetch hangs and times out, advance clock by 5s past max-stale
    clk.store(1_700_000_000_000 + 10 * 60 * 1000 - 2_000, Ordering::SeqCst);
    let v_fut = verify_bearer_token(&tok, &opts);
    let tick_fut = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        clk.fetch_add(5_000, Ordering::SeqCst);
    };
    let (res, _) = tokio::join!(v_fut, tick_fut);
    assert_eq!(res.unwrap_err().jose_code(), Some("ERR_JWKS_TIMEOUT"));

    // 2. Keeps a newer key set available after an older refresh times out (PR #12722)
    let clk2 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache2 = JwksCache::with_clock_and_timeout(
        Arc::new({
            let c = Arc::clone(&clk2);
            move || c.load(Ordering::SeqCst)
        }),
        120,
    );
    let old_k = new_key("old-k");
    let cur_k = new_key("cur-k");
    let rot_k = new_key("rot-k");
    let old_t = sign_token(&old_k.priv_jwk, Some("old-k"), Map::new(), None, None);
    let cur_t = sign_token(&cur_k.priv_jwk, Some("cur-k"), Map::new(), None, None);
    let rot_t = sign_token(&rot_k.priv_jwk, Some("rot-k"), Map::new(), None, None);

    let step2 = Arc::new(AtomicUsize::new(0));
    let fn2: JwksFetchFn = {
        let st = Arc::clone(&step2);
        let po = old_k.pub_jwk.clone();
        let pc = cur_k.pub_jwk.clone();
        let pr = rot_k.pub_jwk.clone();
        Arc::new(move || {
            let n = st.fetch_add(1, Ordering::SeqCst);
            let (po, pc, pr) = (po.clone(), pc.clone(), pr.clone());
            Box::pin(async move {
                match n {
                    0 => Ok(Some(jwks_val(&[po]))),
                    1 => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                    2 => Ok(Some(jwks_val(&[po, pc]))),
                    _ => Ok(Some(jwks_val(&[po, pc, pr]))),
                }
            })
        })
    };
    let ck2 = JwksCacheKey::new();
    let opts2 = base_verify_opts(Some(fn2), Some(ck2), Some(Arc::clone(&cache2)));
    assert_eq!(
        verify_bearer_token(&old_t, &opts2).await.unwrap()["sub"],
        "user-123"
    );

    clk2.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    let old_v = tokio::spawn({
        let t = old_t.clone();
        let o = opts2.clone();
        async move { verify_bearer_token(&t, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Lease expires -> replacement fetch succeeds with [old, cur]
    clk2.fetch_add(121, Ordering::SeqCst);
    assert_eq!(
        verify_bearer_token(&cur_t, &opts2).await.unwrap()["sub"],
        "user-123"
    );
    assert_eq!(old_v.await.unwrap().unwrap()["sub"], "user-123");
    // Key-miss refresh for `rot_k` still works immediately (not blocked by older timeout)
    assert_eq!(
        verify_bearer_token(&rot_t, &opts2).await.unwrap()["sub"],
        "user-123"
    );

    // 3. Allows key-miss refresh after a newer fetch succeeds during failure cooldown (issue #12847)
    let clk3 = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache3 = JwksCache::with_clock_and_timeout(
        Arc::new({
            let c = Arc::clone(&clk3);
            move || c.load(Ordering::SeqCst)
        }),
        120,
    );
    let (newer_tx, newer_rx) = oneshot::channel::<RawJwks>();
    let newer_rx = Arc::new(Mutex::new(Some(newer_rx)));
    let step3 = Arc::new(AtomicUsize::new(0));
    let fn3: JwksFetchFn = {
        let st = Arc::clone(&step3);
        let nrx = Arc::clone(&newer_rx);
        let po = old_k.pub_jwk.clone();
        let pc = cur_k.pub_jwk.clone();
        let pr = rot_k.pub_jwk.clone();
        Arc::new(move || {
            let n = st.fetch_add(1, Ordering::SeqCst);
            let nrx = Arc::clone(&nrx);
            let (po, pc, pr) = (po.clone(), pc.clone(), pr.clone());
            Box::pin(async move {
                match n {
                    0 => Ok(Some(jwks_val(&[po]))),
                    1 => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                    2 => {
                        let rx = nrx.lock().unwrap().take().unwrap();
                        Ok(Some(rx.await.unwrap()))
                    }
                    _ => Ok(Some(jwks_val(&[pc, pr]))),
                }
            })
        })
    };
    let ck3 = JwksCacheKey::new();
    let opts3 = base_verify_opts(Some(fn3), Some(ck3), Some(Arc::clone(&cache3)));
    assert_eq!(
        verify_bearer_token(&old_t, &opts3).await.unwrap()["sub"],
        "user-123"
    );

    let expired_at = 1_700_000_000_000 + 5 * 60 * 1000 + 1_000;
    clk3.store(expired_at, Ordering::SeqCst);
    let old_v3 = tokio::spawn({
        let t = old_t.clone();
        let o = opts3.clone();
        async move { verify_bearer_token(&t, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Start newer fetch after lease expires, before first wait's timeout settles
    clk3.store(expired_at + 120, Ordering::SeqCst);
    let cur_v3 = tokio::spawn({
        let t = cur_t.clone();
        let o = opts3.clone();
        async move { verify_bearer_token(&t, &o).await }
    });
    // Wait for first request to time out and serve stale
    assert_eq!(old_v3.await.unwrap().unwrap()["sub"], "user-123");
    assert_eq!(step3.load(Ordering::SeqCst), 3);
    // Newer fetch now succeeds -> clears failed_refresh!
    let _ = newer_tx.send(jwks_val(std::slice::from_ref(&cur_k.pub_jwk)));
    assert_eq!(cur_v3.await.unwrap().unwrap()["sub"], "user-123");
    // Key-miss refresh for rotated key succeeds immediately
    assert_eq!(
        verify_bearer_token(&rot_t, &opts3).await.unwrap()["sub"],
        "user-123"
    );
    assert_eq!(step3.load(Ordering::SeqCst), 4);

    // 4 & 5. Slow refetch lands with rotated key (dropping `retired`) while 3rd fetch hangs:
    //   - When landed set is still fresh (fetched at T=9m, checked at T=9m58s): Unauthorized!
    //   - When landed set is already expired (fetched at T=5m01s, checked at T=10m03s): ERR_JWKS_TIMEOUT!
    for (slow_start_offset_ms, expect_timeout) in [
        (9 * 60 * 1000_u64, false),
        (5 * 60 * 1000 + 1_000_u64, true),
    ] {
        let clock_r = Arc::new(AtomicU64::new(1_700_000_000_000));
        let cache_r = JwksCache::with_clock_and_timeout(
            Arc::new({
                let c = Arc::clone(&clock_r);
                move || c.load(Ordering::SeqCst)
            }),
            150,
        );
        let retired = new_key("retired");
        let current = new_key("current");
        let retired_tok = sign_token(&retired.priv_jwk, Some("retired"), Map::new(), None, None);

        let (slow_tx, slow_rx) = oneshot::channel::<RawJwks>();
        let slow_rx = Arc::new(Mutex::new(Some(slow_rx)));
        let st = Arc::new(AtomicUsize::new(0));
        let ret_pub = retired.pub_jwk.clone();
        let race_fn: JwksFetchFn = {
            let st = Arc::clone(&st);
            let rx_slot = Arc::clone(&slow_rx);
            Arc::new(move || {
                let n = st.fetch_add(1, Ordering::SeqCst);
                let rp = ret_pub.clone();
                let rx_s = Arc::clone(&rx_slot);
                Box::pin(async move {
                    match n {
                        0 => Ok(Some(jwks_val(&[rp]))),
                        1 => {
                            let rx = rx_s.lock().unwrap().take().unwrap();
                            Ok(Some(rx.await.unwrap()))
                        }
                        _ => {
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    }
                })
            })
        };
        let ck_r = JwksCacheKey::new();
        let opts_r = base_verify_opts(Some(race_fn), Some(ck_r), Some(Arc::clone(&cache_r)));

        // Seed cache at T=0
        assert_eq!(
            verify_bearer_token(&retired_tok, &opts_r).await.unwrap()["sub"],
            "user-123"
        );

        // Slow refetch outlives timeout -> served from expired set
        clock_r.store(1_700_000_000_000 + slow_start_offset_ms, Ordering::SeqCst);
        assert_eq!(
            verify_bearer_token(&retired_tok, &opts_r).await.unwrap()["sub"],
            "user-123"
        );

        // Near end of window another refetch hangs, while slow refetch lands with rotated key
        clock_r.store(1_700_000_000_000 + 10 * 60 * 1000 - 2_000, Ordering::SeqCst);
        let verify_fut = verify_bearer_token(&retired_tok, &opts_r);
        let land_fut = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = slow_tx.send(jwks_val(std::slice::from_ref(&current.pub_jwk)));
            tokio::time::sleep(Duration::from_millis(20)).await;
            clock_r.fetch_add(5_000, Ordering::SeqCst);
        };
        let (res, _) = tokio::join!(verify_fut, land_fut);
        if expect_timeout {
            assert_eq!(res.unwrap_err().jose_code(), Some("ERR_JWKS_TIMEOUT"));
        } else {
            assert_unauthorized(res.unwrap_err(), "invalid access token");
        }
    }
}

#[tokio::test]
async fn non_stale_get_jwks_validate_token_and_outage_no_introspection_fallthrough() {
    let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clock_ms);
        move || c.load(Ordering::SeqCst)
    }));

    let key = new_key("nonstale-k1");
    let tok = sign_token(&key.priv_jwk, Some("nonstale-k1"), Map::new(), None, None);

    // 1. get_jwks fails on expired URL set without serving stale (3 fetches across initial + 2 failures)
    let keys_state = Arc::new(Mutex::new(vec![key.pub_jwk.clone()]));
    let fail_flag = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let url = spawn_dynamic_jwks_server(
        Arc::clone(&keys_state),
        Arc::clone(&fail_flag),
        Arc::clone(&hits),
    )
    .await;

    let initial = get_jwks(
        &tok,
        JwksSource::Url(url.clone()),
        None,
        Some(Arc::clone(&cache)),
    )
    .await
    .unwrap();
    assert_eq!(initial, jwks_val(std::slice::from_ref(&key.pub_jwk)));

    clock_ms.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    fail_flag.store(true, Ordering::SeqCst);
    assert!(
        get_jwks(
            &tok,
            JwksSource::Url(url.clone()),
            None,
            Some(Arc::clone(&cache))
        )
        .await
        .is_err()
    );
    assert!(
        get_jwks(
            &tok,
            JwksSource::Url(url.clone()),
            None,
            Some(Arc::clone(&cache))
        )
        .await
        .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // 2. get_jwks fails for in-process function source with custom error preserved
    let clk_fn = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache_fn = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clk_fn);
        move || c.load(Ordering::SeqCst)
    }));
    let ck_fn = JwksCacheKey::new();
    let step = Arc::new(AtomicUsize::new(0));
    let pk = key.pub_jwk.clone();
    let store_fn: JwksFetchFn = Arc::new(move || {
        let n = step.fetch_add(1, Ordering::SeqCst);
        let j = pk.clone();
        Box::pin(async move {
            if n == 0 {
                Ok(Some(jwks_val(&[j])))
            } else {
                Err(JwksFetchCallbackError::Other(
                    "key store unavailable".into(),
                ))
            }
        })
    });
    assert_eq!(
        get_jwks(
            &tok,
            JwksSource::Function(store_fn.clone()),
            Some(ck_fn),
            Some(Arc::clone(&cache_fn))
        )
        .await
        .unwrap(),
        jwks_val(std::slice::from_ref(&key.pub_jwk))
    );
    clk_fn.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    let err = get_jwks(
        &tok,
        JwksSource::Function(store_fn),
        Some(ck_fn),
        Some(cache_fn),
    )
    .await
    .unwrap_err();
    assert_eq!(err.to_string(), "key store unavailable");

    // 3. validate_token_with_cache fails when refetch of expired set fails (does not serve stale)
    let clk_vt = Arc::new(AtomicU64::new(1_700_000_000_000));
    let cache_vt = JwksCache::with_clock(Arc::new({
        let c = Arc::clone(&clk_vt);
        move || c.load(Ordering::SeqCst)
    }));
    let vt_fail = Arc::new(AtomicBool::new(false));
    let vt_url = spawn_dynamic_jwks_server(
        Arc::new(Mutex::new(vec![key.pub_jwk.clone()])),
        Arc::clone(&vt_fail),
        Arc::new(AtomicUsize::new(0)),
    )
    .await;
    let vt_opts = ValidateTokenOptions {
        issuer: Some(vec![ISSUER.into()]),
        audience: Some(vec![AUDIENCE.into()]),
        ..Default::default()
    };
    let ok = validate_token_with_cache(&tok, &vt_url, Some(vt_opts.clone()), Arc::clone(&cache_vt))
        .await
        .unwrap();
    assert_eq!(ok.payload["sub"], "user-123");
    clk_vt.fetch_add(5 * 60 * 1000 + 1, Ordering::SeqCst);
    vt_fail.store(true, Ordering::SeqCst);
    assert!(
        validate_token_with_cache(&tok, &vt_url, Some(vt_opts), cache_vt)
            .await
            .is_err()
    );

    // 4. Outage error does NOT fall through to remote introspection & stays outage in request path
    let introspect_hits = Arc::new(AtomicUsize::new(0));
    let ih = Arc::clone(&introspect_hits);
    let app = Router::new().route(
        "/oauth2/introspect",
        post(move || {
            let ih = Arc::clone(&ih);
            async move {
                ih.fetch_add(1, Ordering::SeqCst);
                axum::Json(
                    json!({ "active": true, "iss": ISSUER, "aud": AUDIENCE, "sub": "user-123" }),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let introspect_url = format!(
        "http://{}/oauth2/introspect",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let jwks_calls = Arc::new(AtomicUsize::new(0));
    let jc = Arc::clone(&jwks_calls);
    let outage_fn: JwksFetchFn = Arc::new(move || {
        jc.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(JwksFetchCallbackError::NetworkTypeError(
                "fetch failed for https://internal.example/private-jwks".into(),
            ))
        })
    });
    let mut outage_opts = base_verify_opts(Some(outage_fn), None, Some(JwksCache::new()));
    outage_opts.remote_verify = Some(VerifyAccessTokenRemote {
        introspect_url,
        client_id: "rs-client".into(),
        client_secret: "rs-secret-value".into(),
        force: false,
        allow_missing_audience: false,
    });
    // Also verify VerifyAccessTokenRemote Debug redaction
    let dbg_remote = format!("{:?}", outage_opts.remote_verify.as_ref().unwrap());
    assert!(!dbg_remote.contains("rs-secret-value"));
    assert!(dbg_remote.contains("[REDACTED]"));

    let err = verify_bearer_token(&tok, &outage_opts).await.unwrap_err();
    assert!(matches!(err, OAuth2Error::JwksFetchFailed(_)));
    assert_eq!(err.to_string(), "JWKS fetch failed");
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);
    assert_eq!(introspect_hits.load(Ordering::SeqCst), 0);

    // verify_access_token_request reports refused connection as outage error, not Unauthorized
    let req_err = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some(format!("Bearer {tok}")),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: AUDIENCE.into(),
        },
        &VerifyAccessTokenRequestOptions {
            base: outage_opts,
            dpop: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(req_err, OAuth2Error::JwksFetchFailed(_)));
    assert_eq!(req_err.to_string(), "JWKS fetch failed");
    assert_eq!(introspect_hits.load(Ordering::SeqCst), 0);

    // Failed refetch for kid-less token while cached set is fresh stays outage error
    let other_k = new_key("other-k");
    let valid_kl = sign_token(&key.priv_jwk, None, Map::new(), None, None);
    let other_kl = sign_token(&other_k.priv_jwk, None, Map::new(), None, None);
    type FetchOutcome = Result<Option<RawJwks>, JwksFetchCallbackError>;
    let queue: Arc<Mutex<VecDeque<FetchOutcome>>> = Arc::new(Mutex::new(VecDeque::from([
        Ok(Some(jwks_val(std::slice::from_ref(&key.pub_jwk)))),
        Err(JwksFetchCallbackError::NetworkTypeError(
            "fetch failed".into(),
        )),
    ])));
    let q_fn: JwksFetchFn = Arc::new(move || {
        let next = queue.lock().unwrap().pop_front().unwrap();
        Box::pin(async move { next })
    });
    let ck_q = JwksCacheKey::new();
    let q_opts = base_verify_opts(Some(q_fn), Some(ck_q), Some(JwksCache::new()));
    assert_eq!(
        verify_bearer_token(&valid_kl, &q_opts).await.unwrap()["sub"],
        "user-123"
    );
    let err = verify_bearer_token(&other_kl, &q_opts).await.unwrap_err();
    assert!(matches!(err, OAuth2Error::JwksFetchFailed(_)));
    assert_eq!(err.to_string(), "JWKS fetch failed");
}

#[tokio::test]
async fn remote_introspection_audience_and_rfc9068_typ_checks() {
    let key = new_key("at-k1");
    let pub_jwk = key.pub_jwk.clone();
    let introspect_body = Arc::new(Mutex::new(json!({ "active": false })));
    let ib = Arc::clone(&introspect_body);
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let introspect_hits = Arc::new(AtomicUsize::new(0));
    let jh = Arc::clone(&jwks_hits);
    let ih = Arc::clone(&introspect_hits);

    let app = Router::new()
        .route(
            "/jwks",
            get(move || {
                let jh = Arc::clone(&jh);
                let j = pub_jwk.clone();
                async move {
                    jh.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({ "keys": [j] }))
                }
            }),
        )
        .route(
            "/oauth2/introspect",
            post(move || {
                let ih = Arc::clone(&ih);
                let ib = Arc::clone(&ib);
                async move {
                    ih.fetch_add(1, Ordering::SeqCst);
                    let val = ib.lock().unwrap().clone();
                    axum::Json(val)
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let remote = VerifyAccessTokenRemote {
        introspect_url: format!("{base}/oauth2/introspect"),
        client_id: "rs-client".into(),
        client_secret: "rs-secret".into(),
        force: false,
        allow_missing_audience: false,
    };

    let make_opts =
        |remote_cfg: VerifyAccessTokenRemote, jwks_url: Option<String>, typ: Option<&str>| {
            let mut verify_options = default_access_verify_opts();
            verify_options.typ = typ.map(ToString::to_string);
            VerifyAccessTokenOptions {
                verify_options,
                required_scopes: None,
                is_scope_satisfied: None,
                jwks_url,
                jwks_fetch: None,
                jwks_cache_key: None,
                remote_verify: Some(remote_cfg),
                cache: Some(JwksCache::new()),
            }
        };

    // Inactive token
    *introspect_body.lock().unwrap() = json!({ "active": false });
    assert_unauthorized(
        verify_bearer_token("revoked-token", &make_opts(remote.clone(), None, None))
            .await
            .unwrap_err(),
        "token inactive",
    );

    // Missing aud rejected by default
    *introspect_body.lock().unwrap() = json!({
        "active": true, "iss": ISSUER, "sub": "user-123", "scope": "read"
    });
    assert_unauthorized(
        verify_bearer_token("opaque-no-aud", &make_opts(remote.clone(), None, None))
            .await
            .unwrap_err(),
        "invalid access token",
    );

    // Missing aud accepted when allow_missing_audience = true
    let mut allow_missing = remote.clone();
    allow_missing.allow_missing_audience = true;
    assert_eq!(
        verify_bearer_token(
            "opaque-no-aud",
            &make_opts(allow_missing.clone(), None, None)
        )
        .await
        .unwrap()["sub"],
        "user-123"
    );

    // Mismatching aud still rejected even when allow_missing_audience = true
    *introspect_body.lock().unwrap() = json!({
        "active": true, "iss": ISSUER, "sub": "user-123", "aud": "https://api.example.com/other", "scope": "read"
    });
    assert_unauthorized(
        verify_bearer_token("wrong-aud", &make_opts(allow_missing, None, None))
            .await
            .unwrap_err(),
        "invalid access token",
    );

    // Expired introspected token -> "token expired"
    *introspect_body.lock().unwrap() = json!({
        "active": true, "iss": ISSUER, "sub": "user-123", "aud": AUDIENCE,
        "exp": Utc::now().timestamp() - 60, "scope": "read"
    });
    assert_unauthorized(
        verify_bearer_token("expired-token", &make_opts(remote.clone(), None, None))
            .await
            .unwrap_err(),
        "token expired",
    );

    // Wrong issuer rejected
    *introspect_body.lock().unwrap() = json!({
        "active": true, "iss": "https://evil.example.com", "sub": "user-123", "aud": AUDIENCE
    });
    assert_unauthorized(
        verify_bearer_token("bad-iss", &make_opts(remote.clone(), None, None))
            .await
            .unwrap_err(),
        "invalid access token",
    );

    // RFC 9068 `typ: "at+jwt"` with introspection
    *introspect_body.lock().unwrap() = json!({
        "active": true, "iss": ISSUER, "aud": AUDIENCE,
        "sub": "user-123", "client_id": "client-123", "scope": "read"
    });

    // Opaque token accepted via introspection even with typ: "at+jwt"
    let payload = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some("Bearer opaque-access-token".into()),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: AUDIENCE.into(),
        },
        &VerifyAccessTokenRequestOptions {
            base: make_opts(remote.clone(), None, Some("at+jwt")),
            dpop: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(payload["sub"], "user-123");
    assert_eq!(payload["client_id"], "client-123");

    // JWT access token with typ: "at+jwt" passes both local JWKS + remote introspection
    let mut ex_at = Map::new();
    ex_at.insert("azp".into(), json!("client-123"));
    ex_at.insert("scope".into(), json!("read"));
    let at_jwt = sign_token(
        &key.priv_jwk,
        Some("at-k1"),
        ex_at.clone(),
        None,
        Some("at+jwt"),
    );
    jwks_hits.store(0, Ordering::SeqCst);
    introspect_hits.store(0, Ordering::SeqCst);
    let payload = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some(format!("Bearer {at_jwt}")),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: AUDIENCE.into(),
        },
        &VerifyAccessTokenRequestOptions {
            base: make_opts(remote.clone(), Some(format!("{base}/jwks")), Some("at+jwt")),
            dpop: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(payload["sub"], "user-123");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);
    assert_eq!(introspect_hits.load(Ordering::SeqCst), 1);

    // Forced introspection skips JWKS
    let mut forced = remote.clone();
    forced.force = true;
    jwks_hits.store(0, Ordering::SeqCst);
    introspect_hits.store(0, Ordering::SeqCst);
    let payload = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some(format!("Bearer {at_jwt}")),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: AUDIENCE.into(),
        },
        &VerifyAccessTokenRequestOptions {
            base: make_opts(forced, Some(format!("{base}/jwks")), Some("at+jwt")),
            dpop: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(payload["sub"], "user-123");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 0);
    assert_eq!(introspect_hits.load(Ordering::SeqCst), 1);

    // JWT with typ: "JWT" rejected during local verification (introspection not called)
    let wrong_typ_jwt = sign_token(&key.priv_jwk, Some("at-k1"), ex_at, None, Some("JWT"));
    jwks_hits.store(0, Ordering::SeqCst);
    introspect_hits.store(0, Ordering::SeqCst);
    let err = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some(format!("Bearer {wrong_typ_jwt}")),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: AUDIENCE.into(),
        },
        &VerifyAccessTokenRequestOptions {
            base: make_opts(remote, Some(format!("{base}/jwks")), Some("at+jwt")),
            dpop: None,
        },
    )
    .await
    .unwrap_err();
    assert_unauthorized(err, "invalid access token");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);
    assert_eq!(introspect_hits.load(Ordering::SeqCst), 0);

    // Validate `validate_token` also succeeds against the real JWKS endpoint
    let vt = validate_token(
        &at_jwt,
        &format!("{base}/jwks"),
        Some(ValidateTokenOptions {
            issuer: Some(vec![ISSUER.into()]),
            audience: Some(vec![AUDIENCE.into()]),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(vt.payload["sub"], "user-123");
}
