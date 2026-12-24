//! Complete port of `packages/core/src/oauth2/dpop.test.ts`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_oauth2::dpop::{
    AccessTokenAuthorization, AccessTokenAuthorizationScheme, DpopReplayAuthContext,
    DpopReplayReservation, DpopReplayReservations, DpopReplayStore, EnforceDpopBindingParams,
    SecondaryStorageIncrement, SignDpopProofParams, VerifyDpopProofOptions,
    create_dpop_replay_store, create_dpop_replay_store_from_context,
    create_in_memory_dpop_replay_store, derive_dpop_ath, derive_dpop_jkt, enforce_dpop_binding,
    get_confirmation_jkt, sign_dpop_proof, verify_dpop_proof,
};
use better_auth_oauth2::error::{DpopBindingErrorCode, OAuth2Error};
use better_auth_oauth2::jws::{
    Jwk, JwtHeader, JwtVerifyOptions, SigningKeyMaterial, generate_jwk_keypair, sign_jws,
    verify_jws_with_jwk,
};
use better_auth_oauth2::verify::{
    AccessTokenJwtVerifyOptions, ResourceRequestInput, VerifyAccessTokenOptions,
    VerifyAccessTokenRemote, VerifyAccessTokenRequestOptions, request_to_resource_input,
    verify_access_token_request, verify_bearer_token,
};
use chrono::{DateTime, TimeZone, Utc};
use http::{HeaderMap, HeaderValue};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;

const METHOD: &str = "GET";
const URL: &str = "https://api.example.com/resource";
const ACCESS_TOKEN: &str = "access-token-value";
const NOW_SECONDS: i64 = 1_700_000_000;
const ISSUER: &str = "https://issuer.example.com";

fn create_proof(
    private_jwk: Option<Jwk>,
    public_jwk: Option<Jwk>,
    htm: Option<&str>,
    access_token: Option<&str>,
    jti: Option<&str>,
    iat: Option<i64>,
) -> (String, Jwk) {
    let (priv_k, pub_k) = match (private_jwk, public_jwk) {
        (Some(pr), Some(pu)) => (pr, pu),
        _ => generate_jwk_keypair("ES256").unwrap(),
    };
    let proof = sign_dpop_proof(&SignDpopProofParams {
        alg: "ES256".to_string(),
        private_jwk: priv_k,
        public_jwk: Some(pub_k.clone()),
        htm: htm.unwrap_or(METHOD).to_string(),
        htu: URL.to_string(),
        access_token: access_token.map(ToString::to_string),
        nonce: None,
        jti: Some(jti.unwrap_or("proof-jti").to_string()),
        iat: Some(iat.unwrap_or(NOW_SECONDS)),
    })
    .unwrap();
    (proof, pub_k)
}

async fn spawn_introspect_server(payload: Value) -> String {
    let app = Router::new().route(
        "/oauth2/introspect",
        post(move || {
            let p = payload.clone();
            async move { axum::Json(p) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/oauth2/introspect")
}

#[tokio::test]
async fn verifies_token_endpoint_proof_and_resource_proof_and_rejects_replay() {
    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();
    let (proof_jwt, _) = create_proof(Some(priv_k), Some(pub_k.clone()), None, None, None, None);

    let proof = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: proof_jwt.clone(),
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap();
    assert_eq!(proof.jkt, derive_dpop_jkt(&pub_k).unwrap());
    assert_eq!(proof.htm, METHOD);
    assert_eq!(proof.htu, URL);

    // Requires ath when validating a protected resource request
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: Some(ACCESS_TOKEN.to_string()),
        expected_jkt: None,
        require_ath: true,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof must include an ath claim")
    );

    // Accepts a resource proof bound to access token hash & rejects replay
    let replay_store = create_in_memory_dpop_replay_store();
    let (proof_jwt, _) = create_proof(None, None, None, Some(ACCESS_TOKEN), None, None);
    let opts = VerifyDpopProofOptions {
        proof_jwt,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: Some(ACCESS_TOKEN.to_string()),
        expected_jkt: None,
        require_ath: true,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: Some(replay_store),
    };
    let proof = verify_dpop_proof(opts.clone()).await.unwrap();
    assert_eq!(
        proof.ath.as_deref(),
        Some(derive_dpop_ath(ACCESS_TOKEN).as_str())
    );

    let err = verify_dpop_proof(opts).await.unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof jti has already been used")
    );
}

#[tokio::test]
async fn rejects_method_mismatch_private_jwk_akp_priv_and_invalid_curve_point() {
    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();

    // Method mismatch
    let (wrong_method, _) = create_proof(
        Some(priv_k.clone()),
        Some(pub_k),
        Some("POST"),
        None,
        None,
        None,
    );
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: wrong_method,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof htm does not match the request method")
    );

    // Private JWK material in header
    let (private_header, _) = create_proof(
        Some(priv_k.clone()),
        Some(priv_k.clone()),
        None,
        None,
        Some("private-jwk"),
        None,
    );
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: private_header,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof jwk must not contain private key material")
    );

    // AKP header jwk carrying private seed (`priv`)
    let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
    let akp_jwt = format!(
        "{}.{}.{}",
        enc(json!({
            "typ": "dpop+jwt",
            "alg": "ML-DSA-65",
            "jwk": { "kty": "AKP", "alg": "ML-DSA-65", "pub": "public", "priv": "private" }
        })),
        enc(json!({ "jti": "akp-private", "htm": METHOD, "htu": URL })),
        enc(json!({}))
    );
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: akp_jwt,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: Some(vec!["ML-DSA-65".to_string()]),
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof jwk must not contain private key material")
    );

    // Header jwk with invalid P-256 coordinates fails key import -> InvalidDpopProof
    let bad_jwk = Jwk {
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x: Some("AAAA".to_string()),
        y: Some("AAAA".to_string()),
        ..Default::default()
    };
    let (bad_coords, _) = create_proof(
        Some(priv_k),
        Some(bad_jwk),
        None,
        None,
        Some("bad-jwk-coords"),
        None,
    );
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: bad_coords,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(err.is_dpop_proof_error());
}

#[tokio::test]
async fn request_aware_verification_and_unknown_scheme_rejection() {
    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();
    let jkt = derive_dpop_jkt(&pub_k).unwrap();
    let introspect_url = spawn_introspect_server(json!({
        "active": true,
        "iss": ISSUER,
        "aud": URL,
        "scope": "read",
        "cnf": { "jkt": jkt }
    }))
    .await;

    let base_opts = VerifyAccessTokenOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(
            vec![ISSUER.to_string()],
            vec![URL.to_string()],
        ),
        required_scopes: None,
        is_scope_satisfied: None,
        jwks_url: None,
        jwks_fetch: None,
        jwks_cache_key: None,
        remote_verify: Some(VerifyAccessTokenRemote {
            introspect_url,
            client_id: "resource-server".to_string(),
            client_secret: "resource-secret".to_string(),
            force: true,
            allow_missing_audience: false,
        }),
        cache: None,
    };

    let err = verify_bearer_token(ACCESS_TOKEN, &base_opts)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("DPoP-bound access token requires"));

    let (proof_jwt, _) = create_proof(
        Some(priv_k),
        Some(pub_k),
        None,
        Some(ACCESS_TOKEN),
        Some("request-aware-proof"),
        Some(Utc::now().timestamp()),
    );
    let payload = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some(format!("DPoP {ACCESS_TOKEN}")),
            dpop_proof_jwt: Some(proof_jwt),
            method: METHOD.to_string(),
            url: URL.to_string(),
        },
        &VerifyAccessTokenRequestOptions {
            base: base_opts.clone(),
            dpop: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(payload["cnf"]["jkt"], jkt);

    // Unknown scheme rejected
    let err = verify_access_token_request(
        &ResourceRequestInput {
            authorization_header: Some("raw-token-without-scheme".to_string()),
            dpop_proof_jwt: None,
            method: METHOD.to_string(),
            url: URL.to_string(),
        },
        &VerifyAccessTokenRequestOptions {
            base: base_opts,
            dpop: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("authorization scheme must be Bearer or DPoP")
    );
}

#[tokio::test]
async fn enforce_dpop_binding_tests() {
    let mut unbound = Map::new();
    unbound.insert("sub".into(), json!("user"));

    // Bearer with no DPoP binding passes
    enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &unbound,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Bearer,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: None,
        method: METHOD,
        url: URL,
        replay_store: None,
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: None,
    })
    .await
    .unwrap();

    // Non-bound token with DPoP scheme rejected
    let err = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &unbound,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: None,
        method: METHOD,
        url: URL,
        replay_store: None,
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: None,
    })
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidToken,
            ..
        }
    ));

    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();
    let jkt = derive_dpop_jkt(&pub_k).unwrap();
    let mut bound = Map::new();
    bound.insert("sub".into(), json!("user"));
    bound.insert("cnf".into(), json!({ "jkt": jkt }));

    // Bound token with Bearer scheme rejected
    let err = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &bound,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::Bearer,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: None,
        method: METHOD,
        url: URL,
        replay_store: None,
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: None,
    })
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidToken,
            ..
        }
    ));

    // Bound token without proof header rejected
    let err = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &bound,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: None,
        method: METHOD,
        url: URL,
        replay_store: None,
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: None,
    })
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            ..
        }
    ));

    // Bound token with matching ath-bound proof passes
    let (proof_jwt, _) = create_proof(
        Some(priv_k),
        Some(pub_k),
        None,
        Some(ACCESS_TOKEN),
        Some("enforce-accepts"),
        Some(Utc::now().timestamp()),
    );
    enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &bound,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: Some(&proof_jwt),
        method: METHOD,
        url: URL,
        replay_store: Some(create_in_memory_dpop_replay_store()),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: None,
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replay_stores_and_end_of_window_reservations() {
    let at = |secs: i64| Utc.timestamp_opt(NOW_SECONDS + secs, 0).unwrap();

    // In-memory store expiry and sweep
    let store = create_in_memory_dpop_replay_store();
    assert!(store.reserve_sync(&DpopReplayReservation {
        key: "replay-key".into(),
        expires_at: at(5),
        now: at(0),
    }));
    assert!(!store.reserve_sync(&DpopReplayReservation {
        key: "replay-key".into(),
        expires_at: at(5),
        now: at(4),
    }));
    assert!(store.reserve_sync(&DpopReplayReservation {
        key: "replay-key".into(),
        expires_at: at(5),
        now: at(5),
    }));

    let store2 = create_in_memory_dpop_replay_store();
    assert!(store2.reserve_sync(&DpopReplayReservation {
        key: "short".into(),
        expires_at: at(1),
        now: at(0),
    }));
    assert!(store2.reserve_sync(&DpopReplayReservation {
        key: "long".into(),
        expires_at: at(600),
        now: at(0),
    }));
    assert!(store2.reserve_sync(&DpopReplayReservation {
        key: "other".into(),
        expires_at: at(700),
        now: at(120),
    }));
    assert!(!store2.reserve_sync(&DpopReplayReservation {
        key: "long".into(),
        expires_at: at(700),
        now: at(121),
    }));
    assert!(store2.reserve_sync(&DpopReplayReservation {
        key: "short".into(),
        expires_at: at(700),
        now: at(121),
    }));

    // DB-backed replay store
    struct MockDb {
        seen: Mutex<HashSet<String>>,
        records: Mutex<Vec<(String, String, DateTime<Utc>)>>,
    }
    #[async_trait]
    impl DpopReplayReservations for MockDb {
        async fn reserve_verification_value(
            &self,
            identifier: String,
            value: String,
            expires_at: DateTime<Utc>,
        ) -> Result<bool, OAuth2Error> {
            self.records
                .lock()
                .unwrap()
                .push((identifier.clone(), value, expires_at));
            Ok(self.seen.lock().unwrap().insert(identifier))
        }
    }
    let mock_db = Arc::new(MockDb {
        seen: Mutex::new(HashSet::new()),
        records: Mutex::new(Vec::new()),
    });
    let db_store = create_dpop_replay_store(mock_db.clone());
    let resv = DpopReplayReservation {
        key: "replay-key".into(),
        expires_at: Utc
            .timestamp_millis_opt(NOW_SECONDS * 1000 + 90_500)
            .unwrap(),
        now: Utc.timestamp_millis_opt(NOW_SECONDS * 1000).unwrap(),
    };
    assert!(db_store.reserve(resv.clone()).await.unwrap());
    assert!(!db_store.reserve(resv.clone()).await.unwrap());
    assert!(
        mock_db
            .records
            .lock()
            .unwrap()
            .iter()
            .all(|(id, _, _)| id.starts_with("dpop-proof:"))
    );

    // Secondary storage vs store_in_database
    struct MockSecondary {
        counts: Mutex<HashMap<String, i64>>,
        ttls: Mutex<Vec<(String, i64)>>,
    }
    #[async_trait]
    impl SecondaryStorageIncrement for MockSecondary {
        async fn increment(&self, key: String, ttl: i64) -> Result<i64, OAuth2Error> {
            self.ttls.lock().unwrap().push((key.clone(), ttl));
            let mut m = self.counts.lock().unwrap();
            let c = m.entry(key).or_insert(0);
            *c += 1;
            Ok(*c)
        }
    }
    let sec = Arc::new(MockSecondary {
        counts: Mutex::new(HashMap::new()),
        ttls: Mutex::new(Vec::new()),
    });
    let db2 = Arc::new(MockDb {
        seen: Mutex::new(HashSet::new()),
        records: Mutex::new(Vec::new()),
    });
    let ctx_store = create_dpop_replay_store_from_context(DpopReplayAuthContext {
        internal_adapter: db2.clone(),
        secondary_storage: Some(sec.clone()),
        store_in_database: false,
    });
    assert!(ctx_store.reserve(resv.clone()).await.unwrap());
    assert!(!ctx_store.reserve(resv.clone()).await.unwrap());
    assert_eq!(
        sec.ttls.lock().unwrap()[0],
        ("dpop-proof:replay-key".to_string(), 91)
    );
    assert!(db2.records.lock().unwrap().is_empty());

    let sec2 = Arc::new(MockSecondary {
        counts: Mutex::new(HashMap::new()),
        ttls: Mutex::new(Vec::new()),
    });
    let ctx_db_store = create_dpop_replay_store_from_context(DpopReplayAuthContext {
        internal_adapter: db2.clone(),
        secondary_storage: Some(sec2.clone()),
        store_in_database: true,
    });
    assert!(ctx_db_store.reserve(resv.clone()).await.unwrap());
    {
        let db_records = db2.records.lock().unwrap();
        assert_eq!(db_records.len(), 1);
        assert_eq!(
            db_records[0],
            (
                "dpop-proof:replay-key".to_string(),
                "replay-key".to_string(),
                resv.expires_at,
            )
        );
    }
    assert!(sec2.ttls.lock().unwrap().is_empty());

    // Replay reservation at end of proof window (in-memory, secondary storage, DB)
    let proof_max_age = 60i64;
    let clock_ms = Arc::new(AtomicI64::new(NOW_SECONDS * 1000 + 500));

    async fn check_final_second(
        store: Arc<dyn DpopReplayStore>,
        clock_ms: &Arc<AtomicI64>,
        proof_max_age: i64,
    ) {
        let (proof_jwt, _) = create_proof(None, None, None, None, None, Some(NOW_SECONDS));
        clock_ms.store(NOW_SECONDS * 1000 + 500, Ordering::SeqCst);
        verify_dpop_proof(VerifyDpopProofOptions {
            proof_jwt: proof_jwt.clone(),
            method: METHOD.to_string(),
            url: URL.to_string(),
            access_token: None,
            expected_jkt: None,
            require_ath: false,
            now_seconds: Some(clock_ms.load(Ordering::SeqCst) / 1000),
            proof_max_age_seconds: Some(proof_max_age),
            signing_algorithms: None,
            replay_store: Some(Arc::clone(&store)),
        })
        .await
        .unwrap();

        clock_ms.store(
            NOW_SECONDS * 1000 + proof_max_age * 1000 + 900,
            Ordering::SeqCst,
        );
        let err = verify_dpop_proof(VerifyDpopProofOptions {
            proof_jwt,
            method: METHOD.to_string(),
            url: URL.to_string(),
            access_token: None,
            expected_jkt: None,
            require_ath: false,
            now_seconds: Some(clock_ms.load(Ordering::SeqCst) / 1000),
            proof_max_age_seconds: Some(proof_max_age),
            signing_algorithms: None,
            replay_store: Some(store),
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, OAuth2Error::InvalidDpopProof(ref m) if m == "DPoP proof jti has already been used")
        );
    }

    check_final_second(
        create_in_memory_dpop_replay_store(),
        &clock_ms,
        proof_max_age,
    )
    .await;

    struct TimedSecondary {
        expiries: Mutex<HashMap<String, i64>>,
        clock: Arc<AtomicI64>,
    }
    #[async_trait]
    impl SecondaryStorageIncrement for TimedSecondary {
        async fn increment(&self, key: String, ttl: i64) -> Result<i64, OAuth2Error> {
            let now = self.clock.load(Ordering::SeqCst);
            let mut m = self.expiries.lock().unwrap();
            if let Some(&exp) = m.get(&key)
                && exp > now
            {
                return Ok(2);
            }
            m.insert(key, now + ttl * 1000);
            Ok(1)
        }
    }
    let timed_sec_store = create_dpop_replay_store_from_context(DpopReplayAuthContext {
        internal_adapter: db2.clone(),
        secondary_storage: Some(Arc::new(TimedSecondary {
            expiries: Mutex::new(HashMap::new()),
            clock: Arc::clone(&clock_ms),
        })),
        store_in_database: false,
    });
    check_final_second(timed_sec_store, &clock_ms, proof_max_age).await;

    struct TimedDb {
        rows: Mutex<HashMap<String, DateTime<Utc>>>,
        clock: Arc<AtomicI64>,
    }
    #[async_trait]
    impl DpopReplayReservations for TimedDb {
        async fn reserve_verification_value(
            &self,
            identifier: String,
            _value: String,
            expires_at: DateTime<Utc>,
        ) -> Result<bool, OAuth2Error> {
            let now = self.clock.load(Ordering::SeqCst);
            let mut m = self.rows.lock().unwrap();
            if let Some(existing) = m.get(&identifier)
                && existing.timestamp_millis() > now
            {
                return Ok(false);
            }
            m.insert(identifier, expires_at);
            Ok(true)
        }
    }
    let timed_db_store = create_dpop_replay_store(Arc::new(TimedDb {
        rows: Mutex::new(HashMap::new()),
        clock: Arc::clone(&clock_ms),
    }));
    check_final_second(timed_db_store, &clock_ms, proof_max_age).await;
}

#[test]
fn get_confirmation_jkt_tests() {
    assert_eq!(
        get_confirmation_jkt(Some(&json!({ "jkt": "thumbprint" }))),
        Some("thumbprint".to_string())
    );
    for val in [
        json!({ "x5t#S256": "cert-hash" }),
        json!({ "jkt": "" }),
        json!({ "jkt": 123 }),
        json!(null),
        json!("malformed"),
        json!(42),
        json!(["jkt"]),
    ] {
        assert_eq!(get_confirmation_jkt(Some(&val)), None);
    }
    assert_eq!(get_confirmation_jkt(None), None);
}

#[tokio::test]
async fn c1_rejects_dpop_binding_bypass_via_hybrid_jwk_kty_alg_confusion_both_directions() {
    let (victim_rsa_priv, victim_rsa_pub) = generate_jwk_keypair("RS256").unwrap();
    let (attacker_ec_priv, attacker_ec_pub) = generate_jwk_keypair("ES256").unwrap();
    let (victim_ec_priv, victim_ec_pub) = generate_jwk_keypair("ES256").unwrap();
    let (attacker_rsa_priv, attacker_rsa_pub) = generate_jwk_keypair("RS256").unwrap();
    let _ = (victim_rsa_priv, victim_ec_priv);

    // Direction 1: Victim RSA key + Attacker EC key -> attacker embeds victim n/e with kty="RSA"
    // alongside attacker crv/x/y, signs with ES256.
    let victim_rsa_jkt = derive_dpop_jkt(&victim_rsa_pub).unwrap();
    let hybrid_rsa_ec = Jwk {
        kty: "RSA".to_string(),
        n: victim_rsa_pub.n.clone(),
        e: victim_rsa_pub.e.clone(),
        crv: attacker_ec_pub.crv.clone(),
        x: attacker_ec_pub.x.clone(),
        y: attacker_ec_pub.y.clone(),
        ..Default::default()
    };
    assert_eq!(derive_dpop_jkt(&hybrid_rsa_ec).unwrap(), victim_rsa_jkt);

    let forged_es256_proof = sign_dpop_proof(&SignDpopProofParams {
        alg: "ES256".to_string(),
        private_jwk: attacker_ec_priv,
        public_jwk: Some(hybrid_rsa_ec.clone()),
        htm: METHOD.to_string(),
        htu: URL.to_string(),
        access_token: Some(ACCESS_TOKEN.to_string()),
        nonce: None,
        jti: Some("c1-rsa-ec".to_string()),
        iat: Some(NOW_SECONDS),
    })
    .unwrap();

    // Direct verify_jws_with_jwk must ALSO reject the kty/alg mismatch!
    assert!(
        verify_jws_with_jwk(
            &forged_es256_proof,
            &hybrid_rsa_ec,
            &JwtVerifyOptions::default()
        )
        .is_err()
    );

    let mut bound_rsa = Map::new();
    bound_rsa.insert("sub".into(), json!("victim"));
    bound_rsa.insert("cnf".into(), json!({ "jkt": victim_rsa_jkt }));
    let err = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &bound_rsa,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: Some(&forged_es256_proof),
        method: METHOD,
        url: URL,
        replay_store: Some(create_in_memory_dpop_replay_store()),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: Some(NOW_SECONDS),
    })
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            ..
        }
    ));

    // Direction 2: Victim EC key + Attacker RSA key -> attacker embeds victim crv/x/y with kty="EC"
    // alongside attacker n/e, signs with RS256.
    let victim_ec_jkt = derive_dpop_jkt(&victim_ec_pub).unwrap();
    let hybrid_ec_rsa = Jwk {
        kty: "EC".to_string(),
        crv: victim_ec_pub.crv.clone(),
        x: victim_ec_pub.x.clone(),
        y: victim_ec_pub.y.clone(),
        n: attacker_rsa_pub.n.clone(),
        e: attacker_rsa_pub.e.clone(),
        ..Default::default()
    };
    assert_eq!(derive_dpop_jkt(&hybrid_ec_rsa).unwrap(), victim_ec_jkt);

    let forged_rs256_proof = sign_dpop_proof(&SignDpopProofParams {
        alg: "RS256".to_string(),
        private_jwk: attacker_rsa_priv,
        public_jwk: Some(hybrid_ec_rsa.clone()),
        htm: METHOD.to_string(),
        htu: URL.to_string(),
        access_token: Some(ACCESS_TOKEN.to_string()),
        nonce: None,
        jti: Some("c1-ec-rsa".to_string()),
        iat: Some(NOW_SECONDS),
    })
    .unwrap();

    assert!(
        verify_jws_with_jwk(
            &forged_rs256_proof,
            &hybrid_ec_rsa,
            &JwtVerifyOptions::default()
        )
        .is_err()
    );

    let mut bound_ec = Map::new();
    bound_ec.insert("sub".into(), json!("victim"));
    bound_ec.insert("cnf".into(), json!({ "jkt": victim_ec_jkt }));
    let err = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &bound_ec,
        authorization: &AccessTokenAuthorization {
            scheme: AccessTokenAuthorizationScheme::DPoP,
            token: ACCESS_TOKEN.to_string(),
        },
        proof_jwt: Some(&forged_rs256_proof),
        method: METHOD,
        url: URL,
        replay_store: Some(create_in_memory_dpop_replay_store()),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        now_seconds: Some(NOW_SECONDS),
    })
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::DpopBinding {
            code: DpopBindingErrorCode::InvalidDpopProof,
            ..
        }
    ));
}

#[tokio::test]
async fn h1_rejects_dpop_iat_integer_overflow_and_unsafe_floats_without_panicking() {
    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();

    for extreme_iat in [i64::MIN, i64::MAX] {
        let (proof_jwt, _) = create_proof(
            Some(priv_k.clone()),
            Some(pub_k.clone()),
            None,
            None,
            Some("extreme-iat"),
            Some(extreme_iat),
        );
        let err = verify_dpop_proof(VerifyDpopProofOptions {
            proof_jwt,
            method: METHOD.to_string(),
            url: URL.to_string(),
            access_token: None,
            expected_jkt: None,
            require_ath: false,
            now_seconds: Some(NOW_SECONDS),
            proof_max_age_seconds: None,
            signing_algorithms: None,
            replay_store: None,
        })
        .await
        .unwrap_err();
        assert!(err.is_dpop_proof_error(), "iat={extreme_iat} got {err:?}");
    }

    // Float outside JS safe integer range (`1e20`) must be rejected
    let jwk_val = serde_json::to_value(&pub_k).unwrap();
    let mut payload = Map::new();
    payload.insert("jti".into(), json!("unsafe-float-iat"));
    payload.insert("htm".into(), json!(METHOD));
    payload.insert("htu".into(), json!(URL));
    payload.insert("iat".into(), json!(1e20_f64));
    let float_proof = sign_jws(
        &JwtHeader {
            typ: Some("dpop+jwt".into()),
            alg: Some("ES256".into()),
            jwk: Some(jwk_val),
            ..Default::default()
        },
        &payload,
        SigningKeyMaterial::Jwk(&priv_k),
    )
    .unwrap();
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: float_proof,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: None,
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(err.is_dpop_proof_error());

    // Extreme proof_max_age_seconds overflowing `iat + proof_max_age_seconds + 1` must error cleanly
    let (valid_proof, _) = create_proof(
        Some(priv_k),
        Some(pub_k),
        None,
        None,
        Some("overflow-max-age"),
        Some(NOW_SECONDS),
    );
    let err = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: valid_proof,
        method: METHOD.to_string(),
        url: URL.to_string(),
        access_token: None,
        expected_jkt: None,
        require_ath: false,
        now_seconds: Some(NOW_SECONDS),
        proof_max_age_seconds: Some(i64::MAX),
        signing_algorithms: None,
        replay_store: None,
    })
    .await
    .unwrap_err();
    assert!(err.is_dpop_proof_error());
}

#[tokio::test]
async fn h2_rejects_duplicate_dpop_headers_per_rfc_9449() {
    let (priv_k, pub_k) = generate_jwk_keypair("ES256").unwrap();
    let jkt = derive_dpop_jkt(&pub_k).unwrap();
    let (proof1, _) = create_proof(
        Some(priv_k.clone()),
        Some(pub_k.clone()),
        None,
        Some(ACCESS_TOKEN),
        Some("dup-1"),
        Some(Utc::now().timestamp()),
    );
    let (proof2, _) = create_proof(
        Some(priv_k),
        Some(pub_k),
        None,
        Some(ACCESS_TOKEN),
        Some("dup-2"),
        Some(Utc::now().timestamp()),
    );

    let introspect_url = spawn_introspect_server(json!({
        "active": true,
        "iss": ISSUER,
        "aud": URL,
        "scope": "read",
        "cnf": { "jkt": jkt }
    }))
    .await;

    let base_opts = VerifyAccessTokenOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(
            vec![ISSUER.to_string()],
            vec![URL.to_string()],
        ),
        required_scopes: None,
        is_scope_satisfied: None,
        jwks_url: None,
        jwks_fetch: None,
        jwks_cache_key: None,
        remote_verify: Some(VerifyAccessTokenRemote {
            introspect_url,
            client_id: "rs".into(),
            client_secret: "secret".into(),
            force: true,
            allow_missing_audience: false,
        }),
        cache: None,
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("DPoP {ACCESS_TOKEN}")).unwrap(),
    );
    headers.append("dpop", HeaderValue::from_str(&proof1).unwrap());
    headers.append("dpop", HeaderValue::from_str(&proof2).unwrap());

    let input = request_to_resource_input(METHOD, URL, &headers);
    let err = verify_access_token_request(
        &input,
        &VerifyAccessTokenRequestOptions {
            base: base_opts.clone(),
            dpop: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::Unauthorized {
            error: Some(ref code),
            ..
        } if code == "invalid_dpop_proof"
    ));

    // Even with a plain Bearer authorization header, multiple DPoP headers are rejected
    let mut bearer_headers = HeaderMap::new();
    bearer_headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {ACCESS_TOKEN}")).unwrap(),
    );
    bearer_headers.append("dpop", HeaderValue::from_str(&proof1).unwrap());
    bearer_headers.append("dpop", HeaderValue::from_str(&proof2).unwrap());
    let bearer_input = request_to_resource_input(METHOD, URL, &bearer_headers);
    let err = verify_access_token_request(
        &bearer_input,
        &VerifyAccessTokenRequestOptions {
            base: base_opts,
            dpop: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        OAuth2Error::Unauthorized {
            error: Some(ref code),
            ..
        } if code == "invalid_dpop_proof"
    ));
}
