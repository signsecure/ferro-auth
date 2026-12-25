use super::*;
async fn selection(case: &str) {
    let p = JwtPlugin {
        additional_algorithms: if case == "none" { vec![] } else { vec![ES256] },
        ..Default::default()
    };
    let t = instance(p.clone()).await;
    let c = AuthEndpointContext::new(context(&t).await);
    let alg = match case {
        "none" | "unsupported" => PS256,
        "primary" | "legacy" => EdDSA,
        _ => ES256,
    };
    let o = SigningOverrides {
        signing_algorithm: Some(alg),
        ..Default::default()
    };
    if alg == PS256 {
        let err = p.resolve_signing_key(&c, &o).await.unwrap_err().to_string();
        assert!(err.contains("EdDSA"));
        assert!(err.contains(if case == "none" { "none" } else { "ES256" }));
        return;
    }
    let first = p.resolve_signing_key(&c, &o).await.unwrap();
    let id = first["id"].as_str().unwrap();
    if case.starts_with("legacy") {
        t.db()
            .await
            .update(UpdateArgs::new(
                "jwks",
                [Where::eq("id", id)],
                record! {"alg"=>better_auth_core::db::DbValue::Null},
            ))
            .await
            .unwrap();
        assert_eq!(
            p.key_algorithm(&p.resolve_signing_key(&c, &o).await.unwrap())
                .unwrap(),
            alg
        );
        let wrong = SigningOverrides {
            signing_key_id: Some(id.into()),
            signing_algorithm: Some(PS256),
            ..Default::default()
        };
        assert!(p.resolve_signing_key(&c, &wrong).await.is_err())
    }
    if case == "expired" {
        t.db()
            .await
            .update(UpdateArgs::new(
                "jwks",
                [Where::eq("id", id)],
                record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
            ))
            .await
            .unwrap();
    }
    let token = p.sign_jwt(&c, json!({"sub":"user"}), o).await.unwrap();
    let h = header(&token).unwrap();
    assert_eq!(h["alg"], json!(alg));
    assert_eq!(h["kid"] == id, case != "expired");
    assert!(p.verify_jwt(&c, &token).await.is_some());
    let primary = p
        .sign_jwt(&c, json!({"sub":"user"}), SigningOverrides::default())
        .await
        .unwrap();
    assert_eq!(header(&primary).unwrap()["alg"], "EdDSA");
}
cases!(selection,
    no_extras: "none",
    unsupported: "unsupported",
    primary: "primary",
    legacy_eddsa: "legacy",
    legacy_p256: "legacy_ec",
    skips_expired: "expired",
    lazy_mint_and_reuse: "lazy",
);
async fn custom(pin: bool) {
    let p = JwtPlugin {
        remote_url: Some("https://issuer.example/keys".into()),
        algorithm: Some(EdDSA),
        sign: Some(AsyncCallback::from_async(
            move |s: jwt::SignRequest| async move {
                assert_eq!(s.overrides.signing_key_id.as_deref(), pin.then_some("kid"));
                assert_eq!(s.overrides.signing_algorithm, pin.then_some(ES256));
                assert_eq!(s.payload["sub"], "user");
                Ok("custom".into())
            },
        )),
        ..Default::default()
    };
    let t = instance(p).await;
    let mut b = json!({"payload":{"sub":"user"}});
    if pin {
        b["overrideOptions"] = json!({"signingKeyId":"kid","signingAlgorithm":"ES256"})
    }
    assert_eq!(api(&t, "signJWT", b).await["token"], "custom")
}
cases!(custom,
    custom_signer: true,
    no_overrides: false,
);
#[tokio::test]
async fn legacy_rsa() {
    let t = instance(JwtPlugin::default()).await;
    let c = AuthEndpointContext::new(context(&t).await);
    let mut p = JwtPlugin {
        rsa_bits: 2048,
        algorithm: Some(PS256),
        ..Default::default()
    };
    let mut row = p.mint(&c, PS256).await.unwrap();
    row.shift_remove("alg");
    assert_eq!(p.key_algorithm(&row).unwrap(), PS256);
    p.algorithm = None;
    assert_eq!(p.key_algorithm(&row).unwrap(), RS256);
    let id = row["id"].as_str().unwrap();
    t.db()
        .await
        .update(UpdateArgs::new(
            "jwks",
            [Where::eq("id", id)],
            record! {"alg"=>better_auth_core::db::DbValue::Null},
        ))
        .await
        .unwrap();
    let token = p
        .sign_jwt(&c, json!({"sub":"before"}), SigningOverrides::default())
        .await
        .unwrap();
    assert_eq!(header(&token).unwrap()["alg"], "RS256");
    assert_eq!(header(&token).unwrap()["kid"], id);
    assert!(p.verify_jwt(&c, &token).await.is_some());
    t.db()
        .await
        .update(UpdateArgs::new(
            "jwks",
            [Where::eq("id", id)],
            record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
        ))
        .await
        .unwrap();
    let token = p
        .sign_jwt(&c, json!({"sub":"after"}), SigningOverrides::default())
        .await
        .unwrap();
    assert_eq!(header(&token).unwrap()["alg"], "EdDSA");
    assert_ne!(header(&token).unwrap()["kid"], id);
}

async fn newest(case: &str) {
    let p = JwtPlugin::default();
    let t = instance(p.clone()).await;
    let c = AuthEndpointContext::new(context(&t).await);
    let older = p.mint(&c, EdDSA).await.unwrap();
    let newer = p.mint(&c, EdDSA).await.unwrap();
    assert_eq!(newer["alg"].as_str(), Some("EdDSA"));
    assert_eq!(newer["crv"].as_str(), Some("Ed25519"));
    let now = Utc::now();
    let legacy = case == "legacy";
    let mut update = record! {"createdAt"=>now-Duration::hours(1)};
    if legacy {
        update.insert("alg".into(), better_auth_core::db::DbValue::Null);
    }
    t.db()
        .await
        .update(UpdateArgs::new(
            "jwks",
            [Where::eq("id", older["id"].as_str().unwrap())],
            update,
        ))
        .await
        .unwrap();
    if !legacy {
        t.db()
            .await
            .update(UpdateArgs::new(
                "jwks",
                [Where::eq("id", newer["id"].as_str().unwrap())],
                record! {"expiresAt"=>now-Duration::seconds(1)},
            ))
            .await
            .unwrap();
    }
    let overrides = SigningOverrides {
        signing_algorithm: (case != "default").then_some(EdDSA),
        ..Default::default()
    };
    let key = p.resolve_signing_key(&c, &overrides).await.unwrap();
    assert_eq!(key["id"], (if legacy { &newer } else { &older })["id"]);
}
cases!(newest,
    unpinned_skips_newest_expired: "default",
    pinned_skips_newest_expired: "pinned",
    explicit_key_over_legacy: "legacy",
);
