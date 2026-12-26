use super::*;
async fn select(case: &str) {
    let p = JwtPlugin {
        additional_algorithms: vec![ES256],
        ..Default::default()
    };
    let t = instance(p.clone()).await;
    let c = AuthEndpointContext::new(context(&t).await);
    let first = p.mint(&c, EdDSA).await.unwrap();
    let id = first["id"].as_str().unwrap();
    t.db()
        .await
        .update(UpdateArgs::new(
            "jwks",
            [Where::eq("id", id)],
            record! {"createdAt"=>Utc::now()-Duration::hours(1)},
        ))
        .await
        .unwrap();
    let next = p.mint(&c, EdDSA).await.unwrap();
    let ec = p.mint(&c, ES256).await.unwrap();
    let mut o = SigningOverrides::default();
    match case {
        "by_id" | "matching" | "expired" | "mismatch" => o.signing_key_id = Some(id.to_owned()),
        "missing" => o.signing_key_id = Some("absent".into()),
        "unconfigured" => o.signing_algorithm = Some(PS256),
        _ => {}
    }
    if case == "expired" {
        t.db()
            .await
            .update(UpdateArgs::new(
                "jwks",
                [Where::eq("id", id)],
                record! {"expiresAt"=>Utc::now()-Duration::days(1)},
            ))
            .await
            .unwrap();
    }
    if matches!(case, "mismatch" | "algorithm") {
        o.signing_algorithm = Some(ES256)
    }
    if case == "matching" {
        o.signing_algorithm = Some(EdDSA)
    }
    let r = p.resolve_signing_key(&c, &o).await;
    if matches!(case, "expired" | "missing" | "mismatch" | "unconfigured") {
        assert!(r.is_err());
        assert!(p.sign_jwt(&c, json!({"sub":"test"}), o).await.is_err());
        return;
    }
    let target = match case {
        "by_id" | "matching" => &first,
        "algorithm" => &ec,
        _ => &next,
    };
    assert_eq!(r.unwrap()["id"], target["id"]);
    let jwt = p.sign_jwt(&c, json!({"sub":"test"}), o).await.unwrap();
    assert_eq!(header(&jwt).unwrap()["kid"], target["id"].as_str().unwrap());
    assert_eq!(p.verify_jwt(&c, &jwt).await.unwrap()["sub"], "test");
}
cases!(select,
    latest: "latest",
    pinned_key: "by_id",
    pinned_alg: "algorithm",
    missing_id: "missing",
    unconfigured: "unconfigured",
    mismatch: "mismatch",
    matching: "matching",
    expired: "expired",
);
