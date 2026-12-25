use super::*;
async fn rotate(grace: i64) {
    let t = instance(JwtPlugin {
        rotation_interval: Some(60),
        grace_period: grace,
        ..Default::default()
    })
    .await;
    let sign = || api(&t, "signJWT", json!({"payload":{"sub":"joe"}}));
    let first = sign().await;
    let kid = header(first["token"].as_str().unwrap()).unwrap()["kid"]
        .as_str()
        .unwrap()
        .to_owned();
    let expire = |age| {
        UpdateArgs::new(
            "jwks",
            [Where::eq("id", &kid)],
            record! {"expiresAt"=>Utc::now()-Duration::seconds(age)},
        )
    };
    t.db().await.update(expire(1)).await.unwrap();
    let next = sign().await;
    assert_ne!(header(next["token"].as_str().unwrap()).unwrap()["kid"], kid);
    let keys = ok(&t.get("/jwks").await);
    assert_eq!(
        keys["keys"].as_array().unwrap().len(),
        if grace > 1 { 2 } else { 1 }
    );
    assert_eq!(
        api(&t, "verifyJWT", first.clone()).await["payload"].is_object(),
        grace > 1
    );
    t.db().await.update(expire(grace + 2)).await.unwrap();
    assert_eq!(
        ok(&t.get("/jwks").await)["keys"].as_array().unwrap().len(),
        1
    );
    assert!(api(&t, "verifyJWT", first).await["payload"].is_null());
}
cases!(rotate,
    expired_key: 0,
    grace_period: 60,
);
