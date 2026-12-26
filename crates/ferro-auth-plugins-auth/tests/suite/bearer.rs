use super::super::*;
async fn bearer(prefix: &str) {
    let t = instance(BearerPlugin::default()).await;
    let r = signup(&t, json!({})).await;
    let token = r.header("set-auth-token").unwrap();
    assert!(
        r.header("access-control-expose-headers")
            .unwrap()
            .contains("set-auth-token")
    );
    let mut headers = HeaderMap::new();
    let mut raw = token.to_owned();
    match prefix {
        "unsigned" => raw = ok(&r)["token"].as_str().unwrap().into(),
        "decoded" => {
            raw = percent_encoding::percent_decode_str(token)
                .decode_utf8()
                .unwrap()
                .into_owned()
        }
        "cookie" => {
            headers = cookies(&r);
            raw = "bogus.token".into()
        }
        _ => {}
    }
    let scheme = if prefix.to_lowercase().starts_with("bearer") {
        prefix
    } else {
        "Bearer"
    };
    headers.insert("authorization", format!("{scheme} {raw}").parse().unwrap());
    if prefix == "list" {
        assert_eq!(
            ok(&t.get("/list-sessions").headers(&headers).await)
                .as_array()
                .unwrap()
                .len(),
            1
        );
        return;
    }
    let data = if prefix == "api" {
        t.call("getSession", ApiInput::new().headers(headers))
            .await
            .unwrap()
            .into_json()
    } else {
        ok(&t.get("/get-session").headers(&headers).await)
    };
    assert_eq!(data["session"]["token"], ok(&r)["token"]);
}
cases!(bearer,
    get_session: "Bearer",
    list: "list",
    server_actions: "api",
    unsigned: "unsigned",
    cookie_fallback: "cookie",
    lowercase: "bearer",
    uppercase: "BEARER",
    mixed: "BeArEr",
    space: "Bearer ",
    decoded: "decoded",
    encoded: "encoded",
);

#[tokio::test]
async fn strict_signatures() {
    let t = instance(BearerPlugin {
        require_signature: true,
    })
    .await;
    let r = login(&t).await;
    let data = ok(&r);
    let token = data["token"].as_str().unwrap();
    assert!(ok(&t.get("/get-session").bearer(token).await).is_null());
    let h = r.header("set-auth-token").unwrap();
    assert_eq!(
        ok(&t.get("/get-session").bearer(h).await)["session"]["token"],
        token
    );
    assert_eq!(
        ok(&t
            .get("/get-session")
            .headers(&cookies(&r))
            .bearer("invalid")
            .await)["session"]["token"],
        token
    )
}
