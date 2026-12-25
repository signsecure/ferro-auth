use super::super::*;
const GEN: &str = "/one-time-token/generate";
const VERIFY: &str = "/one-time-token/verify";
async fn flow(mode: &str) {
    let plugin = OneTimeTokenPlugin {
        store_token: match mode {
            "hash" => Storage::Hashed,
            "encrypted" => Storage::Encrypted,
            "custom" => Storage::CustomHash(AsyncCallback::from_async(|s: String| async move {
                Ok(format!("custom-{s}"))
            })),
            _ => Storage::Plain,
        },
        expires_in: if mode == "expire" { -1 } else { 3 },
        disable_client_request: matches!(mode, "server" | "disabled"),
        disable_set_session_cookie: mode == "no_cookie",
        set_ott_header_on_new_session: mode.starts_with("header"),
        ..Default::default()
    };
    let t = instance(plugin).await;
    let sign = if mode == "header_signup" {
        signup(&t, json!({})).await
    } else {
        login(&t).await
    };
    let h = cookies(&sign);
    if mode == "default_header" {
        assert!(sign.header("set-ott").is_none());
        return;
    }
    let body = if mode.starts_with("header") {
        assert!(
            sign.header("access-control-expose-headers")
                .unwrap()
                .contains("set-ott")
        );
        json!({"token":sign.header("set-ott").unwrap()})
    } else if mode == "server" || mode == "api" {
        t.call("generateOneTimeToken", ApiInput::new().headers(h))
            .await
            .unwrap()
            .into_json()
    } else {
        let r = t.get(GEN).headers(&h).await;
        if mode == "disabled" {
            assert_eq!(r.status(), 400);
            return;
        }
        ok(&r)
    };
    if mode == "session_expired" {
        internal(&t)
            .await
            .update_session(
                ok(&sign)["token"].as_str().unwrap(),
                record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
            )
            .await
            .unwrap();
    }
    if mode == "concurrent" {
        let (a, b) = tokio::join!(
            t.post(VERIFY, body.clone()).into_future(),
            t.post(VERIFY, body).into_future()
        );
        assert_ne!(a.is_ok(), b.is_ok());
        return;
    }
    if mode == "api" {
        let out = api(&t, "verifyOneTimeToken", body).await;
        assert_eq!(out["session"]["token"], ok(&sign)["token"]);
        return;
    }
    let r = t.post(VERIFY, body.clone()).await;
    if matches!(mode, "expire" | "session_expired") {
        assert_eq!(r.status(), 400);
        return;
    }
    assert_eq!(ok(&r)["session"]["token"], ok(&sign)["token"]);
    assert_eq!(
        r.set_cookie().contains("session_token="),
        mode != "no_cookie"
    );
    assert_eq!(t.post(VERIFY, body).await.status(), 400)
}
cases!(flow,
    api_roundtrip: "api",
    expires: "expire",
    single_winner: "concurrent",
    client: "client",
    expired_session: "session_expired",
    hashed: "hash",
    custom_hasher: "custom",
    server_only: "server",
    disable_client: "disabled",
    disable_cookie: "no_cookie",
    cookie_by_default: "cookie",
    header_on_signup: "header_signup",
    no_header_by_default: "default_header",
    header_on_signin: "header_signin",
    encrypted: "encrypted",
);
