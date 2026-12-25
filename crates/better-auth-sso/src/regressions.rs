use super::*;
const ROLLOVER: &str = include_str!("fixtures/rollover.pem");
fn oidc_provider() -> Value {
    json!({"providerId":"corp","domain":"example.com","issuer":"https://idp.example.com","oidcConfig":{"clientId":"client","authorizationEndpoint":"https://idp.example.com/auth","tokenEndpoint":"https://idp.example.com/token","jwksEndpoint":"https://idp.example.com/keys","userInfoEndpoint":"https://idp.example.com/info"}})
}
async fn context(t: &TestInstance) -> Ctx {
    Arc::new(AuthEndpointContext::new(t.auth.context().await.unwrap()))
}

#[tokio::test]
async fn trusted_name_cannot_link() {
    let mut opts = BetterAuthOptions::default();
    opts.account.account_linking.trusted_providers =
        Some(TrustedProviders::Static(vec!["corp".into()]));
    opts.plugins = vec![sso(SsoOptions {
        allow_idp_initiated: true,
        ..Default::default()
    })];
    let t = get_test_instance(opts).await;
    let ctx = context(&t).await;
    assert!(ctx.context.trusted_providers.contains(&"corp".to_owned()));
    let internal = ctx.context.require_internal_adapter().unwrap();
    let owner = internal
        .find_user_by_email("test@test.com", false)
        .await
        .unwrap()
        .unwrap()
        .user;
    internal
        .update_user(&owner.id, record(json!({"emailVerified":true})))
        .await
        .unwrap();
    let mut cfg = saml_cfg();
    cfg["callbackUrl"] = "/app".into();
    db(&ctx).create(CreateArgs::new(TABLE,record(json!({"providerId":"corp","issuer":IDP,"domain":"test.com","domainVerified":false,"revision":0,"userId":owner.id,"samlConfig":cfg.to_string()})))).await.unwrap();
    let body = signed_fixture("urn:corp", ACS, "rsa-sha256", None, None, "test@test.com");
    assert!(valid(&body));
    let r = t
        .post(
            "/sso/saml2/sp/acs/corp",
            json!({"SAMLResponse":STANDARD.encode(body)}),
        )
        .await;
    assert_eq!(r.status(), 403, "{}", r.text());
    assert_eq!(
        db(&ctx)
            .count(WhereArgs::new("account", [Where::eq("providerId", "corp")]))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn tenant_selection() {
    for configured in [true, false] {
        let dns = Arc::new(Dns::default());
        let t = instance(SsoOptions {
            default_providers: if configured { vec![provider()] } else { vec![] },
            domain_verification: (!configured).then(|| dns.clone() as Arc<dyn DnsTxtResolver>),
            ..Default::default()
        })
        .await;
        let h = t.sign_in_with_test_user().await.headers;
        if !configured {
            let r = t.post("/sso/register", provider()).headers(&h).await;
            dns.0.lock().unwrap().insert(
                "_better-auth-token-corp.example.com".into(),
                r.json()["domainVerificationToken"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
            assert_eq!(
                t.post("/sso/verify-domain", json!({"providerId":"corp"}))
                    .headers(&h)
                    .await
                    .status(),
                204
            );
        }
        let mut attacker = provider();
        attacker["providerId"] = "attacker".into();
        attacker["samlConfig"]["entryPoint"] = "https://attack.example/sso".into();
        assert_eq!(
            t.post("/sso/register", attacker).headers(&h).await.status(),
            200
        );
        for mut body in [
            json!({"email":"a@EXAMPLE.com"}),
            json!({"domain":"example.com"}),
            json!({"domain":"a.example.com"}),
        ] {
            body["callbackURL"] = "/home".into();
            let r = t.post("/sign-in/sso", body).await;
            assert_eq!(r.status(), 200, "{}", r.text());
            assert!(r.json()["url"].as_str().unwrap().starts_with(IDP));
        }
    }
}
#[tokio::test]
async fn exact_domain_wins() {
    let t = instance(Default::default()).await;
    let h = t.sign_in_with_test_user().await.headers;
    for (id, d) in [("parent", "example.com"), ("child", "app.example.com")] {
        let mut p = provider();
        p["providerId"] = id.into();
        p["domain"] = d.into();
        p["samlConfig"]["entryPoint"] = format!("https://{d}/sso").into();
        assert_eq!(t.post("/sso/register", p).headers(&h).await.status(), 200);
    }
    let r = t
        .post(
            "/sign-in/sso",
            json!({"domain":"app.example.com","callbackURL":"/"}),
        )
        .await;
    assert!(
        r.json()["url"]
            .as_str()
            .unwrap()
            .starts_with("https://app.example.com/")
    );
}

#[tokio::test]
async fn linked_provider_lifecycle() {
    let t = instance(SsoOptions {
        allow_idp_initiated: true,
        ..Default::default()
    })
    .await;
    let h = t.sign_in_with_test_user().await.headers;
    let mut p = provider();
    p["samlConfig"]["callbackUrl"] = "/app".into();
    assert_eq!(
        t.post("/sso/register", p.clone())
            .headers(&h)
            .await
            .status(),
        200
    );
    assert_eq!(t.post("/sso/register", p).headers(&h).await.status(), 409);
    let b = json!({"SAMLResponse":STANDARD.encode(response("urn:corp",ACS,"rsa-sha256"))});
    let r = t.post("/sso/saml2/sp/acs/corp", b).await;
    assert_eq!(r.status(), 302, "{}", r.text());
    let ctx = context(&t).await;
    let adapter = db(&ctx);
    let accounts = || adapter.count(WhereArgs::new("account", [Where::eq("providerId", "corp")]));
    assert_eq!(accounts().await.unwrap(), 1);
    for cfg in [
        json!({"cert":[CERT,ROLLOVER]}),
        json!({"cert":ROLLOVER}),
        json!({"mapping":{"email":"mail"}}),
    ] {
        let r = t
            .post(
                "/sso/update-provider",
                json!({"providerId":"corp","samlConfig":cfg}),
            )
            .headers(&h)
            .await;
        assert_eq!(r.status(), 200, "{}", r.text());
        let stored = find_provider(&ctx, "corp").await.unwrap();
        for (k, v) in cfg.as_object().unwrap() {
            assert_eq!(&stored["samlConfig"][k], v);
        }
    }
    assert_eq!(
        t.post(
            "/sso/update-provider",
            json!({"providerId":"corp","samlConfig":{"audience":"other"}})
        )
        .headers(&h)
        .await
        .status(),
        409
    );
    assert_eq!(
        t.post("/sso/delete-provider", json!({"providerId":"corp"}))
            .headers(&h)
            .await
            .status(),
        200
    );
    assert_eq!(accounts().await.unwrap(), 0);
    assert!(find_provider(&ctx, "corp").await.is_err());
    assert!(
        ctx.context
            .require_internal_adapter()
            .unwrap()
            .find_user_by_email("alice@example.com", false)
            .await
            .unwrap()
            .is_some()
    );
}
#[test]
fn inclusive_namespaces() {
    for list in ["xs", "xsi xs", "#default xs xsi"] {
        let doc = signed_fixture(
            "urn:corp",
            ACS,
            "rsa-sha256",
            None,
            Some(list),
            "alice@example.com",
        );
        assert!(valid(&doc), "{list}");
        assert!(!valid(
            &doc.replace("http://www.w3.org/2001/XMLSchema", "urn:other")
        ));
        assert!(!valid(&doc.replace(":InclusiveNamespaces", ":Other")));
    }
}
#[test]
fn nameid_markup_and_keyinfo() {
    let doc = response("urn:corp", ACS, "rsa-sha256");
    for injection in ["<!--split-->", "<?split data?>", "<![CDATA[]]>"] {
        let altered = doc.replace("alice@", &format!("alice{injection}@"));
        assert!(xml::parse(&altered).is_err());
        assert!(!valid(&altered));
    }
    let cert = CERT
        .lines()
        .filter(|s| !s.starts_with("---"))
        .collect::<String>();
    let with_key=doc.replace("</ds:Signature>",&format!("<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"));
    assert!(valid(&with_key));
    let mut cfg = saml_cfg();
    cfg["cert"] = ROLLOVER.into();
    assert!(saml::validate(&STANDARD.encode(with_key), &cfg, ACS, None, 0).is_err());
}

#[test]
fn xsw_1_to_8() {
    let signed = response("urn:corp", ACS, "rsa-sha256");
    let (head, tail) = signed.split_once("<a:Assertion ").unwrap();
    let assertion = format!(
        "<a:Assertion {}",
        tail.strip_suffix("</p:Response>").unwrap()
    );
    let start = assertion.find("<ds:Signature ").unwrap();
    let end = assertion.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let signature = &assertion[start..end];
    let forged = assertion
        .replace(signature, "")
        .replace("_assert", "_forged")
        .replace("alice@", "mallory@");
    let wrapped = |body: &str| format!("{head}{body}</p:Response>");
    let fake_response = wrapped(&forged).replace("_resp", "_fake");
    // XSW1/2 target response signatures. Sign the original response and
    // check that it verifies before relocating its signed content.
    let original = assertion.replace(signature, "");
    let envelope = wrapped(&original);
    let digest = STANDARD.encode(Sha256::digest(
        xml::parse(&envelope).unwrap().canonical(None),
    ));
    let info = signature
        .split_once("<ds:SignedInfo ")
        .unwrap()
        .1
        .split_once("</ds:SignedInfo>")
        .unwrap()
        .0;
    let info = format!("<ds:SignedInfo {info}</ds:SignedInfo>").replace("#_assert", "#_resp");
    let old = info
        .split_once("<ds:DigestValue>")
        .unwrap()
        .1
        .split_once("</ds:DigestValue>")
        .unwrap()
        .0;
    let info = info.replace(old, &digest);
    let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(RsaPrivateKey::from_pkcs8_pem(KEY).unwrap());
    let sig = STANDARD.encode(key.sign(info.as_bytes()).to_bytes());
    let outer = format!(
        r#"<ds:Signature xmlns:ds="{}">{info}<ds:SignatureValue>{sig}</ds:SignatureValue></ds:Signature>"#,
        xml::DS
    );
    let mut cfg = saml_cfg();
    cfg["wantAssertionsSigned"] = false.into();
    let verify = |doc: &str| saml::validate(&STANDARD.encode(doc), &cfg, ACS, None, 0).is_ok();
    assert!(verify(
        &envelope.replace("<p:Status>", &format!("{outer}<p:Status>"))
    ));
    let attacks = [
        fake_response.replace(
            "<p:Status>",
            &format!(
                "{}<p:Status>",
                outer.replace(
                    "</ds:Signature>",
                    &format!("<ds:Object>{envelope}</ds:Object></ds:Signature>")
                )
            ),
        ),
        fake_response.replace("<p:Status>", &format!("{outer}{envelope}<p:Status>")),
        wrapped(&format!("{forged}{assertion}")),
        wrapped(&forged.replace("</a:Assertion>", &format!("{assertion}</a:Assertion>"))),
        wrapped(&format!(
            "{}{original}",
            forged.replace("</a:Issuer>", &format!("</a:Issuer>{signature}"))
        )),
        wrapped(&forged.replace(
            "</a:Issuer>",
            &format!("</a:Issuer>{signature}<a:Advice>{original}</a:Advice>"),
        )),
        wrapped(&format!("<p:Extensions>{forged}</p:Extensions>{assertion}")),
        wrapped(&forged.replace(
            "</a:Issuer>",
            &format!(
                "</a:Issuer>{}",
                signature.replace(
                    "</ds:Signature>",
                    &format!("<ds:Object>{original}</ds:Object></ds:Signature>")
                )
            ),
        )),
    ];
    assert!(valid(&signed));
    for (index, doc) in attacks.iter().enumerate() {
        assert!(xml::parse(doc).is_ok());
        assert!(!verify(doc), "XSW {}", index + 1);
    }
}

#[tokio::test]
async fn mapped_saml_identity() {
    let mut opts = BetterAuthOptions::default();
    opts.user
        .model
        .additional_fields
        .insert("department".into(), F::string().required(false));
    let t = get_test_instance(opts).await;
    let ctx = context(&t).await;
    let mut p = provider();
    p["domainVerified"] = true.into();
    p["samlConfig"]["mapping"] = json!({"email":"mail","emailVerified":"verified","extraFields":{"department":"dept","emailVerified":"verified"}});
    let mut o = SsoOptions::default();
    for (i, trust) in [false, true].into_iter().enumerate() {
        o.trust_email_verified = trust;
        let mut claims = json!({"nameID":format!("id{i}"),"mail":[format!("a{i}@example.com"),"b@else.com"],"givenName":"Alice","surname":"Smith","verified":"true","dept":"Sales"});
        let (a, new) = login::resolve(&ctx, &o, &p, &claims, true, false)
            .await
            .unwrap();
        assert!(new);
        assert_eq!(a.user.email_verified, trust);
        assert_eq!(a.user.name, "Alice Smith");
        assert_eq!(a.user.additional_fields["department"], "Sales");
        claims["mail"] = "other@outside.com".into();
        let (b, new) = login::resolve(&ctx, &o, &p, &claims, true, false)
            .await
            .unwrap();
        assert!(!new);
        assert_eq!(a.user.id, b.user.id);
        assert_eq!(a.user.email, b.user.email);
    }
    let claims = json!({"nameID":"new","mail":"new@outside.com","verified":"true"});
    let (u, new) = login::resolve(&ctx, &o, &p, &claims, true, false)
        .await
        .unwrap();
    assert!(new && !u.user.email_verified);
}
#[tokio::test]
async fn callback_error_state() {
    let t = instance(SsoOptions {
        default_providers: vec![oidc_provider()],
        ..Default::default()
    })
    .await;
    for (err, code) in [
        (Some("denied&x=1"), "denied%26x%3D1"),
        (None, "MISSING_CODE"),
    ] {
        let r=t.post("/sign-in/sso",json!({"providerId":"corp","callbackURL":"/ok","errorCallbackURL":"/failure?from=sso#msg"})).await;
        let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1;
        let mut headers = http::HeaderMap::new();
        cookie_setter(&mut headers, &r);
        let mut req = t
            .get("/sso/callback/corp")
            .headers(&headers)
            .query("state", &state);
        if let Some(err) = err {
            req = req.query("error", err)
        }
        let r = req.await;
        assert_eq!(r.status(), 302, "{}", r.text());
        assert_eq!(r.location(), format!("/failure?from=sso&error={code}#msg"));
        assert_eq!(
            t.get("/sso/callback/corp")
                .headers(&headers)
                .query("state", &state)
                .await
                .status(),
            400
        );
    }
}
#[tokio::test]
async fn public_endpoints_and_issuer_change() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let doc = json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":format!("{issuer}/token"),"jwks_uri":format!("{issuer}/keys")});
    let app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || async move { Json(doc) }),
    );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let t = get_test_instance(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![issuer.clone()])),
        plugins: vec![sso(Default::default())],
        ..Default::default()
    })
    .await;
    let ctx = context(&t).await;
    for forbidden in [
        "https://127.0.0.1:123",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://[::1]",
        "http://example.org",
        "https://metadata.google.internal",
    ] {
        assert!(oidc::endpoint(&ctx, forbidden).is_err(), "{forbidden}")
    }
    let h = t.sign_in_with_test_user().await.headers;
    let r = t.post("/sso/register", oidc_provider()).headers(&h).await;
    assert_eq!(r.status(), 200, "{}", r.text());
    let r = t
        .post(
            "/sso/update-provider",
            json!({"providerId":"corp","issuer":issuer}),
        )
        .headers(&h)
        .await;
    assert_eq!(r.status(), 200, "{}", r.text());
    assert_eq!(
        r.json()["oidcConfig"]["tokenEndpoint"],
        format!("{issuer}/token")
    );
    assert!(r.json()["oidcConfig"]["userInfoEndpoint"].is_null());
    task.abort()
}
#[test]
fn rsa_id_token_algorithms() {
    use better_auth_oauth2::jws::{SigningKeyMaterial, generate_jwk_keypair, sign_jws};
    use rsa::traits::PublicKeyParts;
    let key = RsaPrivateKey::from_pkcs8_pem(KEY).unwrap();
    let keys = Jwks {
        keys: vec![
            json!({"kty":"RSA","n":URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(key.e().to_bytes_be())}),
        ],
    };
    let claims = json!({"iss":IDP,"aud":"client","sub":"alice","exp":Utc::now().timestamp()+300,"nonce":"abc"});
    for alg in ["RS384", "RS512", "PS384", "PS512"] {
        let token = sign_jws(
            &serde_json::from_value(json!({"alg":alg})).unwrap(),
            claims.as_object().unwrap(),
            SigningKeyMaterial::Pkcs8Pem(KEY),
        )
        .unwrap();
        assert!(oidc::verify_id_token(&token, keys.clone(), IDP, "client", "abc").is_ok());
        assert!(oidc::verify_id_token(&token, keys.clone(), IDP, "client", "wrong").is_err());
    }
    let (priv_521, pub_521) = generate_jwk_keypair("ES512").unwrap();
    let ec_keys = Jwks {
        keys: vec![serde_json::to_value(&pub_521).unwrap()],
    };
    let es512_token = sign_jws(
        &serde_json::from_value(json!({"alg":"ES512"})).unwrap(),
        claims.as_object().unwrap(),
        SigningKeyMaterial::Jwk(&priv_521),
    )
    .unwrap();
    assert!(oidc::verify_id_token(&es512_token, ec_keys.clone(), IDP, "client", "abc").is_ok());
    assert!(oidc::verify_id_token(&es512_token, ec_keys, IDP, "client", "wrong").is_err());
}

#[tokio::test]
async fn organization_invitation_expiry() {
    use better_auth_plugins_org::organization::organization;
    let t = get_test_instance(BetterAuthOptions {
        plugins: vec![organization(Default::default()), sso(Default::default())],
        ..Default::default()
    })
    .await;
    let ctx = context(&t).await;
    let db = db(&ctx);
    let admin = ctx
        .context
        .require_internal_adapter()
        .unwrap()
        .find_user_by_email("test@test.com", false)
        .await
        .unwrap()
        .unwrap()
        .user;
    let mut row = record(json!({"name":"Corp","slug":"corp"}));
    row.insert("createdAt".into(), Utc::now().into());
    let org = db
        .create(CreateArgs::new("organization", row))
        .await
        .unwrap();
    let org = org["id"].as_str().unwrap();
    db.create(CreateArgs::new(TABLE,record(json!({"providerId":"corp","issuer":IDP,"domain":"example.com","domainVerified":false,"userId":admin.id,"revision":0,"organizationId":org,"samlConfig":saml_cfg().to_string()})))).await.unwrap();
    let p = find_provider(&ctx, "corp").await.unwrap();
    for (name, days, count) in [("expired", -1, 1), ("pending", 1, 0)] {
        let email = format!("{name}@example.com");
        let mut invite = record(
            json!({"organizationId":org,"inviterId":admin.id,"status":"pending","role":"member","email":email.to_uppercase()}),
        );
        invite.insert("createdAt".into(), Utc::now().into());
        invite.insert(
            "expiresAt".into(),
            (Utc::now() + Duration::days(days)).into(),
        );
        db.create(CreateArgs::new("invitation", invite))
            .await
            .unwrap();
        let (u, _) = login::resolve(
            &ctx,
            &Default::default(),
            &p,
            &json!({"nameID":email}),
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            db.count(WhereArgs::new(
                "member",
                [
                    Where::eq("organizationId", org),
                    Where::eq("userId", u.user.id)
                ]
            ))
            .await
            .unwrap(),
            count
        );
    }
}
