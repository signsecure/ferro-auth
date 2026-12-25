use super::*;

#[tokio::test]
async fn exact_authorization_redirect() {
    let m = mock(|_, id| reply(id, "")).await;
    let client = service()
        .discover(&m.id, &MemoryClientStore::default())
        .await
        .unwrap()
        .unwrap();
    assert!(client.allows_redirect("https://example.org/cb"));
    assert!(!client.allows_redirect("https://example.org/cb/"));
    assert!(!client.allows_redirect("https://evil.org/cb"));
}
#[tokio::test]
async fn blocked_url() {
    let m = mock(|_, id| reply(id, "")).await;
    let mut o = options();
    o.is_metadata_document_url_allowed = Some(Arc::new(|_| false));
    assert!(CimdService::new(o).unwrap().resolve(&m.id).await.is_err());
    assert_eq!(m.count(), 0);
}
#[tokio::test]
async fn admin_changes_preserved() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let store = MemoryClientStore::default();
    let mut c = service().discover(&m.id, &store).await.unwrap().unwrap();
    c.disabled = true;
    c.require_pkce = false;
    c.skip_consent = true;
    c.client_credentials_scopes.push("read".into());
    store.insert(c);
    let c = service().discover(&m.id, &store).await.unwrap().unwrap();
    assert!(c.disabled && c.skip_consent && !c.require_pkce);
    assert_eq!(c.client_credentials_scopes, ["read"]);
    assert!(!c.allows_redirect("https://example.org/cb"));
}

#[tokio::test]
async fn verifies_signed_assertion_from_uncached_document() {
    use better_auth_oauth2::{
        JwtHeader, JwtVerifyOptions, SigningKeyMaterial, generate_jwk_keypair, sign_jws,
        verify_jws_with_jwks,
    };
    let (private, public) = generate_jwk_keypair("ES256").unwrap();
    let m=mock(move|_,id|Response::builder().header("content-type","application/json").header("cache-control","no-store").body(json!({"client_id":id,"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[public]}}).to_string()).unwrap()).await;
    let s = service();
    let doc = s.resolve(&m.id).await.unwrap();
    let set = s.client_jwks(&doc).await.unwrap();
    let audience = "https://example.com/oauth2/token";
    let claims =
        json!({"iss":m.id,"sub":m.id,"aud":audience,"exp":1200,"iat":1000,"jti":"assertion-1"});
    let jwt = sign_jws(
        &JwtHeader {
            alg: Some("ES256".into()),
            ..Default::default()
        },
        claims.as_object().unwrap(),
        SigningKeyMaterial::Jwk(&private),
    )
    .unwrap();
    let mut opts = JwtVerifyOptions {
        algorithms: Some(vec!["ES256".into()]),
        issuer: Some(vec![m.id.clone()]),
        audience: Some(vec![audience.into()]),
        current_time_seconds: Some(1050),
        ..Default::default()
    };
    let v = verify_jws_with_jwks(&jwt, &set, &opts).unwrap();
    assert_eq!(v.payload["sub"], m.id);
    opts.audience = Some(vec!["https://other.example.org".into()]);
    assert!(verify_jws_with_jwks(&jwt, &set, &opts).is_err());
    assert_eq!(m.count(), 1)
}

#[tokio::test]
async fn token_exchange_userinfo_and_refresh() {
    use axum::{Form, Json, routing::post};
    use better_auth_oauth2::{
        ClientIdConfig, ProviderOptions, RefreshAccessTokenParams, TokenEndpointAuth,
        ValidateAuthorizationCodeParams, generate_code_challenge, refresh_access_token,
        validate_authorization_code,
    };
    use std::collections::HashMap;
    let metadata = mock(|n, id| {
        if n == 1 {
            let mut response = reply(id, "no-cache");
            response
                .headers_mut()
                .insert("etag", "\"v1\"".parse().unwrap());
            response
        } else {
            status(304)
        }
    })
    .await;
    let verifier = "a".repeat(48);
    let challenge = generate_code_challenge(&verifier);
    let server = service();
    let store = Arc::new(MemoryClientStore::default());
    let client = server
        .discover(&metadata.id, store.as_ref())
        .await
        .unwrap()
        .unwrap();
    assert!(client.require_pkce);
    let redirect = "https://example.org/cb";
    assert!(client.allows_redirect(redirect));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app=Router::new().route("/oauth2/token",post(move|Form(body):Form<HashMap<String,String>>|{
 let server=server.clone();
 let store=store.clone();
 let challenge=challenge.clone();
 async move{
 let client=server.discover(&body["client_id"],store.as_ref()).await.unwrap().unwrap();
 assert_eq!(client.metadata.token_endpoint_auth_method,"none");
 assert!(!body.contains_key("client_secret"));
 match body["grant_type"].as_str(){
 "authorization_code"=>{
 assert!(client.allows_redirect(&body["redirect_uri"]));
 assert_eq!(body["code"],"code-1");
 assert_eq!(generate_code_challenge(&body["code_verifier"]),challenge);
 Json(json!({"access_token":"access-1","refresh_token":"refresh-1","token_type":"Bearer"}))
 }
 "refresh_token"=>{
 assert_eq!(body["refresh_token"],"refresh-1");
 Json(json!({"access_token":"access-2","token_type":"Bearer"}))
 }
 _=>panic!("unrecognized grant")
 }
 }
 })).route("/oauth2/userinfo",get(|headers:HeaderMap|async move{
 assert_eq!(headers["authorization"],"Bearer access-1");
 Json(json!({"sub":"user-1","email":"member@example.org"}))
 }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let options = ProviderOptions {
        client_id: Some(ClientIdConfig::Single(metadata.id.clone())),
        ..Default::default()
    };
    let token_endpoint = format!("{base}/oauth2/token");
    let tokens = validate_authorization_code(&ValidateAuthorizationCodeParams {
        options: options.clone(),
        code: "code-1".into(),
        redirect_uri: redirect.into(),
        token_endpoint: token_endpoint.clone(),
        code_verifier: Some(verifier),
        token_endpoint_auth: Some(TokenEndpointAuth::None),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-1"));
    let info: Value = no_redirect_client()
        .build()
        .unwrap()
        .get(format!("{base}/oauth2/userinfo"))
        .bearer_auth(tokens.access_token.unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["sub"], "user-1");
    let refreshed = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: tokens.refresh_token.unwrap(),
        options,
        token_endpoint,
        token_endpoint_auth: Some(TokenEndpointAuth::None),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(refreshed.access_token.as_deref(), Some("access-2"));
    assert_eq!(metadata.count(), 3);
    for n in [1, 2] {
        assert_eq!(metadata.header(n, "if-none-match"), "\"v1\"")
    }
}
