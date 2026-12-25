//! OIDC discovery and authorization code flow.
use super::*;
use better_auth_crypto::jwt::{Jwks, JwsAlgorithm, decode_protected_header, verify_jws_with_jwks};
use better_auth_utils::is_public_routable_host;
use reqwest::{Client, redirect::Policy};
use std::time::Duration;
use url::Url;

pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

pub(super) fn endpoint(ctx: &Ctx, raw: &str) -> Result<Url> {
    let u = Url::parse(raw).map_err(|_| bad("INVALID_ENDPOINT"))?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.host().is_none()
        || !(u.scheme() == "https"
            || u.scheme() == "http"
                && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        || !(u.host_str().is_some_and(is_public_routable_host)
            || ctx.context.is_trusted_origin(raw, false))
    {
        return Err(bad("UNTRUSTED_ENDPOINT"));
    }
    Ok(u)
}
async fn client(ctx: &Ctx, u: &Url) -> Result<Client> {
    let mut builder = Client::builder().no_proxy();
    // Pin the validated answers for this request, preserving Host and TLS SNI.
    if let Some(host) = u.domain()
        && !ctx.context.is_trusted_origin(u.as_str(), false)
    {
        let port = u
            .port_or_known_default()
            .ok_or_else(|| bad("INVALID_ENDPOINT"))?;
        let answers = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| bad("OIDC_FETCH_FAILED"))?
        .map_err(|_| bad("OIDC_FETCH_FAILED"))?
        .collect::<Vec<_>>();
        if answers.is_empty()
            || answers
                .iter()
                .any(|a| !is_public_routable_host(&a.ip().to_string()))
        {
            return Err(bad("UNTRUSTED_ENDPOINT"));
        }
        builder = builder.resolve_to_addrs(host, &answers);
    }
    builder
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| bad("HTTP_CLIENT_ERROR"))
}
async fn fetch(req: reqwest::RequestBuilder) -> Result<Value> {
    let mut response = req.send().await.map_err(|_| bad("OIDC_FETCH_FAILED"))?;
    const MAX: usize = 1024 * 1024;
    if !response.status().is_success() || response.content_length().is_some_and(|n| n > MAX as u64)
    {
        return Err(bad("OIDC_FETCH_FAILED"));
    }
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| bad("OIDC_FETCH_FAILED"))?
    {
        if chunk.len() > MAX - data.len() {
            return Err(bad("OIDC_RESPONSE_TOO_LARGE"));
        }
        data.extend_from_slice(&chunk)
    }
    serde_json::from_slice::<Value>(&data)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| bad("INVALID_OIDC_RESPONSE"))
}
pub fn select_auth_method(doc: &Value) -> &'static str {
    if let Some(methods) = doc["token_endpoint_auth_methods_supported"].as_array() {
        for method in [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ] {
            if methods.iter().any(|m| m == method) {
                return method;
            }
        }
    }
    "client_secret_basic"
}
pub fn normalize_url(issuer: &str, raw: &str) -> Result<Url> {
    let url = Url::parse(raw)
        .or_else(|_| {
            let mut base = Url::parse(issuer)?;
            base.set_path(&format!("{}/", base.path().trim_end_matches('/')));
            base.join(raw.trim_start_matches('/'))
        })
        .map_err(|_| bad("INVALID_ENDPOINT"))?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(bad("INVALID_ENDPOINT"));
    }
    Ok(url)
}
pub(crate) async fn hydrate(ctx: &Ctx, p: &mut Value) -> Result<()> {
    let issuer = required(p, "issuer")?.to_owned();
    let cfg = &mut p["oidcConfig"];
    required(cfg, "clientId")?;
    cfg["issuer"] = issuer.clone().into();
    let fields = [
        ("authorizationEndpoint", "authorization_endpoint"),
        ("tokenEndpoint", "token_endpoint"),
        ("jwksEndpoint", "jwks_uri"),
        ("userInfoEndpoint", "userinfo_endpoint"),
    ];
    if fields[..3].iter().any(|(k, _)| cfg[*k].is_null()) {
        if cfg["skipDiscovery"] == true {
            return Err(bad("MISSING_ENDPOINT"));
        }
        let discovery = string(cfg, "discoveryEndpoint")
            .map(String::from)
            .unwrap_or_else(|| discovery_url(&issuer));
        let u = endpoint(ctx, &discovery)?;
        let doc = fetch(client(ctx, &u).await?.get(u)).await?;
        if doc["issuer"] != issuer {
            return Err(bad("ISSUER_MISMATCH"));
        }
        cfg["discoveryEndpoint"] = discovery.into();
        for (key, name) in fields {
            if doc[name].is_null() && key == "userInfoEndpoint" {
                continue;
            }
            let url = normalize_url(&issuer, required(&doc, name)?)?;
            endpoint(ctx, url.as_str())?;
            if cfg[key].is_null() {
                cfg[key] = url.as_str().into()
            }
        }
        if cfg["tokenEndpointAuthentication"].is_null() {
            cfg["tokenEndpointAuthentication"] = select_auth_method(&doc).into()
        }
    }
    for (k, _) in fields {
        if k != "userInfoEndpoint" || !cfg[k].is_null() {
            endpoint(ctx, required(cfg, k)?)?;
        }
    }
    Ok(())
}

pub fn verify_id_token(
    token: &str,
    mut keys: Jwks,
    issuer: &str,
    client: &str,
    nonce: &str,
) -> Result<Value> {
    let invalid = || bad("INVALID_ID_TOKEN");
    let header = decode_protected_header(token).ok_or_else(invalid)?;
    keys.keys.retain(|k| {
        k.get("use").is_none_or(|v| v == "sig")
            && k.get("alg").is_none_or(|a| a == &header["alg"])
            && k.get("key_ops").is_none_or(|v| {
                v.as_array()
                    .is_some_and(|a| a.iter().any(|o| o == "verify"))
            })
    });
    use JwsAlgorithm::*;
    let claims = if matches!(
        header["alg"].as_str(),
        Some("RS384" | "RS512" | "PS384" | "PS512" | "ES512")
    ) {
        use better_auth_oauth2::jws::{JwtVerifyOptions, RawJwks, verify_jws_with_raw_jwks};
        let opts = JwtVerifyOptions {
            algorithms: Some(vec![
                "RS384".into(),
                "RS512".into(),
                "PS384".into(),
                "PS512".into(),
                "ES512".into(),
            ]),
            ..Default::default()
        };
        let verified = verify_jws_with_raw_jwks(token, &RawJwks(json!({"keys":keys.keys})), &opts)
            .map_err(|_| invalid())?;
        Value::Object(verified.payload)
    } else {
        verify_jws_with_jwks(token, &keys, &[RS256, PS256, ES256, ES384, EdDSA])
            .ok_or_else(invalid)?
    };
    let aud = &claims["aud"];
    let multi = aud.as_array().is_some_and(|v| v.len() > 1);
    if !(aud == client
        || aud
            .as_array()
            .is_some_and(|v| v.iter().all(Value::is_string) && v.iter().any(|x| x == client)))
        || (multi || claims.get("azp").is_some()) && claims["azp"] != client
        || claims["iss"] != issuer
        || nonce.is_empty()
        || claims["nonce"] != nonce
        || claims["exp"]
            .as_i64()
            .is_none_or(|n| n <= Utc::now().timestamp())
        || string(&claims, "sub").is_none()
    {
        return Err(invalid());
    }
    Ok(claims)
}
fn redirect(ctx: &Ctx, p: &Value) -> String {
    format!(
        "{}/sso/callback/{}",
        ctx.context.base_url,
        p["providerId"].as_str().unwrap_or_default()
    )
}
pub(crate) fn authorize(ctx: &Ctx, p: &Value, state: &str, data: &Value) -> Result<Value> {
    let cfg = &p["oidcConfig"];
    let mut u = endpoint(ctx, required(cfg, "authorizationEndpoint")?)?;
    let mut scopes = ctx.body["scopes"]
        .as_array()
        .or_else(|| cfg["scopes"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    if scopes.is_empty() {
        scopes.extend(["email", "profile"])
    }
    if !scopes.contains(&"openid") {
        scopes.push("openid")
    }
    let mut q = u.query_pairs_mut();
    q.append_pair("client_id", required(cfg, "clientId")?)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect(ctx, p))
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", state)
        .append_pair("nonce", required(data, "nonce")?);
    if cfg["pkce"] != false {
        q.append_pair("code_challenge", &hash(required(data, "verifier")?))
            .append_pair("code_challenge_method", "S256");
    }
    if let Some(h) = string(&ctx.body, "loginHint") {
        q.append_pair("login_hint", h);
    }
    for k in ["prompt", "display", "ui_locales", "acr_values", "max_age"] {
        if let Some(v) = string(&ctx.body["additionalParams"], k) {
            q.append_pair(k, v);
        }
    }
    drop(q);
    Ok(json!({"url":u,"redirect":true}))
}
pub(crate) async fn exchange(
    ctx: &Ctx,
    options: &SsoOptions,
    p: &Value,
    data: &Value,
) -> Result<Value> {
    let cfg = &p["oidcConfig"];
    let id = required(cfg, "clientId")?;
    let code = ctx
        .query
        .get("code")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("MISSING_CODE"))?;
    let token_url = endpoint(ctx, required(cfg, "tokenEndpoint")?)?;
    let mut req = client(ctx, &token_url).await?.post(token_url);
    let uri = redirect(ctx, p);
    let mut form = vec![
        ("code", code),
        ("grant_type", "authorization_code"),
        ("redirect_uri", &uri),
    ];
    if cfg["pkce"] != false {
        form.push(("code_verifier", required(data, "verifier")?))
    }
    let assertion;
    if cfg["tokenEndpointAuthentication"] == "private_key_jwt" {
        use better_auth_oauth2::{
            CLIENT_ASSERTION_TYPE, SignPrivateKeyJwtParams, sign_private_key_jwt_client_assertion,
        };
        let endpoint = required(cfg, "tokenEndpoint")?;
        let kid = string(cfg, "privateKeyId");
        let (pem, jwk) = if let Some(resolver) = &options.private_key_resolver {
            (
                Some(
                    resolver
                        .resolve(
                            required(p, "providerId")?,
                            required(p, "issuer")?,
                            endpoint,
                            kid,
                        )
                        .await?,
                ),
                None,
            )
        } else {
            let source = options
                .default_providers
                .iter()
                .find(|v| {
                    v["providerId"] == p["providerId"]
                        && (v["issuer"] == p["issuer"] || v["oidcConfig"]["issuer"] == p["issuer"])
                })
                .ok_or_else(|| bad("MISSING_PRIVATE_KEY"))?;
            let key = &source["privateKey"];
            let pem = string(key, "privateKeyPem")
                .or_else(|| string(source, "privateKeyPem"))
                .map(String::from);
            let jwk = key
                .get("privateKeyJwk")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| bad("INVALID_PRIVATE_KEY"))?;
            (pem, jwk)
        };
        assertion = sign_private_key_jwt_client_assertion(&SignPrivateKeyJwtParams {
            client_id: id.into(),
            token_endpoint: endpoint.into(),
            private_key_jwk: jwk,
            private_key_pem: pem,
            kid: kid.map(String::from),
            algorithm: string(cfg, "privateKeyAlgorithm").map(String::from),
            expires_in: None,
        })
        .map_err(|_| bad("CLIENT_ASSERTION_FAILED"))?;
        form.extend([
            ("client_id", id),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE),
            ("client_assertion", &assertion),
        ]);
    } else if let Some(secret) = string(cfg, "clientSecret") {
        if cfg["tokenEndpointAuthentication"] == "client_secret_post"
            || cfg["tokenEndpointAuthentication"] == "post"
        {
            form.extend([("client_id", id), ("client_secret", secret)])
        } else {
            req = req.basic_auth(id, Some(secret))
        }
    } else {
        form.push(("client_id", id))
    }
    let tokens = fetch(req.form(&form)).await?;
    let jwks = endpoint(ctx, required(cfg, "jwksEndpoint")?)?;
    let keys = fetch(client(ctx, &jwks).await?.get(jwks)).await?;
    let mut claims = verify_id_token(
        required(&tokens, "id_token")?,
        serde_json::from_value(keys).map_err(|_| bad("INVALID_JWKS"))?,
        required(p, "issuer")?,
        id,
        required(data, "nonce")?,
    )?;
    if let (Some(url), Some(access)) = (
        string(cfg, "userInfoEndpoint"),
        string(&tokens, "access_token"),
    ) {
        let url = endpoint(ctx, url)?;
        let info = fetch(client(ctx, &url).await?.get(url).bearer_auth(access)).await?;
        if info["sub"] != claims["sub"] {
            return Err(bad("INVALID_USERINFO"));
        }
        for (k, v) in info.as_object().unwrap() {
            if !matches!(k.as_str(), "iss" | "aud" | "nonce" | "exp") {
                claims[k] = v.clone()
            }
        }
    }
    Ok(claims)
}
