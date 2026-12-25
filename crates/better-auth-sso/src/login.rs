use super::*;
use better_auth::cookies::{
    expire_cookie, get_signed_cookie, set_session_cookie, set_signed_cookie,
};
use http::header::LOCATION;
fn trusted_callback(ctx: &Ctx, url: &str) -> bool {
    !url.contains(['\\', '\r', '\n'])
        && !url.starts_with("//")
        && ctx.context.is_trusted_origin(url, true)
}
async fn provider(ctx: &Ctx, o: &SsoOptions, id: &str) -> Result<Value> {
    let mut p = if let Some(p) = o.default_providers.iter().find(|v| v["providerId"] == id) {
        let mut p = p.clone();
        if p["issuer"].is_null() {
            p["issuer"] = if p["oidcConfig"].is_object() {
                p["oidcConfig"]["issuer"].clone()
            } else {
                p["samlConfig"]["issuer"].clone()
            };
        }
        p["domainVerified"] = true.into();
        p
    } else {
        find_provider(ctx, id).await?
    };
    if o.domain_verification.is_some() && p["domainVerified"] != true {
        return Err(forbidden());
    }
    if p["oidcConfig"].is_object() {
        oidc::hydrate(ctx, &mut p).await?
    }
    if p["samlConfig"].is_object() {
        saml::prepare(&mut p["samlConfig"], &saml::acs(&ctx.context.base_url, id))?
    }
    Ok(p)
}
async fn select(ctx: &Ctx, o: &SsoOptions) -> Result<Value> {
    let b = &ctx.body;
    if let Some(id) = string(b, "providerId") {
        return provider(ctx, o, id).await;
    }
    let domain = string(b, "domain").or_else(|| string(b, "email")?.split_once('@').map(|s| s.1));
    let org = if let Some(slug) = string(b, "organizationSlug") {
        let r = db(ctx)
            .find_one(FindOneArgs::new("organization", [Where::eq("slug", slug)]))
            .await?
            .ok_or_else(forbidden)?;
        Some(r["id"].as_str().ok_or_else(forbidden)?.to_owned())
    } else {
        None
    };
    let matches_default = |p: &&Value| {
        org.as_ref().map_or_else(
            || {
                domain
                    .zip(string(p, "domain"))
                    .is_some_and(|(d, domains)| domain_matches(d, domains))
            },
            |id| p["organizationId"] == *id,
        )
    };
    if let Some(p) = o
        .default_providers
        .iter()
        .filter(matches_default)
        .max_by_key(|p| {
            domain.is_some_and(|d| string(p, "domain").is_some_and(|v| v.eq_ignore_ascii_case(d)))
        })
    {
        return provider(ctx, o, required(p, "providerId")?).await;
    }
    let mut list = providers::candidates(ctx, domain, org.as_deref(), true).await?;
    if list.is_empty() && o.domain_verification.is_none() {
        list = providers::candidates(ctx, domain, org.as_deref(), false).await?;
    }
    let mut matches = list.iter();
    let p = matches.next().ok_or_else(|| bad("NO_PROVIDER"))?;
    if matches.next().is_some() {
        return Err(bad("AMBIGUOUS_PROVIDER"));
    }
    provider(ctx, o, required(p, "providerId")?).await
}
fn cookie(ctx: &Ctx, state: &str, saml: bool) -> BetterAuthCookie {
    let mut c = ctx.context.auth_cookies.session_token.clone();
    c.name = format!("{}.sso.{}", c.name, hash(state));
    c.attributes.max_age = Some(300);
    if saml && c.attributes.secure == Some(true) {
        c.attributes.same_site = Some(SameSite::None)
    }
    c
}
async fn begin(ctx: &Ctx, o: &SsoOptions) -> Result<Value> {
    let p = select(ctx, o).await?;
    let id = required(&p, "providerId")?;
    let saml = match string(&ctx.body, "providerType") {
        Some("saml") => true,
        Some("oidc") => false,
        None => p["oidcConfig"].is_null(),
        _ => return Err(bad("INVALID_PROVIDER_TYPE")),
    };
    let callback = required(&ctx.body, "callbackURL")?;
    if ["callbackURL", "newUserCallbackURL", "errorCallbackURL"]
        .iter()
        .filter_map(|k| string(&ctx.body, k))
        .any(|s| !trusted_callback(ctx, s))
    {
        return Err(bad("INVALID_CALLBACK"));
    }
    let state = random();
    let request = format!("_{}", random());
    let data = json!({"ref":provider_reference(&p),"saml":saml,"request":request,"nonce":random(),"verifier":random(),"callback":callback,"error":ctx.body["errorCallbackURL"],"new":ctx.body["newUserCallbackURL"],"signup":ctx.body["requestSignUp"]});
    let response = if saml {
        saml::request(
            &p["samlConfig"],
            &saml::acs(&ctx.context.base_url, id),
            &request,
            &state,
        )?
    } else {
        oidc::authorize(ctx, &p, &state, &data)?
    };
    let internal = ctx.context.require_internal_adapter()?;
    if !internal
        .reserve_verification_value(
            &format!("sso-state:{}", hash(&state)),
            &data.to_string(),
            Utc::now() + Duration::minutes(5),
        )
        .await?
    {
        return Err(conflict());
    }
    set_signed_cookie(ctx, &cookie(ctx, &state, saml), &state)?;
    Ok(response)
}
async fn finish(ctx: &Ctx, o: &SsoOptions, saml: bool) -> Result<Value> {
    if o.hooks.is_some()
        && ctx
            .context
            .adapter
            .options()
            .is_none_or(|x| x.adapter_config.transaction.is_none())
    {
        return Err(error(
            StatusCode::NOT_IMPLEMENTED,
            "SSO_USER_RESOLUTION_REQUIRES_NATIVE_TRANSACTIONS",
        ));
    }
    let internal = ctx.context.require_internal_adapter()?;
    let path_id = ctx.params.get("providerId").map(String::as_str);
    let state = if saml {
        string(&ctx.body, "RelayState")
    } else {
        ctx.query.get("state").and_then(Value::as_str)
    };
    if let Some(state) = state {
        let c = cookie(ctx, state, saml);
        if get_signed_cookie(ctx, &c.name).as_deref() != Some(state) {
            return Err(bad("INVALID_STATE"));
        }
        expire_cookie(ctx, &c)?;
        let r = internal
            .consume_verification_value(&format!("sso-state:{}", hash(state)))
            .await?
            .ok_or_else(|| bad("INVALID_STATE"))?;
        let v: Value = serde_json::from_str(&r.value)?;
        let id = required(&v["ref"], "providerId")?;
        if v["saml"] != saml || path_id.is_some_and(|p| p != id) {
            return Err(forbidden());
        }
        let outcome = async {
            if !saml && let Some(code) = ctx.query.get("error").and_then(Value::as_str) {
                return Err(bad(code));
            }
            let p = provider(ctx, o, id).await?;
            if provider_reference(&p) != v["ref"] {
                return Err(conflict());
            }
            Box::pin(complete(ctx, o, saml, &p, &v)).await
        }
        .await;
        if let Err(e) = &outcome
            && let Some(url) = string(&v, "error").filter(|u| trusted_callback(ctx, u))
        {
            let code = e
                .as_api_error()
                .and_then(|a| a.code())
                .unwrap_or("SSO_CALLBACK_FAILED");
            let (base, fragment) = url
                .split_once('#')
                .map_or((url, "".to_owned()), |(b, f)| (b, format!("#{f}")));
            let sep = if base.contains('?') { '&' } else { '?' };
            let params = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("error", code)
                .finish();
            return redirect(ctx, &format!("{base}{sep}{params}{fragment}"));
        }
        outcome
    } else if saml && o.allow_idp_initiated {
        let p = provider(ctx, o, path_id.ok_or_else(forbidden)?).await?;
        let config = &p["samlConfig"];
        let callback =
            string(config, "idpInitiatedCallbackUrl").or_else(|| string(config, "callbackUrl"));
        let v = json!({"callback":callback});
        Box::pin(complete(ctx, o, saml, &p, &v)).await
    } else {
        Err(bad("INVALID_STATE"))
    }
}
async fn complete(ctx: &Ctx, o: &SsoOptions, saml: bool, p: &Value, data: &Value) -> Result<Value> {
    let internal = ctx.context.require_internal_adapter()?;
    let id = required(p, "providerId")?;
    let claims = if saml {
        let a = saml::validate(
            required(&ctx.body, "SAMLResponse")?,
            &p["samlConfig"],
            &saml::acs(&ctx.context.base_url, id),
            string(data, "request"),
            o.clock_skew_ms,
        )?;
        let key = hash(&json!([id, a.id]).to_string());
        if !internal
            .reserve_verification_value(
                &format!("saml-used-assertion:{key}"),
                "1",
                chrono::DateTime::from_timestamp_millis(a.expires).ok_or_else(forbidden)?,
            )
            .await?
        {
            return Err(bad("REPLAYED_ASSERTION"));
        }
        a.claims
    } else {
        Box::pin(oidc::exchange(ctx, o, p, data)).await?
    };
    let target = required(data, "callback")?;
    if !trusted_callback(ctx, target) {
        return Err(forbidden());
    }
    let (session, new) = run_with_transaction(&ctx.context.adapter, || {
        Box::pin(resolve(ctx, o, p, &claims, saml, data["signup"] == true))
    })
    .await?;
    let target = if new {
        string(data, "new").unwrap_or(target)
    } else {
        target
    };
    if !trusted_callback(ctx, target) {
        return Err(forbidden());
    }
    set_session_cookie(ctx, session, None).await?;
    redirect(ctx, target)
}
fn redirect(ctx: &Ctx, target: &str) -> Result<Value> {
    ctx.set_status(StatusCode::FOUND);
    ctx.set_header(
        LOCATION,
        target.parse().map_err(|_| bad("INVALID_REDIRECT"))?,
    );
    Ok(json!({"url":target,"redirect":true}))
}
pub(super) async fn resolve(
    ctx: &Ctx,
    o: &SsoOptions,
    p: &Value,
    claims: &Value,
    saml: bool,
    signup: bool,
) -> Result<(SessionWithUser, bool)> {
    if p["id"].is_string() {
        lock_provider(ctx, p).await?
    }
    let internal = ctx.context.require_internal_adapter()?;
    let id = required(p, "providerId")?;
    let cfg = &p[if saml { "samlConfig" } else { "oidcConfig" }];
    let mapped =
        |key: &str, default: &str| claims.get(string(&cfg["mapping"], key).unwrap_or(default));
    let scalar = |key: &str, default: &str| {
        mapped(key, default)
            .and_then(|v| {
                if saml && v.is_array() {
                    v.get(0)
                } else {
                    Some(v)
                }
            })
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let sub = if saml {
        string(claims, "nameID")
    } else {
        scalar("id", "sub")
    }
    .ok_or_else(forbidden)?;
    let email = scalar("email", "email")
        .or_else(|| saml.then_some(sub))
        .ok_or_else(forbidden)?
        .to_lowercase();
    if !email
        .split_once('@')
        .is_some_and(|(_, d)| validate_email_domain(&email, d))
    {
        return Err(forbidden());
    }
    let full = [
        scalar("firstName", "givenName"),
        scalar("lastName", "surname"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    let name = if saml && !full.is_empty() {
        &full
    } else if saml {
        scalar("name", "displayName")
            .or_else(|| string(claims, "name"))
            .unwrap_or(sub)
    } else {
        scalar("name", "name").unwrap_or(&email)
    };
    let verified =
        p["domainVerified"] == true && validate_email_domain(&email, required(p, "domain")?);
    let email_verified = verified
        && o.trust_email_verified
        && if saml {
            string(&cfg["mapping"], "emailVerified").is_some()
                && scalar("emailVerified", "email_verified")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        } else {
            mapped("emailVerified", "email_verified").is_some_and(|v| v == true || v == "true")
        };
    let key = AccountKey {
        provider_id: id.into(),
        account_id: sub.into(),
    };
    let override_id = if let Some(h) = &o.hooks {
        h.resolve_user(ctx, p, claims).await?
    } else {
        None
    };
    let (user, new) = match internal.find_account_owner_by_key(&key).await? {
        Some(AccountOwner::Owned { user, .. }) => {
            if override_id.is_some_and(|id| user.id != id) {
                return Err(forbidden());
            }
            (*user, false)
        }
        Some(AccountOwner::Orphaned { .. }) => return Err(forbidden()),
        None => {
            let (user, new) = if let Some(uid) = override_id {
                let user = internal
                    .find_user_by_id(&uid)
                    .await?
                    .ok_or_else(forbidden)?;
                if !user.email.eq_ignore_ascii_case(&email) {
                    return Err(forbidden());
                }
                (user, false)
            } else if let Some(existing) = internal.find_user_by_email(&email, false).await? {
                let policy = &ctx.context.options.account.account_linking;
                if !verified
                    || policy.enabled == Some(false)
                    || policy.disable_implicit_linking == Some(true)
                    || !existing.user.email_verified
                        && policy.require_local_email_verified != Some(false)
                {
                    return Err(forbidden());
                }
                (existing.user, false)
            } else {
                if o.disable_implicit_sign_up && !signup {
                    return Err(forbidden());
                }
                let source = UserProvisioningSource {
                    method: if saml {
                        ValidateUserInfoMethod::SsoSaml
                    } else {
                        ValidateUserInfoMethod::SsoOidc
                    },
                    oauth: None,
                    sso: Some(ProviderInfo {
                        provider_id: id.into(),
                        profile: claims.as_object().cloned(),
                    }),
                };
                let mut attrs = json!({"name":name,"email":email,"emailVerified":email_verified,"image":scalar("image","picture")});
                if saml && let Some(extra) = cfg["mapping"]["extraFields"].as_object() {
                    for (key, source) in extra {
                        if (key == "image"
                            || ctx
                                .context
                                .options
                                .user
                                .model
                                .additional_fields
                                .get(key)
                                .is_some_and(|f| f.input != Some(false)))
                            && !matches!(
                                key.as_str(),
                                "id" | "email"
                                    | "emailVerified"
                                    | "name"
                                    | "createdAt"
                                    | "updatedAt"
                            )
                            && let Some(v) = source.as_str().and_then(|field| claims.get(field))
                        {
                            attrs[key] = v.clone();
                        }
                    }
                }
                (internal.create_user(record(attrs), source).await?, true)
            };
            internal
                .link_account(record(
                    json!({"providerId":id,"accountId":sub,"userId":user.id}),
                ))
                .await?;
            (user, new)
        }
    };
    if let Some(h) = &o.hooks
        && (new || o.provision_user_on_every_login)
    {
        h.provision_user(ctx, &user, p, claims).await?
    }
    if !o.disable_organization_provisioning
        && (o.domain_verification.is_none() || p["domainVerified"] == true)
        && ctx.context.has_plugin("organization")
        && let Some(org) = string(p, "organizationId")
    {
        assign(ctx, &user, org).await?;
    }
    let session = internal
        .create_session(
            &user.id,
            CreateSessionOptions {
                defer_secondary_storage_writes: true,
                ..Default::default()
            },
        )
        .await?;
    Ok((SessionWithUser { user, session }, new))
}
pub(crate) async fn dispatch(ctx: &Ctx, o: &SsoOptions, name: &str) -> Result<EndpointResponse> {
    if name == "spMetadata" {
        let id = ctx
            .query
            .get("providerId")
            .and_then(Value::as_str)
            .ok_or_else(forbidden)?;
        let p = provider(ctx, o, id).await?;
        let body = saml::metadata(&p["samlConfig"], &saml::acs(&ctx.context.base_url, id))?;
        return Ok(EndpointResponse::Response(
            http::Response::builder()
                .header("content-type", "application/samlmetadata+xml")
                .header("x-content-type-options", "nosniff")
                .header("content-security-policy", "default-src 'none'; sandbox")
                .body(body.into())
                .map_err(|_| bad("INVALID_METADATA"))?,
        ));
    }
    let v = if name == "signInSSO" {
        Box::pin(begin(ctx, o)).await?
    } else {
        Box::pin(finish(
            ctx,
            o,
            matches!(name, "acsEndpoint" | "samlCallback"),
        ))
        .await?
    };
    Ok(v.into())
}
async fn assign(ctx: &Ctx, user: &User, org: &str) -> Result<()> {
    let email = user.email.trim().to_lowercase();
    let db = db(ctx);
    let bound = Where::eq("organizationId", org);
    if db
        .find_one(FindOneArgs::new(
            "member",
            [bound.clone(), Where::eq("userId", user.id.clone())],
        ))
        .await?
        .is_none()
        && db
            .find_one(FindOneArgs::new(
                "invitation",
                [
                    bound,
                    Where::eq("email", email).insensitive(),
                    Where::new("expiresAt", Operator::Gt, Utc::now()),
                    Where::eq("status", "pending"),
                ],
            ))
            .await?
            .is_none()
    {
        let mut row = record(json!({"organizationId":org,"userId":user.id,"role":"member"}));
        row.insert("createdAt".into(), Utc::now().into());
        db.create(CreateArgs::new("member", row)).await?;
    }

    Ok(())
}
pub(crate) async fn by_domain(ctx: &Ctx) -> Result<()> {
    if !ctx.context.has_plugin("organization") {
        return Ok(());
    }
    let Some(session) = ctx.new_session() else {
        return Ok(());
    };
    let Some(user) = ctx
        .context
        .require_internal_adapter()?
        .find_user_by_id(&session.user.id)
        .await?
    else {
        return Ok(());
    };
    if !user.email_verified {
        return Ok(());
    }
    let domain = user.email.split_once('@').map(|(_, d)| d);
    let providers = providers::candidates(ctx, domain, None, true).await?;
    let mut targets = providers.iter().filter(|p| {
        p["domainVerified"] == true
            && string(p, "organizationId").is_some()
            && string(p, "domain").is_some_and(|d| validate_email_domain(&user.email, d))
    });
    let Some(first) = targets.next() else {
        return Ok(());
    };
    let org = required(first, "organizationId")?;
    if targets.any(|p| p["organizationId"] != org) {
        return Ok(());
    }
    lock_provider(ctx, first).await?;
    assign(ctx, &user, org).await
}
