use super::*;
use better_auth_plugins_org::organization::Member;

pub fn parse_provider_domains(raw: &str) -> Option<Vec<String>> {
    let mut domains = vec![];
    for entry in raw.split(',').filter(|s| !s.trim().is_empty()) {
        let s = entry.trim();
        if s.is_empty() || s.contains(['@', '\\', '?', '#']) {
            return None;
        }
        let url = url::Url::parse(&if s.contains("://") {
            s.to_owned()
        } else {
            format!("https://{s}")
        })
        .ok()?;
        let host = url.domain()?.to_lowercase();
        if !matches!(url.scheme(), "http" | "https")
            || host.len() > 253
            || host.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        if !domains.contains(&host) {
            domains.push(host)
        }
    }
    (!domains.is_empty()).then_some(domains)
}
pub fn domain_matches(search: &str, list: &str) -> bool {
    let s = search.trim().to_lowercase();
    !s.contains(['/', ':', '@', '\\'])
        && parse_provider_domains(list).is_some_and(|domains| {
            domains
                .iter()
                .any(|d| s == *d || s.ends_with(&format!(".{d}")))
        })
}
pub fn validate_email_domain(email: &str, list: &str) -> bool {
    email.split_once('@').is_some_and(|(local, d)| {
        !local.is_empty()
            && d.trim() == d
            && !email.chars().any(char::is_whitespace)
            && !d.contains(['@', '/', '\\', ':', ','])
            && parse_provider_domains(d).is_some_and(|v| v.len() == 1)
            && domain_matches(d, list)
    })
}
fn strip_secrets(v: &mut Value) {
    if let Some(m) = v.as_object_mut() {
        m.retain(|k, _| {
            !matches!(
                k.as_str(),
                "clientSecret"
                    | "privateKey"
                    | "privateKeyPem"
                    | "privateKeyJwk"
                    | "privateKeyPass"
                    | "encPrivateKey"
                    | "encPrivateKeyPass"
                    | "domainVerificationToken"
                    | "tokenExpires"
            )
        });
        for x in m.values_mut() {
            strip_secrets(x)
        }
    } else if let Some(items) = v.as_array_mut() {
        for item in items {
            strip_secrets(item)
        }
    }
}
pub fn provider_reference(p: &Value) -> Value {
    let source = match string(p, "id") {
        Some(id) => json!({"type":"persisted","recordId":id}),
        None => json!({"type":"configured"}),
    };
    let mut config = json!({});
    for k in [
        "domain",
        "domainVerified",
        "issuer",
        "organizationId",
        "oidcConfig",
        "samlConfig",
    ] {
        if !p[k].is_null() {
            config[k] = p[k].clone()
        }
    }
    strip_secrets(&mut config);
    json!({"providerId":p["providerId"],"source":source,"authenticationConfigurationFingerprint":hash(&config.to_string())})
}
fn additional(o: &SsoOptions) -> impl Iterator<Item = (&String, &F)> {
    o.schema
        .get(TABLE)
        .into_iter()
        .flat_map(|m| m.additional_fields.iter())
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "id" | "issuer"
                    | "providerId"
                    | "domain"
                    | "userId"
                    | "organizationId"
                    | "samlConfig"
                    | "oidcConfig"
                    | "domainVerified"
                    | "domainVerificationToken"
                    | "revision"
                    | "tokenExpires"
            )
        })
}
fn public(p: &Value, ctx: &Ctx, o: &SsoOptions) -> Value {
    let mut v = json!({});
    for k in [
        "id",
        "providerId",
        "domain",
        "domainVerified",
        "issuer",
        "organizationId",
    ] {
        v[k] = p[k].clone()
    }
    if let Some(client) = string(&p["oidcConfig"], "clientId") {
        let tail = if client.chars().count() > 4 {
            client
                .chars()
                .skip(client.chars().count() - 4)
                .collect::<String>()
        } else {
            String::new()
        };
        v["oidcConfig"] = json!({"clientIdLastFour":format!("****{tail}"),"discoveryEndpoint":p["oidcConfig"]["discoveryEndpoint"],"scopes":p["oidcConfig"]["scopes"],"pkce":p["oidcConfig"]["pkce"]});
        v["type"] = "oidc".into();
    }
    if p["samlConfig"].is_object() {
        v["type"] = "saml".into();
        v["samlConfig"] = json!({"entryPoint":p["samlConfig"]["entryPoint"],"spMetadataUrl":format!("{}/sso/saml2/sp/metadata?providerId={}",ctx.context.base_url,p["providerId"].as_str().unwrap_or_default())})
    }
    for (k, field) in additional(o) {
        if field.returned != Some(false) && p.get(k).is_some() {
            v[k] = p[k].clone()
        }
    }
    for (key, fields) in [
        (
            "oidcConfig",
            &[
                "authorizationEndpoint",
                "tokenEndpoint",
                "userInfoEndpoint",
                "jwksEndpoint",
                "tokenEndpointAuthentication",
            ][..],
        ),
        (
            "samlConfig",
            &[
                "callbackUrl",
                "idpInitiatedCallbackUrl",
                "audience",
                "wantAssertionsSigned",
                "authnRequestsSigned",
                "identifierFormat",
                "signatureAlgorithm",
                "digestAlgorithm",
            ][..],
        ),
    ] {
        for field in fields {
            if let Some(data) = p[key].get(field) {
                v[key][field] = data.clone()
            }
        }
    }
    if v["type"] == "saml" {
        v["spMetadataUrl"] = v["samlConfig"]["spMetadataUrl"].clone()
    }
    v
}
fn decode(r: DbRecord) -> Result<Value> {
    let mut v: Value = DbValue::Object(r).into();
    for k in ["oidcConfig", "samlConfig"] {
        if let Some(s) = v[k].as_str() {
            v[k] = serde_json::from_str(s)?
        }
    }
    Ok(v)
}
pub async fn find_provider(ctx: &Ctx, id: &str) -> Result<Value> {
    db(ctx)
        .find_one(FindOneArgs::new(TABLE, [Where::eq("providerId", id)]))
        .await?
        .map(decode)
        .transpose()?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "PROVIDER_NOT_FOUND"))
}
async fn query(ctx: &Ctx, conditions: Vec<Where>) -> Result<Vec<Value>> {
    let mut args = FindManyArgs::new(TABLE, conditions);
    args.limit = Some(100);
    args.sort_by = Some(SortBy {
        field: "id".into(),
        direction: SortDirection::Asc,
    });
    let mut rows = Vec::new();
    loop {
        let batch = db(ctx).find_many(args.clone()).await?;
        let n = batch.len();
        for row in batch {
            rows.push(decode(row)?);
        }
        if n < 100 {
            return Ok(rows);
        }
        args.offset = Some(rows.len() as u64);
    }
}
pub(crate) async fn candidates(
    ctx: &Ctx,
    domain: Option<&str>,
    org: Option<&str>,
    verified: bool,
) -> Result<Vec<Value>> {
    let lookup = |condition| {
        let mut filters = vec![condition];
        if verified {
            filters.push(Where::eq("domainVerified", true));
        }
        query(ctx, filters)
    };
    if let Some(id) = org {
        return lookup(Where::eq("organizationId", id)).await;
    }
    let d = domain
        .ok_or_else(|| bad("NO_PROVIDER"))?
        .trim()
        .to_lowercase();
    if !domain_matches(&d, &d) {
        return Err(bad("INVALID_DOMAIN"));
    }
    let exact = lookup(Where::eq("domain", d.clone())).await?;
    if !exact.is_empty() {
        return Ok(exact);
    }
    // Legacy rows may store a comma-separated list, mixed case or a URL.
    let mut suffix = d.as_str();
    loop {
        let mut rows =
            lookup(Where::new("domain", Operator::Contains, suffix).insensitive()).await?;
        rows.retain(|p| {
            string(p, "domain")
                .and_then(parse_provider_domains)
                .is_some_and(|ds| ds.iter().any(|s| s == suffix))
        });
        if !rows.is_empty() {
            return Ok(rows);
        }
        let Some((_, rest)) = suffix.split_once('.') else {
            return Ok(rows);
        };
        // Avoid a broad contains query for a top-level suffix such as "com".
        if !rest.contains('.') {
            return lookup(Where::eq("domain", rest)).await;
        }
        suffix = rest;
    }
}
fn guard(p: &Value) -> Result<[Where; 2]> {
    Ok([
        Where::eq("id", required(p, "id")?),
        Where::eq("revision", p["revision"].as_i64().ok_or_else(conflict)?),
    ])
}
async fn write(ctx: &Ctx, p: &Value, mut patch: Value) -> Result<()> {
    patch["revision"] = json!(p["revision"].as_i64().ok_or_else(conflict)? + 1);
    if db(ctx)
        .update_many(UpdateArgs::new(TABLE, guard(p)?, record(patch)))
        .await?
        != 1
    {
        return Err(conflict());
    }
    Ok(())
}
/// Fence provider replacement in the caller's account-link transaction.
pub async fn lock_provider(ctx: &Ctx, p: &Value) -> Result<()> {
    if db(ctx)
        .update_many(UpdateArgs::new(
            TABLE,
            guard(p)?,
            record(json!({"providerId":p["providerId"]})),
        ))
        .await?
        != 1
    {
        return Err(conflict());
    }
    Ok(())
}
async fn admin(ctx: &Ctx, user: &str, org: &str) -> Result<bool> {
    if !ctx.context.has_plugin("organization") {
        return Ok(false);
    }
    let row = db(ctx)
        .find_one(FindOneArgs::new(
            "member",
            [Where::eq("organizationId", org), Where::eq("userId", user)],
        ))
        .await?;
    Ok(row.map(Member).is_some_and(|m| {
        m.role()
            .split(',')
            .any(|s| matches!(s.trim(), "admin" | "owner"))
    }))
}
async fn allowed(ctx: &Ctx, user: &str, p: &Value) -> Result<bool> {
    if let Some(org) = string(p, "organizationId") {
        admin(ctx, user, org).await
    } else {
        Ok(p["userId"] == user)
    }
}
fn token() -> Value {
    json!({"domainVerificationToken":random(),"tokenExpires":(Utc::now()+Duration::days(7)).timestamp()})
}
async fn verification(ctx: &Ctx, o: &SsoOptions, p: &Value, verify: bool) -> Result<Value> {
    if p["domainVerified"] == true {
        return Err(error(StatusCode::CONFLICT, "DOMAIN_VERIFIED"));
    }
    let resolver = o.domain_verification.as_ref().ok_or_else(forbidden)?;
    let active = p["tokenExpires"]
        .as_i64()
        .is_some_and(|v| v > Utc::now().timestamp());
    if !verify {
        let v = if active {
            p.clone()
        } else {
            let data = token();
            match write(ctx, p, data.clone()).await {
                Ok(()) => data,
                Err(e) => {
                    let latest = find_provider(ctx, required(p, "providerId")?).await?;
                    if latest["id"] != p["id"]
                        || latest["domain"] != p["domain"]
                        || latest["tokenExpires"]
                            .as_i64()
                            .is_none_or(|v| v <= Utc::now().timestamp())
                    {
                        return Err(e);
                    }
                    latest
                }
            }
        };
        ctx.set_status(StatusCode::CREATED);
        return Ok(json!({"domainVerificationToken":v["domainVerificationToken"]}));
    }
    if !active {
        return Err(error(StatusCode::NOT_FOUND, "NO_PENDING_VERIFICATION"));
    }
    let label = format!("_{}-{}", o.token_prefix, required(p, "providerId")?);
    if label.len() > 63 {
        return Err(bad("IDENTIFIER_TOO_LONG"));
    }
    let value = required(p, "domainVerificationToken")?;
    for d in parse_provider_domains(required(p, "domain")?).ok_or_else(|| bad("INVALID_DOMAIN"))? {
        let records = resolver
            .resolve_txt(&format!("{label}.{d}"))
            .await
            .unwrap_or_default();
        if !records.iter().any(|v| {
            let v = v.trim();
            v == value || v == format!("{label}={value}")
        }) {
            return Err(error(StatusCode::BAD_GATEWAY, "DOMAIN_VERIFICATION_FAILED"));
        }
    }
    if p["tokenExpires"]
        .as_i64()
        .is_none_or(|t| t <= Utc::now().timestamp())
    {
        return Err(error(StatusCode::NOT_FOUND, "NO_PENDING_VERIFICATION"));
    }
    write(
        ctx,
        p,
        json!({"domainVerified":true,"domainVerificationToken":null,"tokenExpires":null}),
    )
    .await?;
    ctx.set_status(StatusCode::NO_CONTENT);
    Ok(Value::Null)
}
pub(crate) async fn manage(ctx: &Ctx, o: &SsoOptions, name: &str) -> Result<Value> {
    let user = ctx.session().ok_or_else(forbidden)?.user.id;
    let b = &ctx.body;
    if name == "listSSOProviders" {
        let mut providers = vec![];
        for p in query(ctx, vec![]).await? {
            if allowed(ctx, &user, &p).await? {
                providers.push(public(&p, ctx, o))
            }
        }
        return Ok(json!({"providers":providers}));
    }
    let id = string(b, "providerId")
        .or_else(|| ctx.query.get("providerId").and_then(Value::as_str))
        .ok_or_else(|| bad("MISSING_PROVIDER"))?;
    let create = name == "registerSSOProvider";
    let old = if create {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || matches!(id, "credential" | "email-password")
            || ctx.context.trusted_providers.iter().any(|s| s == id)
            || o.default_providers.iter().any(|p| p["providerId"] == id)
            || ctx.context.social_providers.iter().any(|p| p.id() == id)
        {
            return Err(bad("INVALID_PROVIDER_ID"));
        }
        if let Some(org) = string(b, "organizationId")
            && !admin(ctx, &user, org).await?
        {
            return Err(forbidden());
        }
        if db(ctx)
            .count(WhereArgs::new(TABLE, [Where::eq("userId", user.clone())]))
            .await?
            >= o.provider_limit
        {
            return Err(bad("PROVIDER_LIMIT_REACHED"));
        }
        json!({"userId":user,"providerId":id,"organizationId":string(b,"organizationId"),"domainVerified":false,"revision":0})
    } else {
        let p = find_provider(ctx, id).await?;
        if !allowed(ctx, &user, &p).await? {
            return Err(forbidden());
        }
        match name {
            "getSSOProvider" => return Ok(public(&p, ctx, o)),
            "verifyDomain" | "requestDomainVerification" => {
                return verification(ctx, o, &p, name == "verifyDomain").await;
            }
            "deleteSSOProvider" => return Box::pin(mutate(ctx, o, &p, None)).await,
            _ => p,
        }
    };
    let mut p = old.clone();
    for k in ["domain", "issuer", "oidcConfig", "samlConfig"] {
        if let Some(v) = b.get(k) {
            if let (Some(c), Some(m)) = (p[k].as_object_mut(), v.as_object()) {
                c.extend(m.clone())
            } else {
                p[k] = v.clone()
            }
        }
    }
    for (k, field) in additional(o) {
        if field.input != Some(false)
            && let Some(value) = b.get(k).or_else(|| b["additionalFields"].get(k))
        {
            p[k] = value.clone()
        }
        if field.required == Some(true) && p[k].is_null() && field.default_value.is_none() {
            return Err(bad("MISSING_FIELD"));
        }
    }
    let domain = required(&p, "domain")?;
    if parse_provider_domains(domain).is_none() {
        return Err(bad("INVALID_DOMAIN"));
    }
    if url::Url::parse(required(&p, "issuer")?).is_err() {
        return Err(bad("INVALID_ISSUER"));
    }
    if !p["oidcConfig"].is_null() {
        if !p["oidcConfig"].is_object() {
            return Err(bad("INVALID_CONFIG"));
        }
        if !create && p["issuer"] != old["issuer"] {
            // Never carry discovered endpoints across issuer boundaries.
            for key in [
                "discoveryEndpoint",
                "authorizationEndpoint",
                "tokenEndpoint",
                "jwksEndpoint",
                "userInfoEndpoint",
                "tokenEndpointAuthentication",
            ] {
                p["oidcConfig"][key] = b["oidcConfig"][key].clone();
            }
        }
        oidc::hydrate(ctx, &mut p).await?
    }
    if !p["samlConfig"].is_null() {
        let issuer = p["issuer"].clone();
        let c = &mut p["samlConfig"];
        if !c.is_object() {
            return Err(bad("INVALID_CONFIG"));
        }
        if c["issuer"].is_null() {
            c["issuer"] = issuer
        }
        saml::prepare(c, &saml::acs(&ctx.context.base_url, id))?
    }
    if p["oidcConfig"].is_null() && p["samlConfig"].is_null() {
        return Err(bad("MISSING_CONFIG"));
    }
    if p["domain"] != old["domain"] {
        p["domainVerified"] = false.into();
        if o.domain_verification.is_some() {
            p.as_object_mut()
                .unwrap()
                .extend(token().as_object().unwrap().clone())
        } else {
            p["domainVerificationToken"] = Value::Null;
            p["tokenExpires"] = Value::Null;
        }
    }
    if !create {
        return Box::pin(mutate(ctx, o, &old, Some(&p))).await;
    }
    if db(ctx)
        .count(WhereArgs::new("account", [Where::eq("providerId", id)]))
        .await?
        > 0
    {
        return Err(conflict());
    }
    let data = encode(p);
    let row = db(ctx)
        .create(CreateArgs::new(TABLE, record(data)))
        .await
        .map_err(registration_error)?;
    let p = decode(row)?;
    let mut out = public(&p, ctx, o);
    out["redirectURI"] = format!("{}/sso/callback/{id}", ctx.context.base_url).into();
    if o.domain_verification.is_some() {
        out["domainVerificationToken"] = p["domainVerificationToken"].clone()
    }
    Ok(out)
}
fn registration_error(e: Error) -> Error {
    if better_auth_core::db::is_unique_violation(&e) {
        conflict()
    } else {
        e
    }
}

#[cfg(test)]
#[test]
fn registration_database_error() {
    assert!(
        registration_error(Error::msg("disk unavailable"))
            .as_api_error()
            .is_none()
    );
}

// The full reference still pins state and SCIM links across key rotations.
// Only changes to the identity namespace invalidate existing account links.
fn identity(p: &Value) -> Result<Value> {
    let oidc = &p["oidcConfig"];
    let boundary = saml::identity(&p["samlConfig"])?;
    Ok(json!([
        p["issuer"],
        oidc.is_object(),
        oidc["clientId"],
        oidc["authorizationEndpoint"],
        oidc["tokenEndpoint"],
        oidc["jwksEndpoint"],
        oidc["userInfoEndpoint"],
        oidc["discoveryEndpoint"],
        boundary
    ]))
}
fn encode(mut p: Value) -> Value {
    for k in ["oidcConfig", "samlConfig"] {
        if p[k].is_object() {
            p[k] = p[k].to_string().into()
        }
    }
    p
}
async fn mutate(ctx: &Ctx, o: &SsoOptions, p: &Value, new: Option<&Value>) -> Result<Value> {
    if new.is_none()
        && ctx
            .context
            .adapter
            .options()
            .is_none_or(|o| o.adapter_config.transaction.is_none())
    {
        return Err(error(
            StatusCode::NOT_IMPLEMENTED,
            "SSO_DELETE_REQUIRES_NATIVE_TRANSACTIONS",
        ));
    }
    run_with_transaction(&ctx.context.adapter, || {
        Box::pin(async {
            lock_provider(ctx, p).await?;
            if let Some(h) = &o.hooks {
                h.before_mutation(ctx, p, new).await?
            }
            if let Some(n) = new
                && identity(n)? != identity(p)?
                && db(ctx)
                    .count(WhereArgs::new(
                        "account",
                        [Where::eq("providerId", required(p, "providerId")?)],
                    ))
                    .await?
                    > 0
            {
                return Err(conflict());
            }
            if let Some(v) = new {
                let mut data = encode(v.clone());
                data.as_object_mut().unwrap().remove("id");
                write(ctx, p, data).await?;
                Ok(public(v, ctx, o))
            } else {
                db(ctx)
                    .delete_many(WhereArgs::new(
                        "account",
                        [Where::eq("providerId", required(p, "providerId")?)],
                    ))
                    .await?;
                if db(ctx)
                    .delete_many(WhereArgs::new(TABLE, guard(p)?))
                    .await?
                    != 1
                {
                    return Err(conflict());
                }
                Ok(json!({"success":true}))
            }
        })
    })
    .await
}
