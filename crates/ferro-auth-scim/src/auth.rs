use super::*;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use subtle::ConstantTimeEq;

pub const SCOPES: [&str; 4] = [
    "scim.users.read",
    "scim.users.write",
    "scim.groups.read",
    "scim.groups.write",
];
const MANAGED: &str = "ba_scim_connection_";
const CREDENTIAL: &str = "ba_scim_credential_";
#[derive(Clone)]
pub struct Credential {
    pub id: String,
    digest: [u8; 32],
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
}
impl Credential {
    pub fn new(id: &str, token: &str) -> Result<Self> {
        if token.is_empty()
            || token.chars().any(char::is_whitespace)
            || token.starts_with(CREDENTIAL)
        {
            return Err(invalid());
        }
        Ok(Self {
            id: id.into(),
            digest: Sha256::digest(token).into(),
            scopes: SCOPES.map(str::to_string).to_vec(),
            expires_at: None,
        })
    }
}
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug)]
pub struct Connection {
    pub id: String,
    pub provisioning_domain_id: String,
    pub credentials: Vec<Credential>,
}
impl Connection {
    pub fn new(id: &str, token: &str) -> Result<Self> {
        Ok(Self {
            id: id.into(),
            provisioning_domain_id: id.into(),
            credentials: vec![Credential::new("default", token)?],
        })
    }
}
#[derive(Clone, Debug)]
pub struct Principal {
    pub connection_id: String,
    pub provisioning_domain_id: String,
    pub credential_id: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
}
#[async_trait]
pub trait BearerVerifier: Send + Sync {
    async fn verify(&self, token: &str, method: &str, path: &str) -> Result<Option<Principal>>;
}
fn valid(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && s.len() <= 255
}
fn scopes(s: &[String]) -> bool {
    !s.is_empty() && s.iter().all(|s| SCOPES.contains(&s.as_str()))
}
pub(super) fn validate_options(o: &ScimOptions) -> Result<()> {
    if o.connections.is_empty() && o.authentication.is_none() && o.managed_secret.is_none()
        || o.managed_secret.as_ref().is_some_and(|s| s.len() < 32)
    {
        return Err(invalid());
    }
    let mut ids = HashSet::new();
    let mut tokens = HashSet::new();
    for c in &o.connections {
        if !valid(&c.id)
            || !valid(&c.provisioning_domain_id)
            || c.id.starts_with(MANAGED)
            || !ids.insert(&c.id)
            || c.credentials.is_empty() && o.authentication.is_none()
        {
            return Err(invalid());
        }
        let mut creds = HashSet::new();
        for k in &c.credentials {
            if !valid(&k.id)
                || !creds.insert(&k.id)
                || !tokens.insert(k.digest)
                || !scopes(&k.scopes)
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
fn unauthorized() -> Error {
    fail(401, "", "Invalid bearer credential")
}
fn denied() -> Error {
    fail(403, "", "Access denied")
}
fn digest(secret: &str, token: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC key");
    mac.update(token.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
pub(super) async fn authenticate(
    ctx: &Ctx,
    o: &ScimOptions,
    kind: &str,
    method: HttpMethod,
) -> Result<Principal> {
    let mut headers = ctx.headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = headers
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .ok_or_else(unauthorized)?;
    if headers.next().is_some()
        || !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.chars().any(char::is_whitespace)
    {
        return Err(unauthorized());
    }
    let principal = if token.starts_with(CREDENTIAL) {
        let secret = o.managed_secret.as_deref().ok_or_else(unauthorized)?;
        let (id, _) = token.split_once('.').ok_or_else(unauthorized)?;
        let v = value(
            db(ctx)
                .find_one(FindOneArgs::new(
                    "scimProvider",
                    [Where::eq("credentialId", id)],
                ))
                .await?
                .ok_or_else(unauthorized)?,
        );
        if v["revoked"] != false
            || !bool::from(
                digest(secret, token)
                    .as_bytes()
                    .ct_eq(text(&v, "tokenDigest")?.as_bytes()),
            )
        {
            return Err(unauthorized());
        }
        let cid = text(&v, "connectionId")?;
        let c = connection(ctx, cid).await?.ok_or_else(unauthorized)?;
        Principal {
            connection_id: cid.into(),
            provisioning_domain_id: text(&c, "provisioningDomainId")?.into(),
            credential_id: id.into(),
            scopes: serde_json::from_str(text(&v, "scopes")?)?,
            expires_at: v["expiresAt"].as_i64(),
        }
    } else {
        let hash: [u8; 32] = Sha256::digest(token).into();
        let mut found = None;
        for c in &o.connections {
            for k in &c.credentials {
                if bool::from(hash.ct_eq(&k.digest)) {
                    found = Some(Principal {
                        connection_id: c.id.clone(),
                        provisioning_domain_id: c.provisioning_domain_id.clone(),
                        credential_id: k.id.clone(),
                        scopes: k.scopes.clone(),
                        expires_at: k.expires_at,
                    })
                }
            }
        }
        if let Some(p) = found {
            p
        } else {
            let p = o
                .authentication
                .as_ref()
                .ok_or_else(unauthorized)?
                .verify(token, method.as_str(), &ctx.path)
                .await?
                .ok_or_else(unauthorized)?;
            if p.connection_id.starts_with(MANAGED)
                || o.connections.iter().any(|c| {
                    c.id == p.connection_id
                        && (c.provisioning_domain_id != p.provisioning_domain_id
                            || c.credentials.iter().any(|k| k.id == p.credential_id))
                })
            {
                return Err(unauthorized());
            }
            p
        }
    };
    if !valid(&principal.connection_id)
        || !valid(&principal.provisioning_domain_id)
        || !valid(&principal.credential_id)
        || !scopes(&principal.scopes)
        || principal
            .expires_at
            .is_some_and(|t| t <= Utc::now().timestamp())
    {
        return Err(unauthorized());
    }
    let needed = format!(
        "scim.{}s.{}",
        kind.to_lowercase(),
        if method == HttpMethod::Get {
            "read"
        } else {
            "write"
        }
    );
    if !principal.scopes.contains(&needed) {
        return Err(denied());
    }
    Ok(principal)
}
async fn connection(ctx: &Ctx, id: &str) -> Result<Option<Value>> {
    Ok(db(ctx)
        .find_one(FindOneArgs::new(
            "scimConnection",
            [Where::eq("connectionId", id)],
        ))
        .await?
        .map(value))
}
pub(super) async fn check_read(ctx: &Ctx, p: &Principal) -> Result<()> {
    if let Some(c) = connection(ctx, &p.connection_id).await? {
        if c["active"] != true {
            return Err(unauthorized());
        }
        if c["provisioningDomainId"] != p.provisioning_domain_id {
            return Err(denied());
        }
    } else if p.connection_id.starts_with(MANAGED) {
        return Err(unauthorized());
    }
    Ok(())
}

pub(super) async fn fence(ctx: &Ctx, p: &Principal) -> Result<()> {
    let id = &p.connection_id;
    let db = db(ctx);
    let binding = connection(ctx, id).await?;
    if binding.as_ref().is_some_and(|c| c["active"] != true) {
        return Err(unauthorized());
    }
    if binding.is_none() && !id.starts_with(MANAGED) {
        db.create(CreateArgs::new("scimConnection",record(json!({"connectionId":id,"provisioningDomainId":p.provisioning_domain_id,"active":true,"revision":0})))).await?;
    }
    if db
        .update_many(UpdateArgs::new(
            "scimConnection",
            [
                Where::eq("connectionId", id.clone()),
                Where::eq("provisioningDomainId", p.provisioning_domain_id.clone()),
                Where::eq("active", true),
            ],
            record(json!({"active":true})),
        ))
        .await?
        != 1
    {
        return Err(denied());
    }
    if id.starts_with(MANAGED)
        && db
            .count(WhereArgs::new(
                "scimProvider",
                [
                    Where::eq("credentialId", p.credential_id.clone()),
                    Where::eq("connectionId", id.clone()),
                    Where::eq("revoked", false),
                ],
            ))
            .await?
            != 1
    {
        return Err(unauthorized());
    }
    Ok(())
}
const EVENTS: &str = "scimManagedConnectionEvent";
async fn events(ctx: &Ctx, id: &str) -> Result<Value> {
    let body = &ctx.body;
    let number = |k: &str, default| {
        body.get(k)
            .map_or(Ok(default), |v| v.as_u64().ok_or_else(invalid))
    };
    let limit = number("limit", 100)?;
    let offset = number("offset", 0)?;
    if !(1..=100).contains(&limit) || offset > i64::MAX as u64 {
        return Err(invalid());
    }
    let direction = match body.get("sortDirection").map(Value::as_str) {
        None | Some(Some("desc")) => SortDirection::Desc,
        Some(Some("asc")) => SortDirection::Asc,
        _ => return Err(invalid()),
    };
    let mut q = FindManyArgs::new(EVENTS, [Where::eq("connectionId", id)]);
    q.limit = Some(limit);
    q.offset = Some(offset);
    q.sort_by = Some(SortBy {
        field: "sequence".into(),
        direction,
    });
    let total = db(ctx)
        .count(WhereArgs::new(EVENTS, q.where_clause.clone()))
        .await?;
    let mut rows = Vec::new();
    for mut r in db(ctx).find_many(q).await? {
        r.shift_remove("eventKey");
        rows.push(value(r))
    }
    Ok(json!({"events":rows,"total":total,"limit":limit,"offset":offset}))
}
async fn log_events(ctx: &Ctx, id: &str, types: &[&str], credential: Option<&str>) -> Result<()> {
    let actor = text(&ctx.body, "actorId")?;
    let db = db(ctx);
    let mut sequence = db
        .count(WhereArgs::new(EVENTS, [Where::eq("connectionId", id)]))
        .await?;
    for kind in types {
        sequence += 1;
        let mut data = record(
            json!({"connectionId":id,"actorId":actor,"sequence":sequence,"eventKey":scoped_key(&[id,&sequence.to_string()]),"type":kind,
            "credentialId":credential.filter(|_|kind.starts_with("credential."))}),
        );
        data.insert("createdAt".into(), Utc::now().into());
        db.create(CreateArgs::new(EVENTS, data)).await?;
    }
    Ok(())
}
pub(super) async fn managed(ctx: &Ctx, o: &ScimOptions, op: &str) -> Result<Value> {
    let b = &ctx.body;
    let domain = text(b, "provisioningDomainId")?;
    if !valid(domain) {
        return Err(invalid());
    }
    let db = db(ctx);
    if op == "listSCIMManagedConnections" {
        let mut q = FindManyArgs::new(
            "scimConnection",
            [
                Where::eq("provisioningDomainId", domain),
                Where::new("connectionId", Operator::StartsWith, MANAGED),
            ],
        );
        q.limit = Some(10000);
        return Ok(
            json!({"connections":db.find_many(q).await?.into_iter().map(value).collect::<Vec<_>>()}),
        );
    }
    let c = if op == "createSCIMManagedConnection" {
        let request = text(b, "creationRequestId")?;
        if request.len() < 16 || !valid(request) {
            return Err(invalid());
        }
        value(db.create(CreateArgs::new("scimConnection",record(json!({"connectionId":format!("{MANAGED}{}",random()),"provisioningDomainId":domain,"creationRequestId":request,"active":true,"revision":0})))).await.map_err(|_|conflict())?)
    } else {
        let id = text(b, "connectionId")?;
        let c = connection(ctx, id).await?.ok_or_else(missing)?;
        if !id.starts_with(MANAGED) || c["provisioningDomainId"] != domain {
            return Err(missing());
        }
        c
    };
    let id = text(&c, "connectionId")?;
    if op == "listSCIMManagedConnectionEvents" {
        return events(ctx, id).await;
    }
    if op != "getSCIMManagedConnection" {
        if !valid(text(b, "actorId")?) {
            return Err(invalid());
        }
        if c["active"] != true {
            return Err(denied());
        }
        let rev = c["revision"].as_i64().ok_or_else(invalid)?;
        if db
            .update_many(UpdateArgs::new(
                "scimConnection",
                [Where::eq("connectionId", id), Where::eq("revision", rev)],
                record(json!({"revision":rev+1,"active":true})),
            ))
            .await?
            != 1
        {
            return Err(concurrent());
        }
    }
    let mut out = json!({"connection":connection(ctx,id).await?});
    let mut predicates = vec![Where::eq("connectionId", id)];
    match op {
        "createSCIMManagedConnection" | "rotateSCIMManagedCredential" => {
            let k = format!("{CREDENTIAL}{}", random());
            let token = format!("{k}.{}", random());
            let scope: Vec<String> =
                serde_json::from_value(b["scopes"].clone()).map_err(|_| invalid())?;
            if !scopes(&scope)
                || db
                    .count(WhereArgs::new(
                        "scimProvider",
                        [
                            Where::eq("connectionId", id),
                            Where::eq("revoked", false),
                            Where::new("expiresAt", Operator::Gt, Utc::now().timestamp()),
                        ],
                    ))
                    .await?
                    >= 5
            {
                return Err(invalid());
            }
            let expires = match b.get("expiresAt") {
                Some(Value::String(s)) => Some(
                    chrono::DateTime::parse_from_rfc3339(s)
                        .map_err(|_| invalid())?
                        .timestamp(),
                ),
                Some(v) => Some(v.as_i64().ok_or_else(invalid)?),
                None => return Err(invalid()),
            };
            if expires.is_some_and(|t| t <= Utc::now().timestamp()) {
                return Err(invalid());
            }
            db.create(CreateArgs::new("scimProvider",record(json!({"connectionId":id,"credentialId":k,"tokenDigest":digest(o.managed_secret.as_ref().ok_or_else(invalid)?,&token),"revoked":false,"scopes":json!(scope).to_string(),"expiresAt":expires})))).await?;
            out["token"] = token.into();
            let kinds: &[&str] = if op == "createSCIMManagedConnection" {
                &["connection.created", "credential.issued"]
            } else {
                &["credential.rotated"]
            };
            log_events(ctx, id, kinds, Some(&k)).await?;
            out["credentialId"] = k.into();
        }
        "revokeSCIMManagedCredential" => {
            let credential = text(b, "credentialId")?;
            predicates.push(Where::eq("credentialId", credential));
            if db
                .update_many(UpdateArgs::new(
                    "scimProvider",
                    predicates,
                    record(json!({"revoked":true})),
                ))
                .await?
                == 0
            {
                return Err(missing());
            }
            log_events(ctx, id, &["credential.revoked"], Some(credential)).await?;
        }
        _ => {}
    }
    out["credentials"] = credentials(ctx, id).await?;
    Ok(out)
}
async fn credentials(ctx: &Ctx, id: &str) -> Result<Value> {
    let mut q = FindManyArgs::new("scimProvider", [Where::eq("connectionId", id)]);
    q.limit = Some(10000);
    Ok(Value::Array(
        db(ctx)
            .find_many(q)
            .await?
            .into_iter()
            .map(|mut r| {
                r.shift_remove("tokenDigest");
                value(r)
            })
            .collect(),
    ))
}

async fn retire_batch(
    ctx: &Ctx,
    o: &ScimOptions,
    id: &str,
    managed: bool,
    requested: Option<&str>,
) -> Result<Value> {
    let db = db(ctx);
    let Some(c) = connection(ctx, id).await? else {
        if managed {
            return Err(missing());
        }
        let domain = requested
            .or_else(|| {
                o.connections
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| c.provisioning_domain_id.as_str())
            })
            .ok_or_else(missing)?;
        let data = record(json!({
            "connectionId":id,"provisioningDomainId":domain,"active":false,
            "revision":1,"decommissioned":true,"processedUsers":0
        }));
        return db
            .create(CreateArgs::new("scimConnection", data))
            .await
            .map(value);
    };
    let domain = text(&c, "provisioningDomainId")?;
    if requested.is_some_and(|d| d != domain) {
        return Err(missing());
    }
    if c["decommissioned"] == true {
        return Ok(c);
    }
    let rev = c["revision"].as_i64().ok_or_else(invalid)?;
    if db
        .update_many(UpdateArgs::new(
            "scimConnection",
            [Where::eq("connectionId", id), Where::eq("revision", rev)],
            record(json!({"revision":rev+1,"active":false})),
        ))
        .await?
        != 1
    {
        return Err(concurrent());
    }
    if c["active"] == true {
        if managed {
            db.update_many(UpdateArgs::new(
                "scimProvider",
                [Where::eq("connectionId", id)],
                record(json!({"revoked":true})),
            ))
            .await?;
            log_events(ctx, id, &["connection.decommissioning"], None).await?;
        }
    } else {
        let n = Box::pin(directory::decommission(ctx, o, id, domain)).await?;
        let count = c["processedUsers"].as_u64().unwrap_or(0) + n as u64;
        if db
            .update_many(UpdateArgs::new(
                "scimConnection",
                [
                    Where::eq("connectionId", id),
                    Where::eq("revision", rev + 1),
                ],
                record(json!({"processedUsers":count,"decommissioned":n==0})),
            ))
            .await?
            != 1
        {
            return Err(concurrent());
        }
        if managed && n == 0 {
            log_events(ctx, id, &["connection.decommissioned"], None).await?;
        }
    }
    connection(ctx, id).await?.ok_or_else(missing)
}

// Commit revocation first. Each subsequent transaction holds the connection
// revision as an exclusive lease until its batch and checkpoint both commit.
pub(super) async fn decommission(ctx: &Ctx, o: &ScimOptions, managed: bool) -> Result<Value> {
    let id = text(&ctx.body, "connectionId")?;
    if !valid(id) || managed != id.starts_with(MANAGED) {
        return Err(missing());
    }
    if managed && !valid(text(&ctx.body, "actorId")?) {
        return Err(invalid());
    }
    let requested = ctx
        .body
        .get("provisioningDomainId")
        .map(|_| text(&ctx.body, "provisioningDomainId"))
        .transpose()?;
    if managed && requested.is_none() || requested.is_some_and(|d| !valid(d)) {
        return Err(invalid());
    }
    loop {
        let current = run_with_transaction(&ctx.context.adapter, || {
            Box::pin(retire_batch(ctx, o, id, managed, requested))
        })
        .await?;
        if current["decommissioned"] == true {
            let mut out = json!({"connectionId":id,"provisioningDomainId":current["provisioningDomainId"],"status":"complete","processedUsers":current["processedUsers"],"connection":current});
            if managed {
                out["credentials"] = credentials(ctx, id).await?;
            }
            return Ok(out);
        }
    }
}
