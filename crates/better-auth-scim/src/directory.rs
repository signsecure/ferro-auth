use super::*;
use HttpMethod::*;
use uuid::Uuid;

fn scope(p: &Principal) -> Where {
    Where::eq("connectionId", p.connection_id.clone())
}
fn external(id: &str, v: &str) -> String {
    scoped_key(&["scim-user-external-id", id, v])
}
fn name_key(id: &str, v: &str) -> String {
    scoped_key(&[id, &v.to_lowercase()])
}
fn email_token(mode: &str, v: &str) -> String {
    format!("|{}|", scoped_key(&[mode, &v.to_lowercase()]))
}
fn profile(row: &Value) -> Result<Value> {
    serde_json::from_str(text(row, "serializedAttributes")?).map_err(|_| invalid())
}
fn guards(row: &Value) -> Result<[Where; 2]> {
    Ok([
        Where::eq("id", text(row, "id")?),
        Where::eq("revision", row["revision"].as_i64().ok_or_else(concurrent)?),
    ])
}
fn version(row: &Value) -> String {
    format!("W/\"{}\"", row["revision"])
}
fn modified(old: &Value) -> String {
    let last = old["meta"]["lastModified"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.timestamp_millis() + 1)
        .unwrap_or(0);
    chrono::DateTime::from_timestamp_millis(last.max(Utc::now().timestamp_millis()))
        .unwrap()
        .to_rfc3339()
}
async fn members(ctx: &Ctx, p: &Principal, m: &mut Value) -> Result<()> {
    let items = m.as_array_mut().ok_or_else(invalid)?;
    if items.len() > MAX_GROUP_MEMBERS {
        return Err(invalid());
    }
    for chunk in items.chunks_mut(200) {
        let ids = chunk
            .iter()
            .map(|item| text(item, "value").map(DbValue::from))
            .collect::<Result<Vec<_>>>()?;
        let mut q = FindManyArgs::new(
            "scimUser",
            [
                scope(p),
                Where::new("id", Operator::In, DbValue::Array(ids)),
            ],
        );
        q.limit = Some(200);
        let mut map = IndexMap::new();
        for row in db(ctx).find_many(q).await? {
            let r = value(row);
            map.insert(text(&r, "id")?.to_string(), profile(&r)?);
        }
        for entry in chunk {
            let id = text(entry, "value")?;
            let user = map.get(id).ok_or_else(invalid)?;
            *entry = json!({"value":id,"type":"User","display":user["displayName"],"$ref":format!("{}/scim/v2/Users/{id}",ctx.context.base_url)})
        }
    }
    Ok(())
}
async fn render(
    ctx: &Ctx,
    p: &Principal,
    kind: &str,
    row: &Value,
    projection: &Projection,
) -> Result<Value> {
    let mut v = profile(row)?;
    let id = text(row, "id")?;
    v["id"] = id.into();
    v["meta"]["version"] = version(row).into();
    v["meta"]["resourceType"] = kind.into();
    v["meta"]["location"] = format!("{}/scim/v2/{kind}s/{id}", ctx.context.base_url).into();
    if kind == "Group" {
        members(ctx, p, &mut v["members"]).await?
    }
    Ok(projection.apply(v))
}
async fn collection(
    ctx: &Ctx,
    p: &Principal,
    kind: &str,
    projection: &Projection,
) -> Result<Value> {
    let (start, count) = query::pagination(ctx)?;
    let mut pred = vec![scope(p)];
    let id = &p.connection_id;
    for (k, v) in filters(
        kind,
        ctx.query
            .get("filter")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )? {
        pred.push(match k.as_str() {
            "id" => Where::eq("id", v),
            "externalId" => Where::eq("externalIdKey", external(id, &v)),
            "userName" | "displayName" => Where::eq("nameKey", name_key(id, &v)),
            _ => Where::new("emailIndex", Operator::Contains, email_token(&k, &v)),
        })
    }
    let table = format!("scim{kind}");
    let total = db(ctx).count(WhereArgs::new(&table, pred.clone())).await?;
    let mut out = vec![];
    if count != 0 && start <= total {
        let mut q = FindManyArgs::new(table, pred);
        q.limit = Some(count);
        q.offset = Some(start - 1);
        q.sort_by = Some(SortBy {
            field: "orderKey".into(),
            direction: SortDirection::Asc,
        });
        for row in db(ctx).find_many(q).await? {
            out.push(render(ctx, p, kind, &value(row), projection).await?)
        }
    }
    Ok(list(out, total, start))
}
async fn unlink_groups(ctx: &Ctx, p: &Principal, id: &str) -> Result<()> {
    let db = db(ctx);
    let mut q = FindManyArgs::new(
        "scimGroup",
        [
            scope(p),
            Where::new("serializedAttributes", Operator::Contains, id),
        ],
    );
    q.limit = Some(100);
    q.sort_by = Some(SortBy {
        field: "id".into(),
        direction: SortDirection::Asc,
    });
    let mut cursor = String::new();
    loop {
        let mut page = q.clone();
        if !cursor.is_empty() {
            page.where_clause
                .push(Where::new("id", Operator::Gt, cursor.clone()))
        }
        let groups = db.find_many(page).await?;
        if groups.is_empty() {
            break;
        }
        for group in groups {
            let row = value(group);
            cursor = text(&row, "id")?.into();
            let mut v = profile(&row)?;
            let items = v["members"].as_array_mut().ok_or_else(invalid)?;
            let len = items.len();
            items.retain(|m| m["value"] != id);
            if items.len() != len {
                v["meta"]["lastModified"] = modified(&v).into();
                let data = record(
                    json!({"serializedAttributes":v.to_string(),"revision":row["revision"].as_i64().ok_or_else(concurrent)?+1}),
                );
                if db
                    .update_many(UpdateArgs::new("scimGroup", guards(&row)?, data))
                    .await?
                    != 1
                {
                    return Err(concurrent());
                }
            }
        }
    }
    Ok(())
}
// Serialize concurrent deactivations across connection fences. Without this
// lock, each transaction could observe the other source as still active.
async fn lock_sources(ctx: &Ctx, uid: &str) -> Result<()> {
    db(ctx)
        .update_many(UpdateArgs::new(
            "scimUser",
            [Where::eq("userId", uid)],
            record(json!({"userId":uid})),
        ))
        .await?;
    Ok(())
}
// Reconcile after the source update, including other provisioning domains.
async fn revoke_if_inactive(ctx: &Ctx, uid: &str) -> Result<()> {
    let db = db(ctx);
    let mut q = FindManyArgs::new(
        "scimUser",
        [Where::eq("userId", uid), Where::eq("active", true)],
    );
    q.limit = Some(100);
    q.sort_by = Some(SortBy {
        field: "id".into(),
        direction: SortDirection::Asc,
    });
    loop {
        let rows = db.find_many(q.clone()).await?;
        let n = rows.len();
        let connections = rows
            .into_iter()
            .map(|mut r| r.shift_remove("connectionId").ok_or_else(invalid))
            .collect::<Result<Vec<_>>>()?;
        if n > 0
            && db
                .find_one(FindOneArgs::new(
                    "scimConnection",
                    [
                        Where::new("connectionId", Operator::In, DbValue::Array(connections)),
                        Where::eq("active", true),
                    ],
                ))
                .await?
                .is_some()
        {
            return Ok(());
        }
        if n < 100 {
            break;
        }
        q.offset = Some(q.offset.unwrap_or(0) + 100);
    }
    ctx.context
        .require_internal_adapter()?
        .delete_user_sessions(uid)
        .await
}
async fn remove(ctx: &Ctx, p: &Principal, kind: &str, row: &Value) -> Result<()> {
    let db = db(ctx);
    if kind == "User" {
        lock_sources(ctx, text(row, "userId")?).await?;
        unlink_groups(ctx, p, text(row, "id")?).await?;
        if let Some(key) = row["externalIdKey"].as_str()
            && db
                .find_one(FindOneArgs::new(
                    "user",
                    [Where::eq("id", text(row, "userId")?)],
                ))
                .await?
                .is_some()
        {
            let data = record(
                json!({"externalIdKey":key,"userId":row["userId"],"managesProfile":row["managesProfile"]}),
            );
            if db
                .update_many(UpdateArgs::new(
                    "scimIdentityTombstone",
                    [Where::eq("externalIdKey", key)],
                    data.clone(),
                ))
                .await?
                == 0
            {
                db.create(CreateArgs::new("scimIdentityTombstone", data))
                    .await?;
            }
        }
    }
    if db
        .delete_many(WhereArgs::new(format!("scim{kind}"), guards(row)?))
        .await?
        != 1
    {
        return Err(concurrent());
    }
    if kind == "User" {
        revoke_if_inactive(ctx, text(row, "userId")?).await?;
    }
    Ok(())
}
async fn user_data(
    ctx: &Ctx,
    o: &ScimOptions,
    p: &Principal,
    old: &Value,
    v: &Value,
    data: &mut Value,
) -> Result<()> {
    let internal = ctx.context.require_internal_adapter()?;
    let email = profile::primary(v)?;
    let mut uid = old["userId"].as_str().map(String::from);
    let mut owns = old["managesProfile"] == true;
    if uid.is_none()
        && let Some(key) = data["externalIdKey"].as_str()
        && let Some(t) = db(ctx)
            .consume_one(WhereArgs::new(
                "scimIdentityTombstone",
                [Where::eq("externalIdKey", key)],
            ))
            .await?
    {
        let t = value(t);
        uid = Some(text(&t, "userId")?.to_owned());
        owns = t["managesProfile"] == true;
    }
    let mut linked = match uid {
        Some(id) => internal.find_user_by_id(&id).await?,
        None => None,
    };
    if linked.is_none()
        && let Some(h) = &o.identity
        && let Some(id) = h.resolve(ctx, p, v).await?
    {
        linked = Some(internal.find_user_by_id(&id).await?.ok_or_else(conflict)?);
        owns = false;
    }
    let existing = internal.find_user_by_email(email, false).await?;
    let user = if let Some(user) = linked {
        let id = user.id.clone();
        if owns {
            if existing.is_some_and(|u| u.user.id != id) {
                return Err(conflict());
            }
            let mut update = json!({"name":v["displayName"],"email":email});
            if user.email != email {
                update["emailVerified"] = false.into()
            }
            internal.update_user(&id, record(update)).await?
        } else {
            user
        }
    } else {
        if existing.is_some() {
            return Err(conflict());
        }
        owns = true;
        internal
            .create_user(
                record(json!({"name":v["displayName"],"email":email,"emailVerified":false})),
                UserProvisioningSource {
                    method: ValidateUserInfoMethod::Other("scim".into()),
                    oauth: None,
                    sso: None,
                },
            )
            .await?
    };
    let mut index = String::new();
    for e in v["emails"].as_array().ok_or_else(invalid)? {
        let s = text(e, "value")?;
        index += &email_token("emails.value", s);
        if e["type"] == "work" {
            index += &email_token("emails.work.value", s)
        }
    }
    data["emailIndex"] = index.into();
    data["active"] = v["active"].clone();
    data["managesProfile"] = owns.into();
    data["linkKey"] = scoped_key(&[&p.connection_id, &user.id]).into();
    data["userId"] = user.id.into();
    Ok(())
}
async fn save(
    ctx: &Ctx,
    o: &ScimOptions,
    p: &Principal,
    kind: &str,
    old: &Value,
    mut v: Value,
) -> Result<Value> {
    let db = db(ctx);
    let cid = &p.connection_id;
    let table = format!("scim{kind}");
    let previous = if old.is_null() {
        Value::Null
    } else {
        profile(old)?
    };
    let timestamp = modified(&previous);
    v["meta"] = json!({"created":previous["meta"]["created"].as_str().unwrap_or(&timestamp),"lastModified":timestamp});
    let key = name_key(
        cid,
        text(
            &v,
            if kind == "User" {
                "userName"
            } else {
                "displayName"
            },
        )?,
    );
    let ext = v["externalId"].as_str().map(|s| external(cid, s));
    for (k, s) in [("nameKey", Some(&key)), ("externalIdKey", ext.as_ref())] {
        if let Some(s) = s
            && let Some(row) = db
                .find_one(FindOneArgs::new(&table, [Where::eq(k, s.clone())]))
                .await?
            && value(row)["id"] != old["id"]
        {
            return Err(conflict());
        }
    }
    let mut data = json!({"connectionId":cid,"provisioningDomainId":p.provisioning_domain_id,"nameKey":key,"externalIdKey":ext,"serializedAttributes":v.to_string(),"revision":old["revision"].as_i64().unwrap_or(0)+1});
    if kind == "User" {
        Box::pin(user_data(ctx, o, p, old, &v, &mut data)).await?;
        if v["active"] == false {
            lock_sources(ctx, text(&data, "userId")?).await?;
        }
    } else {
        members(ctx, p, &mut v["members"]).await?
    }
    let row = if old.is_null() {
        data["orderKey"] =
            format!("{:015}:{}", Utc::now().timestamp_millis(), Uuid::now_v7()).into();
        value(db.create(CreateArgs::new(&table, record(data))).await?)
    } else {
        if db
            .update_many(UpdateArgs::new(&table, guards(old)?, record(data.clone())))
            .await?
            != 1
        {
            return Err(concurrent());
        }
        data["id"] = old["id"].clone();
        data
    };
    if kind == "User" && row["active"] == false && old["active"] != false {
        revoke_if_inactive(ctx, text(&row, "userId")?).await?;
    }
    Ok(row)
}
async fn transaction(
    ctx: &Ctx,
    o: &ScimOptions,
    p: &Principal,
    kind: &str,
    method: HttpMethod,
    proj: &Projection,
) -> Result<Value> {
    if method != Get {
        auth::fence(ctx, p).await?;
    }
    let table = format!("scim{kind}");
    let mut old = if let Some(id) = ctx.params.values().next() {
        let row = value(
            db(ctx)
                .find_one(FindOneArgs::new(
                    &table,
                    [scope(p), Where::eq("id", id.clone())],
                ))
                .await?
                .ok_or_else(missing)?,
        );
        if let Some(tag) = ctx.headers.get(header::IF_MATCH)
            && tag != "*"
            && tag != version(&row).as_str()
        {
            return Err(fail(412, "", "Version mismatch"));
        }
        row
    } else {
        Value::Null
    };
    if method == Get {
        return if old.is_null() {
            collection(ctx, p, kind, proj).await
        } else {
            render(ctx, p, kind, &old, proj).await
        };
    }
    if method != Post && old.is_null() {
        return Err(missing());
    }
    let body = if method == Delete {
        None
    } else {
        let mut v = ctx.body.clone();
        if !v.is_object() {
            return Err(syntax());
        }
        if kind == "Group" && method == Post && o.accept_legacy_group_schema {
            const LEGACY: &str =
                "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
            if v.get(LEGACY).is_some() {
                return Err(invalid());
            }
            if let Some(a) = v["schemas"].as_array_mut()
                && a.iter().filter(|v| *v == LEGACY).count() == 1
            {
                a.retain(|v| v != LEGACY)
            }
        }
        let v = if method == Patch {
            patch(kind, &profile(&old)?, v)?
        } else {
            normalize(kind, v)?
        };
        if method == Post
            && kind == "User"
            && let Some(ext) = v["externalId"].as_str()
            && let Some(r) = db(ctx)
                .find_one(FindOneArgs::new(
                    &table,
                    [
                        scope(p),
                        Where::eq("externalIdKey", external(&p.connection_id, ext)),
                    ],
                ))
                .await?
        {
            let prior = value(r);
            if prior["active"] == false
                || db(ctx)
                    .find_one(FindOneArgs::new(
                        "user",
                        [Where::eq("id", text(&prior, "userId")?)],
                    ))
                    .await?
                    .is_none()
            {
                old = prior;
            }
        }
        Some(v)
    };
    let before = if old.is_null() {
        None
    } else {
        Some(profile(&old)?)
    };
    if method == Patch
        && let (Some(previous), Some(next)) = (&before, &body)
    {
        let mut attrs = previous.clone();
        attrs.as_object_mut().ok_or_else(invalid)?.remove("meta");
        if attrs == *next
            && (kind != "User"
                || db(ctx)
                    .find_one(FindOneArgs::new(
                        "user",
                        [Where::eq("id", text(&old, "userId")?)],
                    ))
                    .await?
                    .is_some())
        {
            return render(ctx, p, kind, &old, proj).await;
        }
    }
    let mut changed = old.clone();
    let result = if let Some(v) = &body {
        let row = Box::pin(save(ctx, o, p, kind, &old, v.clone())).await?;
        changed = row;
        render(ctx, p, kind, &changed, proj).await?
    } else {
        remove(ctx, p, kind, &old).await?;
        Value::Null
    };
    if let Some(config) = o.organizations.get(&p.connection_id) {
        if kind == "User" {
            Box::pin(organization::reconcile(
                ctx,
                p,
                config,
                text(&changed, "id")?,
                text(&changed, "userId")?,
            ))
            .await?;
        } else {
            let mut sources = std::collections::BTreeSet::new();
            for v in [before.as_ref(), body.as_ref()].into_iter().flatten() {
                for member in v["members"].as_array().ok_or_else(invalid)? {
                    sources.insert(text(member, "value")?);
                }
            }
            for id in sources {
                let row = value(
                    db(ctx)
                        .find_one(FindOneArgs::new(
                            "scimUser",
                            [scope(p), Where::eq("id", id)],
                        ))
                        .await?
                        .ok_or_else(invalid)?,
                );
                Box::pin(organization::reconcile(
                    ctx,
                    p,
                    config,
                    id,
                    text(&row, "userId")?,
                ))
                .await?;
            }
        }
    }
    if let Some(h) = &o.identity {
        h.project(ctx, p, kind, before.as_ref(), body.as_ref())
            .await?
    }
    Ok(result)
}
pub(super) async fn handle(
    ctx: &Ctx,
    o: &ScimOptions,
    kind: &str,
    method: HttpMethod,
) -> Result<Value> {
    let principal = auth::authenticate(ctx, o, kind, method).await?;
    let projection = Projection::parse(
        kind,
        ctx.query.get("attributes"),
        ctx.query.get("excludedAttributes"),
    )?;
    if method == Get {
        auth::check_read(ctx, &principal).await?;
        return transaction(ctx, o, &principal, kind, method, &projection).await;
    }
    for attempt in 0..3 {
        let result = run_with_transaction(&ctx.context.adapter, || {
            Box::pin(transaction(ctx, o, &principal, kind, method, &projection))
        })
        .await;
        match result {
            Err(e) if better_auth_core::db::is_unique_violation(&e) => {
                if attempt == 2 {
                    return Err(conflict());
                }
            }
            Err(e)
                if attempt < 2
                    && e.as_api_error()
                        .and_then(|a| a.body.as_ref())
                        .is_some_and(|b| b["detail"] == "Concurrent modification") => {}
            result => return result,
        }
    }
    unreachable!()
}

/// Run only after the caller has fenced the connection and revoked access.
/// Fetch the first page repeatedly because the predicate shrinks on each write.
pub(super) async fn decommission(
    ctx: &Ctx,
    o: &ScimOptions,
    id: &str,
    domain: &str,
) -> Result<usize> {
    let principal = Principal {
        connection_id: id.to_owned(),
        provisioning_domain_id: domain.to_owned(),
        credential_id: String::new(),
        scopes: vec![],
        expires_at: None,
    };
    let db = db(ctx);
    let mut q = FindManyArgs::new("scimUser", [scope(&principal), Where::eq("active", true)]);
    q.limit = Some(100);
    let batch = db.find_many(q).await?;
    let count = batch.len();
    for row in batch {
        let row = value(row);
        let old = profile(&row)?;
        lock_sources(ctx, text(&row, "userId")?).await?;
        let mut disabled = old.clone();
        disabled["active"] = false.into();
        disabled["meta"]["lastModified"] = modified(&old).into();
        let patch = record(
            json!({"active":false,"serializedAttributes":disabled.to_string(),"revision":row["revision"].as_i64().ok_or_else(concurrent)?+1}),
        );
        if db
            .update_many(UpdateArgs::new("scimUser", guards(&row)?, patch))
            .await?
            != 1
        {
            return Err(concurrent());
        }
        let uid = text(&row, "userId")?;
        revoke_if_inactive(ctx, uid).await?;
        if let Some(config) = o.organizations.get(id) {
            Box::pin(organization::reconcile(
                ctx,
                &principal,
                config,
                text(&row, "id")?,
                uid,
            ))
            .await?;
        }
        if let Some(h) = &o.identity {
            h.project(ctx, &principal, "User", Some(&old), Some(&disabled))
                .await?
        }
    }
    Ok(count)
}
