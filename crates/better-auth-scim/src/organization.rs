//! Optional organization membership projection. Only memberships created by
//! this projection may be changed or removed. Manual membership takes priority.
use super::*;
use better_auth_plugins_org::organization::Member;

#[derive(Clone)]
pub struct OrganizationProjection {
    pub organization_id: String,
    pub default_role: Option<String>,
    /// The keys are Group externalIds, never provider-supplied role names.
    pub group_roles: IndexMap<String, String>,
}
pub(super) async fn reconcile(
    ctx: &Ctx,
    p: &Principal,
    config: &OrganizationProjection,
    source: &str,
    user_id: &str,
) -> Result<()> {
    if !ctx.context.has_plugin("organization") {
        return Err(invalid());
    }
    let db = db(ctx);
    let org = &config.organization_id;
    let connection = Where::eq("connectionId", p.connection_id.clone());
    let active = db
        .find_one(FindOneArgs::new(
            "scimUser",
            [
                connection.clone(),
                Where::eq("id", source),
                Where::eq("active", true),
            ],
        ))
        .await?
        .is_some();
    let mut roles = std::collections::BTreeSet::new();
    if active {
        if let Some(role) = &config.default_role {
            roles.insert(role.clone());
        }
        if !config.group_roles.is_empty() {
            let mut q = FindManyArgs::new(
                "scimGroup",
                [
                    connection,
                    Where::new("serializedAttributes", Operator::Contains, source),
                ],
            );
            q.limit = Some(100);
            q.sort_by = Some(SortBy {
                field: "id".into(),
                direction: SortDirection::Asc,
            });
            loop {
                let groups = db.find_many(q.clone()).await?;
                let n = groups.len();
                for group in groups {
                    let g: Value =
                        serde_json::from_str(text(&value(group), "serializedAttributes")?)?;
                    if g["members"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|e| e["value"] == source))
                        && let Some(role) = g["externalId"]
                            .as_str()
                            .and_then(|s| config.group_roles.get(s))
                    {
                        roles.insert(role.clone());
                    }
                }
                if n < 100 {
                    break;
                }
                q.offset = Some(q.offset.unwrap_or(0) + 100)
            }
        }
    }
    if roles.iter().any(|r| r.trim().is_empty() || r.contains(',')) {
        return Err(invalid());
    }
    let role = roles.into_iter().collect::<Vec<_>>().join(",");
    let key = scoped_key(&[&p.connection_id, org, user_id]);
    let grant = db
        .find_one(FindOneArgs::new(
            "scimProjectionGrant",
            [Where::eq("sourceKey", key.clone())],
        ))
        .await?
        .map(value);
    let member = db
        .find_one(FindOneArgs::new(
            "member",
            [
                Where::eq("organizationId", org.clone()),
                Where::eq("userId", user_id),
            ],
        ))
        .await?
        .map(Member);
    if let Some(g) = grant {
        let id = text(&g, "memberId")?;
        let previous = text(&g, "role")?;
        let guard = [
            Where::eq("id", id),
            Where::eq("role", previous),
            Where::eq("userId", user_id),
            Where::eq("organizationId", org.clone()),
        ];
        if member
            .as_ref()
            .is_none_or(|m| m.id() != id || m.role() != previous)
        {
            db.delete(WhereArgs::new(
                "scimProjectionGrant",
                [Where::eq("sourceKey", key)],
            ))
            .await?;
        } else if role.is_empty() {
            if db.delete_many(WhereArgs::new("member", guard)).await? != 1 {
                return Err(concurrent());
            }
            db.delete(WhereArgs::new(
                "scimProjectionGrant",
                [Where::eq("sourceKey", key)],
            ))
            .await?;
        } else if role != previous {
            if db
                .update_many(UpdateArgs::new(
                    "member",
                    guard,
                    record(json!({"role":role})),
                ))
                .await?
                != 1
            {
                return Err(concurrent());
            }
            db.update_many(UpdateArgs::new(
                "scimProjectionGrant",
                [Where::eq("sourceKey", key)],
                record(json!({"role":role})),
            ))
            .await?;
        }
    } else if member.is_none() && !role.is_empty() {
        let mut data = record(json!({"organizationId":org,"userId":user_id,"role":role}));
        data.insert("createdAt".into(), Utc::now().into());
        let m = Member(db.create(CreateArgs::new("member", data)).await?);
        db.create(CreateArgs::new(
            "scimProjectionGrant",
            record(json!({"memberId":m.id(),"sourceKey":key,"role":role})),
        ))
        .await?;
    }
    Ok(())
}
