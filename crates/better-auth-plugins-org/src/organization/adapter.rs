//! Reads and writes organizations.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_core::context::{current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{
    CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs, Join, JoinSelection, Operator,
    SortBy, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::db::schema::DBFields;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{BetterAuthError, Result};
use better_auth_core::record;
use better_auth_core::types::{AuthContext, Session};

use chrono::Utc;
use indexmap::IndexMap;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    Invitation, Member, Organization, OrganizationOptions, OrganizationRole, Team, TeamMember,
};
use crate::route::{in_seconds, now};

/// Reads and writes organizations with their members, invitations, and teams.
/// Get it with [`get_org_adapter`].
///
/// It does not check permissions. Its methods fail when the database does.
#[derive(Debug, Clone)]
pub struct OrganizationAdapter {
    context: Arc<AuthContext>,
    options: Arc<OrganizationOptions>,
}

/// More rows than any table has. Queries without a limit have a default one.
const ALL_ROWS: u64 = i64::MAX as u64;

/// The organizations of an auth instance whose plugin has these options.
pub fn get_org_adapter(
    context: &Arc<AuthContext>,
    options: &Arc<OrganizationOptions>,
) -> OrganizationAdapter {
    OrganizationAdapter {
        context: context.clone(),
        options: options.clone(),
    }
}

/// Which members to list.
#[derive(Debug, Clone, Default)]
pub struct ListMembersQuery {
    /// The maximum number of members. Defaults to the membership limit.
    pub limit: Option<u64>,
    /// The number of members to skip.
    pub offset: Option<u64>,
    /// The order.
    pub sort_by: Option<SortBy>,
    /// A condition they must fulfill.
    pub filter: Option<Where>,
}

/// An organization with everything in it.
#[derive(Debug, Clone)]
pub struct FullOrganization {
    /// The organization.
    pub organization: Organization,
    /// The invitations.
    pub invitations: Vec<Invitation>,
    /// The members, with the public details of their users.
    pub members: Vec<Member>,
    /// The teams, if they were asked for.
    pub teams: Option<Vec<Team>>,
}

/// Drops the fields that are never returned.
fn filter_output(mut row: DbRecord, additional: &DBFields) -> DbRecord {
    row.retain(|name, _| {
        let field = additional.get(name);
        field.is_none_or(|field| field.returned != Some(false))
    });
    row
}

/// What members may see of the user of a member.
fn public_details(user: &DbRecord) -> DbValue {
    let details = ["id", "name", "email", "image"].into_iter();
    let details = details.map(|name| {
        let value = user.get(name).cloned().unwrap_or_default();
        (name.to_owned(), value)
    });
    DbValue::Object(details.collect())
}

fn with_user(mut member: DbRecord, user: &DbRecord) -> Member {
    member.insert("user".to_owned(), public_details(user));
    Member(member)
}

/// Takes the rows a join found.
fn take_joined(row: &mut DbRecord, model: &str) -> Vec<DbRecord> {
    let rows = match row.shift_remove(model) {
        Some(DbValue::Array(rows)) => rows,
        Some(row) => vec![row],
        None => Vec::new(),
    };
    let rows = rows.into_iter().filter_map(|row| match row {
        DbValue::Object(row) => Some(row),
        _ => None,
    });
    rows.collect()
}

fn take_team_member(mut row: DbRecord) -> TeamMember {
    row.shift_remove("membershipKey");
    TeamMember(row)
}

fn stringify(value: &DbValue) -> Result<DbValue> {
    Ok(serde_json::to_string(value)?.into())
}

/// A unique value for each user of a team, since the pair cannot be unique in
/// every database.
fn membership_key(team_id: &str, user_id: &str) -> Result<String> {
    let pair = serde_json::to_vec(&[team_id, user_id])?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(pair)))
}

fn by_id(id: &str) -> [Where; 1] {
    [Where::eq("id", id)]
}

fn of_organization(id: &str) -> Where {
    Where::eq("organizationId", id)
}

/// Deletes an organization with everything in it. Not every database deletes
/// the rows that refer to it.
pub(crate) async fn delete_organization_rows(
    db: &dyn DbAdapter,
    id: &str,
    has_teams: bool,
    has_roles: bool,
) -> Result<()> {
    if has_teams {
        let args = FindManyArgs {
            limit: Some(ALL_ROWS),
            ..FindManyArgs::new("team", [of_organization(id)])
        };
        for team in db.find_many(args).await? {
            let of_team = Where::eq("teamId", team.get("id").cloned().unwrap_or_default());
            db.delete_many(WhereArgs::new("teamMember", [of_team]))
                .await?;
        }
    }
    let teams = has_teams.then_some("team");
    let roles = has_roles.then_some("organizationRole");
    let models = teams.into_iter().chain(roles);
    for model in models.chain(["member", "invitation"]) {
        db.delete_many(WhereArgs::new(model, [of_organization(id)]))
            .await?;
    }
    db.delete(WhereArgs::new("organization", by_id(id))).await
}

fn is_pending(invitation: &Invitation) -> bool {
    let expires = invitation.get("expiresAt").and_then(DbValue::as_date);
    expires.is_some_and(|expires| expires > Utc::now())
}

impl OrganizationAdapter {
    fn db(&self) -> Arc<dyn DbAdapter> {
        current_adapter(&self.context.adapter)
    }

    async fn find_one(
        &self,
        model: &str,
        where_clause: impl Into<Vec<Where>>,
    ) -> Result<Option<DbRecord>> {
        let args = FindOneArgs::new(model, where_clause);
        self.db().find_one(args).await
    }

    async fn find_many(
        &self,
        model: &str,
        where_clause: impl Into<Vec<Where>>,
    ) -> Result<Vec<DbRecord>> {
        let args = FindManyArgs::new(model, where_clause);
        self.db().find_many(args).await
    }

    fn organization_output(&self, row: DbRecord) -> Organization {
        let additional = self.options.additional_fields("organization");
        Organization(filter_output(row, additional))
    }

    fn team_output(&self, mut row: DbRecord) -> Team {
        row.shift_remove("memberCount");
        Team(filter_output(row, self.options.additional_fields("team")))
    }

    /// A member without the fields that are never returned, for responses.
    pub(super) fn member_output(&self, member: Member) -> Member {
        let additional = self.options.additional_fields("member");
        Member(filter_output(member.into(), additional))
    }

    /// An invitation without the fields that are never returned, for responses.
    pub(super) fn invitation_output(&self, invitation: Invitation) -> Invitation {
        let additional = self.options.additional_fields("invitation");
        Invitation(filter_output(invitation.into(), additional))
    }

    /// A role without the fields that are never returned, for responses.
    pub(super) fn role_output(&self, role: OrganizationRole) -> OrganizationRole {
        let additional = self.options.additional_fields("organizationRole");
        OrganizationRole(filter_output(role.into(), additional))
    }

    /// Finds an organization by its slug.
    pub async fn find_organization_by_slug(&self, slug: &str) -> Result<Option<Organization>> {
        let found = self.find_one("organization", [Where::eq("slug", slug)]);
        Ok(found.await?.map(|row| self.organization_output(row)))
    }

    /// Finds an organization by its id.
    pub async fn find_organization_by_id(&self, id: &str) -> Result<Option<Organization>> {
        let found = self.find_one("organization", by_id(id)).await?;
        Ok(found.map(|row| self.organization_output(row)))
    }

    /// Creates an organization, without members. The `metadata` may be any
    /// value, and so it is in the returned organization.
    pub async fn create_organization(&self, mut data: DbRecord) -> Result<Organization> {
        match data.shift_remove("metadata") {
            None | Some(DbValue::Null) => {}
            Some(metadata) => {
                data.insert("metadata".to_owned(), stringify(&metadata)?);
            }
        }
        let args = CreateArgs {
            force_allow_id: true,
            ..CreateArgs::new("organization", data)
        };
        let mut row = self.db().create(args).await?;
        if let Some(DbValue::String(metadata)) = row.shift_remove("metadata")
            && !metadata.is_empty()
        {
            let metadata: Value = serde_json::from_str(&metadata)?;
            row.insert("metadata".to_owned(), metadata.into());
        }
        Ok(self.organization_output(row))
    }

    /// Changes an organization. Returns `None` when it does not exist.
    pub async fn update_organization(
        &self,
        id: &str,
        mut data: DbRecord,
    ) -> Result<Option<Organization>> {
        if let Some(metadata) = data.get_mut("metadata")
            && matches!(
                metadata,
                DbValue::Null | DbValue::Array(_) | DbValue::Object(_)
            )
        {
            *metadata = stringify(metadata)?;
        }
        let args = UpdateArgs::new("organization", by_id(id), data);
        let Some(mut row) = self.db().update(args).await? else {
            return Ok(None);
        };
        if let Some(DbValue::String(metadata)) = row.shift_remove("metadata")
            && !metadata.is_empty()
        {
            let parsed = serde_json::from_str::<Value>(&metadata);
            let metadata = parsed.map_or(DbValue::String(metadata), Into::into);
            row.insert("metadata".to_owned(), metadata);
        }
        Ok(Some(self.organization_output(row)))
    }

    /// Deletes an organization with its members, invitations, teams, and roles.
    pub async fn delete_organization(&self, id: &str) -> Result<()> {
        run_with_transaction(&self.context.adapter, || {
            let (adapter, id) = (self.clone(), id.to_owned());
            async move {
                let has_teams = adapter.options.teams.enabled;
                let has_roles = adapter.options.dynamic_access_control.enabled;
                delete_organization_rows(&*adapter.db(), &id, has_teams, has_roles).await
            }
        })
        .await
    }

    /// The organizations a user is a member of.
    pub async fn list_organizations(&self, user_id: &str) -> Result<Vec<Organization>> {
        let args = FindManyArgs {
            join: Some(Join::models(["organization"])),
            ..FindManyArgs::new("member", [Where::eq("userId", user_id)])
        };
        let mut members = self.db().find_many(args).await?;
        let organizations = members
            .iter_mut()
            .flat_map(|member| take_joined(member, "organization"))
            .map(|row| self.organization_output(row));
        Ok(organizations.collect())
    }

    /// Finds an organization by its id, or by its slug, with everything in it.
    pub async fn find_full_organization(
        &self,
        by: Where,
        include_teams: bool,
        members_limit: Option<u64>,
    ) -> Result<Option<FullOrganization>> {
        let members = members_limit.map_or(JoinSelection::Enabled(true), JoinSelection::Limit);
        let mut join = IndexMap::from([
            ("invitation".to_owned(), JoinSelection::Enabled(true)),
            ("member".to_owned(), members),
        ]);
        if include_teams {
            join.insert("team".to_owned(), JoinSelection::Enabled(true));
        }
        let args = FindOneArgs {
            join: Some(Join::Models(join)),
            ..FindOneArgs::new("organization", [by])
        };
        let Some(mut row) = self.db().find_one(args).await? else {
            return Ok(None);
        };
        let invitations = take_joined(&mut row, "invitation").into_iter();
        let members = take_joined(&mut row, "member");
        let teams = take_joined(&mut row, "team").into_iter();
        let members = self.with_users(members).await?.into_iter();
        Ok(Some(FullOrganization {
            organization: self.organization_output(row),
            invitations: invitations
                .map(|row| self.invitation_output(Invitation(row)))
                .collect(),
            members: members.map(|member| self.member_output(member)).collect(),
            teams: include_teams.then(|| teams.map(|row| self.team_output(row)).collect()),
        }))
    }

    /// Adds the details of their users to members.
    async fn with_users(&self, members: Vec<DbRecord>) -> Result<Vec<Member>> {
        // An empty list is a syntax error in some databases.
        if members.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<_> = members
            .iter()
            .filter_map(|member| member.get("userId").cloned())
            .collect();
        let args = FindManyArgs {
            limit: Some(members.len() as u64),
            ..FindManyArgs::new("user", [Where::new("id", Operator::In, ids)])
        };
        let users = self.db().find_many(args).await?;
        let members = members.into_iter().map(|member| {
            let mut users = users.iter();
            let user = users.find(|user| user.get("id") == member.get("userId"));
            let user = user.ok_or_else(|| {
                BetterAuthError::new("Unexpected error: User not found for member")
            })?;
            Ok(with_user(member, user))
        });
        members.collect()
    }

    /// Finds the member with an email address.
    pub async fn find_member_by_email(
        &self,
        email: &str,
        organization_id: &str,
    ) -> Result<Option<Member>> {
        let email = email.to_lowercase();
        let user = self.find_one("user", [Where::eq("email", email)]).await?;
        let Some(user) = user else {
            return Ok(None);
        };
        let user_id = user.get("id").and_then(DbValue::as_str).unwrap_or_default();
        let member = self.check_membership(user_id, organization_id).await?;
        Ok(member.map(|member| with_user(member.into(), &user)))
    }

    /// The members of an organization with the details of their users, and how
    /// many there are in total.
    pub async fn list_members(
        &self,
        organization_id: &str,
        query: ListMembersQuery,
    ) -> Result<(Vec<Member>, u64)> {
        let mut where_clause = vec![of_organization(organization_id)];
        where_clause.extend(query.filter);
        let limit = query.limit.filter(|limit| *limit > 0);
        let args = FindManyArgs {
            limit: Some(limit.unwrap_or_else(|| self.options.member_page_size())),
            offset: Some(query.offset.unwrap_or(0)),
            sort_by: query.sort_by,
            ..FindManyArgs::new("member", where_clause.clone())
        };
        let db = self.db();
        let members = db.find_many(args).await?;
        let total = db.count(WhereArgs::new("member", where_clause)).await?;
        Ok((self.with_users(members).await?, total))
    }

    async fn find_member(&self, where_clause: Vec<Where>) -> Result<Option<Member>> {
        let args = FindOneArgs {
            join: Some(Join::models(["user"])),
            ..FindOneArgs::new("member", where_clause)
        };
        let Some(mut member) = self.db().find_one(args).await? else {
            return Ok(None);
        };
        let user = take_joined(&mut member, "user").pop();
        Ok(user.map(|user| with_user(member, &user)))
    }

    /// Finds the member of an organization that is a user, with their details.
    pub async fn find_member_by_org_id(
        &self,
        user_id: &str,
        organization_id: &str,
    ) -> Result<Option<Member>> {
        self.find_member(vec![
            Where::eq("userId", user_id),
            of_organization(organization_id),
        ])
        .await
    }

    /// Finds a member by its id, with the details of the user.
    pub async fn find_member_by_id(&self, id: &str) -> Result<Option<Member>> {
        self.find_member(by_id(id).into()).await
    }

    /// Finds the member of an organization that is a user, without details.
    pub async fn check_membership(
        &self,
        user_id: &str,
        organization_id: &str,
    ) -> Result<Option<Member>> {
        let conditions = [
            Where::eq("userId", user_id),
            of_organization(organization_id),
        ];
        Ok(self.find_one("member", conditions).await?.map(Member))
    }

    /// How many members have a role.
    pub(super) async fn count_members_with_role(
        &self,
        organization_id: &str,
        role: &str,
    ) -> Result<usize> {
        let args = FindManyArgs {
            limit: Some(ALL_ROWS),
            ..FindManyArgs::new("member", [of_organization(organization_id)])
        };
        let members = self.db().find_many(args).await?;
        let members = members.into_iter().map(Member);
        Ok(members
            .filter(|member| super::roles::has_role(member.role(), role))
            .count())
    }

    /// How many members an organization has.
    pub async fn count_members(&self, organization_id: &str) -> Result<u64> {
        let args = WhereArgs::new("member", [of_organization(organization_id)]);
        self.db().count(args).await
    }

    /// Adds a member.
    pub async fn create_member(&self, mut data: DbRecord) -> Result<Member> {
        data.insert("createdAt".to_owned(), now().into());
        let created = self.db().create(CreateArgs::new("member", data)).await?;
        Ok(Member(created))
    }

    /// Changes the roles of a member. Returns `None` when it does not exist.
    pub async fn update_member(&self, id: &str, role: &str) -> Result<Option<Member>> {
        let args = UpdateArgs::new("member", by_id(id), record! { "role" => role });
        Ok(self.db().update(args).await?.map(Member))
    }

    /// Removes a member from the organization and its teams.
    pub async fn delete_member(&self, member: &Member) -> Result<()> {
        run_with_transaction(&self.context.adapter, || {
            let (adapter, member) = (self.clone(), member.clone());
            async move {
                let args = WhereArgs::new("member", by_id(member.id()));
                adapter.db().delete(args).await?;
                if adapter.options.teams.enabled {
                    for team in adapter.list_teams(member.organization_id()).await? {
                        adapter
                            .remove_team_member(team.id(), member.user_id())
                            .await?;
                    }
                }
                Ok(())
            }
        })
        .await
    }

    /// Sets the active organization of a session. Returns `None` when the
    /// session does not exist.
    pub async fn set_active_organization(
        &self,
        token: &str,
        id: Option<&str>,
    ) -> Result<Option<Session>> {
        let adapter = self.context.require_internal_adapter()?;
        let update = record! { "activeOrganizationId" => id };
        adapter.update_session(token, update).await
    }

    /// Sets the active team of a session. Returns `None` when the session does
    /// not exist.
    pub async fn set_active_team(&self, token: &str, id: Option<&str>) -> Result<Option<Session>> {
        let adapter = self.context.require_internal_adapter()?;
        let update = record! { "activeTeamId" => id };
        adapter.update_session(token, update).await
    }

    /// Creates a team.
    pub async fn create_team(&self, mut data: DbRecord) -> Result<Team> {
        data.insert("memberCount".to_owned(), 0.into());
        let args = CreateArgs {
            force_allow_id: true,
            ..CreateArgs::new("team", data)
        };
        Ok(self.team_output(self.db().create(args).await?))
    }

    /// Finds a team by its id, optionally only in one organization.
    pub async fn find_team_by_id(
        &self,
        id: &str,
        organization_id: Option<&str>,
    ) -> Result<Option<Team>> {
        let mut conditions = by_id(id).to_vec();
        conditions.extend(organization_id.map(of_organization));
        let found = self.find_one("team", conditions).await?;
        Ok(found.map(|row| self.team_output(row)))
    }

    /// Changes a team. Returns `None` when it does not exist.
    pub async fn update_team(&self, id: &str, mut data: DbRecord) -> Result<Option<Team>> {
        data.shift_remove("id");
        let args = UpdateArgs::new("team", by_id(id), data);
        let updated = self.db().update(args).await?;
        Ok(updated.map(|row| self.team_output(row)))
    }

    /// Deletes a team with its memberships.
    pub async fn delete_team(&self, id: &str) -> Result<()> {
        let db = self.db();
        let members = WhereArgs::new("teamMember", [Where::eq("teamId", id)]);
        db.delete_many(members).await?;
        db.delete(WhereArgs::new("team", by_id(id))).await
    }

    /// The teams of an organization.
    pub async fn list_teams(&self, organization_id: &str) -> Result<Vec<Team>> {
        let teams = self.find_many("team", [of_organization(organization_id)]);
        let teams = teams.await?.into_iter();
        Ok(teams.map(|row| self.team_output(row)).collect())
    }

    /// The teams of a user, in any organization.
    pub async fn list_teams_by_user(&self, user_id: &str) -> Result<Vec<Team>> {
        let args = FindManyArgs {
            join: Some(Join::models(["team"])),
            ..FindManyArgs::new("teamMember", [Where::eq("userId", user_id)])
        };
        let mut members = self.db().find_many(args).await?;
        let teams = members
            .iter_mut()
            .flat_map(|member| take_joined(member, "team"))
            .map(|row| self.team_output(row));
        Ok(teams.collect())
    }

    /// The members of a team.
    pub async fn list_team_members(&self, team_id: &str) -> Result<Vec<TeamMember>> {
        let members = self.find_many("teamMember", [Where::eq("teamId", team_id)]);
        Ok(members.await?.into_iter().map(take_team_member).collect())
    }

    /// How many members a team has.
    pub async fn count_team_members(&self, team_id: &str) -> Result<u64> {
        let args = WhereArgs::new("teamMember", [Where::eq("teamId", team_id)]);
        self.db().count(args).await
    }

    /// Finds the membership of a user in a team.
    pub async fn find_team_member(
        &self,
        team_id: &str,
        user_id: &str,
    ) -> Result<Option<TeamMember>> {
        let conditions = [Where::eq("teamId", team_id), Where::eq("userId", user_id)];
        let found = self.find_one("teamMember", conditions).await?;
        Ok(found.map(take_team_member))
    }

    /// Like [`find_team_member`](Self::find_team_member). Older memberships
    /// have no key.
    async fn find_team_member_by_key(
        &self,
        team_id: &str,
        user_id: &str,
        key: &str,
    ) -> Result<Option<TeamMember>> {
        let by_key = self.find_one("teamMember", [Where::eq("membershipKey", key)]);
        match by_key.await? {
            Some(member) => Ok(Some(take_team_member(member))),
            None => self.find_team_member(team_id, user_id).await,
        }
    }

    /// Raises the member count of a team to the actual one, since memberships
    /// may be older than the count.
    async fn sync_member_count(&self, team_id: &str) -> Result<()> {
        let count = DbValue::number(self.count_team_members(team_id).await? as f64);
        let args = IncrementArgs {
            model: "team".to_owned(),
            where_clause: vec![
                Where::eq("id", team_id),
                Where::new("memberCount", Operator::Lt, count.clone()),
            ],
            set: Some(record! { "memberCount" => count }),
            ..Default::default()
        };
        self.db().increment_one(args).await?;
        Ok(())
    }

    /// Counts one more member of a team, unless it has `maximum` members.
    async fn reserve_seat(&self, team_id: &str, maximum: Option<u64>) -> Result<bool> {
        let mut conditions = by_id(team_id).to_vec();
        conditions.extend(maximum.map(|maximum| {
            let maximum = DbValue::number(maximum as f64);
            Where::new("memberCount", Operator::Lt, maximum)
        }));
        let args = IncrementArgs::new("team", conditions, "memberCount", 1.0);
        let team = self.db().increment_one(args).await?;
        Ok(team.is_some() || maximum.is_none())
    }

    async fn release_seats(&self, team_id: &str, count: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let count = count as f64;
        let conditions = [
            Where::eq("id", team_id),
            Where::new("memberCount", Operator::Gte, DbValue::number(count)),
        ];
        let args = IncrementArgs::new("team", conditions, "memberCount", -count);
        self.db().increment_one(args).await?;
        Ok(())
    }

    /// Adds a user to a team, unless they are in it. Returns `None` when the
    /// team already has `maximum` members.
    pub async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        maximum: Option<u64>,
    ) -> Result<Option<TeamMember>> {
        run_with_transaction(&self.context.adapter, || {
            let adapter = self.clone();
            let (team_id, user_id) = (team_id.to_owned(), user_id.to_owned());
            async move {
                adapter
                    .add_team_member_once(&team_id, &user_id, maximum)
                    .await
            }
        })
        .await
    }

    async fn add_team_member_once(
        &self,
        team_id: &str,
        user_id: &str,
        maximum: Option<u64>,
    ) -> Result<Option<TeamMember>> {
        let key = membership_key(team_id, user_id)?;
        let find = || self.find_team_member_by_key(team_id, user_id, &key);
        if let Some(member) = find().await? {
            return Ok(Some(member));
        }
        // The count is what keeps concurrent calls from exceeding the maximum.
        self.sync_member_count(team_id).await?;
        if !self.reserve_seat(team_id, maximum).await? {
            return Ok(None);
        }
        let data = record! {
            "teamId" => team_id,
            "userId" => user_id,
            "membershipKey" => key.as_str(),
            "createdAt" => now(),
        };
        let created = self.db().create(CreateArgs::new("teamMember", data)).await;
        let error = match created {
            Ok(member) => return Ok(Some(take_team_member(member))),
            Err(error) => error,
        };
        // A concurrent call may have added the same user.
        let existing = find().await;
        self.release_seats(team_id, 1).await?;
        match existing? {
            Some(member) => Ok(Some(member)),
            None => Err(error),
        }
    }

    /// Removes a user from a team.
    pub async fn remove_team_member(&self, team_id: &str, user_id: &str) -> Result<()> {
        // Some databases only delete single rows by a unique field.
        let conditions = [Where::eq("teamId", team_id), Where::eq("userId", user_id)];
        let args = WhereArgs::new("teamMember", conditions);
        let deleted = self.db().delete_many(args).await?;
        self.release_seats(team_id, deleted).await
    }

    /// Creates an invitation. The list `teamIds` has the teams to join.
    pub async fn create_invitation(
        &self,
        invitation: DbRecord,
        inviter_id: &str,
    ) -> Result<Invitation> {
        let mut data = record! {
            "status" => "pending",
            "expiresAt" => in_seconds(self.options.invitation_expires_in()),
            "createdAt" => now(),
            "inviterId" => inviter_id,
        };
        // Ids work as invitation links, so they must not be sequential, even if
        // those the database generates are.
        if self.context.options.advanced.database.generate_id.is_none() {
            let id = self.context.generate_id("invitation", None);
            data.extend(id.map(|id| ("id".to_owned(), id.into())));
        }
        data.extend(invitation);
        let teams = data.shift_remove("teamIds");
        let teams = teams.as_ref().and_then(DbValue::as_array);
        let teams: Vec<_> = teams
            .into_iter()
            .flatten()
            .filter_map(DbValue::as_str)
            .collect();
        let teams = Some(teams.join(",")).filter(|teams| !teams.is_empty());
        data.insert("teamId".to_owned(), teams.into());
        let args = CreateArgs {
            force_allow_id: true,
            ..CreateArgs::new("invitation", data)
        };
        Ok(Invitation(self.db().create(args).await?))
    }

    async fn find_invitations(
        &self,
        where_clause: impl Into<Vec<Where>>,
    ) -> Result<Vec<Invitation>> {
        let found = self.find_many("invitation", where_clause).await?;
        Ok(found.into_iter().map(Invitation).collect())
    }

    /// Finds an invitation by its id.
    pub async fn find_invitation_by_id(&self, id: &str) -> Result<Option<Invitation>> {
        let found = self.find_one("invitation", by_id(id)).await?;
        Ok(found.map(Invitation))
    }

    /// The invitations that name a single team.
    pub async fn find_invitations_by_team_id(&self, team_id: &str) -> Result<Vec<Invitation>> {
        self.find_invitations([Where::eq("teamId", team_id)]).await
    }

    /// The invitations of an email address to an organization that are neither
    /// answered nor expired.
    pub async fn find_pending_invitation(
        &self,
        email: &str,
        organization_id: &str,
    ) -> Result<Vec<Invitation>> {
        let conditions = [
            Where::eq("email", email.to_lowercase()),
            of_organization(organization_id),
            Where::eq("status", "pending"),
        ];
        let mut found = self.find_invitations(conditions).await?;
        found.retain(is_pending);
        Ok(found)
    }

    /// The invitations to an organization that are neither answered nor expired.
    pub async fn find_pending_invitations(&self, organization_id: &str) -> Result<Vec<Invitation>> {
        let conditions = [
            of_organization(organization_id),
            Where::eq("status", "pending"),
        ];
        let mut found = self.find_invitations(conditions).await?;
        found.retain(is_pending);
        Ok(found)
    }

    /// Every invitation to an organization.
    pub async fn list_invitations(&self, organization_id: &str) -> Result<Vec<Invitation>> {
        let conditions = [of_organization(organization_id)];
        self.find_invitations(conditions).await
    }

    /// Every invitation of an email address, with an `organizationName`.
    pub async fn list_user_invitations(&self, email: &str) -> Result<Vec<Invitation>> {
        let args = FindManyArgs {
            join: Some(Join::models(["organization"])),
            ..FindManyArgs::new("invitation", [Where::eq("email", email.to_lowercase())])
        };
        let found = self.db().find_many(args).await?;
        let invitations = found.into_iter().map(|mut invitation| {
            let organization = take_joined(&mut invitation, "organization").pop();
            let name = organization.and_then(|mut it| it.shift_remove("name"));
            invitation.extend(name.map(|name| ("organizationName".to_owned(), name)));
            Invitation(invitation)
        });
        Ok(invitations.collect())
    }

    /// Changes the status of an invitation. Returns `None` when it does not
    /// exist, or does not have the status `from`. Of concurrent calls with the
    /// same `from` only one succeeds.
    pub async fn update_invitation(
        &self,
        id: &str,
        status: &str,
        from: Option<&str>,
    ) -> Result<Option<Invitation>> {
        let mut conditions = by_id(id).to_vec();
        conditions.extend(from.map(|from| Where::eq("status", from)));
        let args = IncrementArgs {
            model: "invitation".to_owned(),
            where_clause: conditions,
            set: Some(record! { "status" => status }),
            ..Default::default()
        };
        Ok(self.db().increment_one(args).await?.map(Invitation))
    }
}
