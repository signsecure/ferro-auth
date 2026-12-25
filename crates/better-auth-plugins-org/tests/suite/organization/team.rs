//! Ported from `organization/team.test.ts`.

use better_auth::test_utils::TestResponse;
use better_auth_core::db::adapter::Where;
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_plugins_org::organization::{OrganizationOptions, TeamOptions};
use chrono::Utc;
use serde_json::{Value, json};

use super::{Kit, ids, ignore, kit, kit_with, verify_everyone, with_teams};
use crate::common::{
    Person, api_error, assert_error, assert_matches, count, field, id, ok, rows, text,
};

fn plugin_options() -> OrganizationOptions {
    OrganizationOptions {
        send_invitation_email: ignore(),
        ..with_teams()
    }
}

/// Teams of a limited size.
fn with_team_size(maximum: u64) -> OrganizationOptions {
    OrganizationOptions {
        send_invitation_email: ignore(),
        teams: TeamOptions {
            enabled: true,
            maximum_members_per_team: Some(maximum.into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Checks the status and code of a failure.
#[track_caller]
fn assert_fails(result: Result<Value>, status: u16, code: &str) {
    let error = api_error(result);
    assert_eq!((error.status_code(), error.code()), (status, Some(code)));
}

impl Kit {
    async fn invite_to_teams(
        &self,
        who: &Person,
        organization: &str,
        email: &str,
        teams: Value,
    ) -> Result<Value> {
        let body = json!({
            "organizationId": organization,
            "email": email,
            "role": "member",
            "teamId": teams,
        });
        self.call(who, "createInvitation", body).await
    }

    async fn add_to_team(&self, organization: &str, team: &str, user: &str) -> Result<Value> {
        let body = json!({ "organizationId": organization, "teamId": team, "userId": user });
        self.call(&self.owner, "addTeamMember", body).await
    }

    /// The ids of the users in a team, as `who` sees them.
    async fn team_members(&self, who: &Person, team: &str) -> Vec<String> {
        let members = self.ask(who, "listTeamMembers", &[("teamId", team)]).await;
        let members = members.unwrap();
        let members = members.as_array().unwrap().iter();
        members.map(|member| field(member, "userId")).collect()
    }

    async fn user_teams(&self, who: &Person, query: &[(&str, &str)]) -> Result<Value> {
        self.ask(who, "listUserTeams", query).await
    }

    /// The ids of the users that the database has in a team.
    async fn stored_team_members(&self, team: &str) -> Vec<String> {
        let members = rows(self, "teamMember", [Where::eq("teamId", team)]).await;
        let users = members
            .iter()
            .map(|member| text(member, "userId").to_owned());
        users.collect()
    }

    /// Whether the database has someone in an organization.
    async fn is_member(&self, organization: &str, user: &str) -> bool {
        let conditions = [
            Where::eq("organizationId", organization),
            Where::eq("userId", user),
        ];
        let members = rows(self, "member", conditions).await;
        assert!(members.len() <= 1);
        members.len() == 1
    }
}

mod endpoints {
    use super::*;

    /// An organization with a default team and two others.
    struct Fixture {
        it: Kit,
        organization: String,
        development: String,
        marketing: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(plugin_options()).await;
            let organization = it.organization("test-org").await;
            let development = it.team(&it.owner, &organization, "Development Team");
            let development = development.await;
            let marketing = it.team(&it.owner, &organization, "Marketing Team").await;
            Self {
                it,
                organization,
                development,
                marketing,
            }
        }

        /// Invites someone to the development team, who accepts.
        async fn invited(&self) -> Person {
            let email = "invited@email.com";
            let team = self.development.as_str().into();
            let (it, organization) = (&self.it, &self.organization);
            let invitation = it.invite_to_teams(&it.owner, organization, email, team);
            let invitation = invitation.await.unwrap();
            let expected = json!({
                "email": email,
                "role": "member",
                "teamId": self.development,
            });
            assert_matches(&invitation, &expected);
            let person = it.person(email).await;
            let accepted = ok(it.accept(&person, &id(&invitation)).await);
            let expected = json!({ "role": "member", "userId": person.id });
            assert_matches(&accepted["member"], &expected);
            person
        }

        async fn teams(&self) -> Value {
            ok(self.it.get(&self.it.owner, "list-teams", &[]).await)
        }

        async fn remove(&self, team: &str) -> TestResponse {
            let body = json!({ "teamId": team, "organizationId": self.organization });
            self.it.post(&self.it.owner, "remove-team", body).await
        }
    }

    #[tokio::test]
    async fn creates_an_organization_and_teams() {
        let it = kit(plugin_options()).await;
        let body = json!({
            "name": "Test Organization",
            "slug": "test-org",
            "metadata": { "test": "organization-metadata" },
        });
        let organization = ok(it.post(&it.owner, "create", body).await);
        assert_eq!(organization["name"], "Test Organization");
        assert_eq!(organization["slug"], "test-org");
        assert_eq!(count(&organization["members"]), 1);
        assert_eq!(organization["metadata"]["test"], "organization-metadata");
        for name in ["Development Team", "Marketing Team"] {
            let body = json!({ "name": name, "organizationId": organization["id"] });
            let team = ok(it.post(&it.owner, "create-team", body).await);
            assert_eq!(team["name"], name);
            assert_eq!(team["organizationId"], organization["id"]);
        }
    }

    #[tokio::test]
    async fn invites_a_member_to_a_team() {
        Fixture::new().await.invited().await;
    }

    #[tokio::test]
    async fn adds_the_team_to_the_teams_of_the_member() {
        let it = Fixture::new().await;
        let person = it.invited().await;
        let teams = ok(it.it.get(&person, "list-user-teams", &[]).await);
        assert_eq!(ids(&teams), [it.development.as_str()]);
    }

    #[tokio::test]
    async fn lists_the_members_of_the_active_team() {
        let it = Fixture::new().await;
        let person = it.invited().await;
        let body = json!({ "teamId": it.development });
        ok(it.it.post(&person, "set-active-team", body).await);
        let members = ok(it.it.get(&person, "list-team-members", &[]).await);
        assert_eq!(count(&members), 1);
        assert_eq!(members[0]["userId"], person.id);
    }

    #[tokio::test]
    async fn includes_teams_in_the_full_organization() {
        let it = Fixture::new().await;
        let full = it.it.full(&it.it.owner, &it.organization).await;
        let teams = full["teams"].as_array().unwrap().iter();
        let mut names: Vec<_> = teams.map(|team| field(team, "name")).collect();
        names.sort();
        assert_eq!(names, ["Development Team", "Marketing Team", "test-org"]);
    }

    #[tokio::test]
    async fn lists_all_teams() {
        assert_eq!(count(&Fixture::new().await.teams().await), 3);
    }

    #[tokio::test]
    async fn updates_a_team() {
        let it = Fixture::new().await;
        let name = "Updated Development Team";
        let body = json!({ "teamId": it.development, "data": { "name": name } });
        let updated = ok(it.it.post(&it.it.owner, "update-team", body).await);
        assert_eq!(updated["name"], name);
        assert_eq!(id(&updated), it.development);
    }

    #[tokio::test]
    async fn removes_a_team() {
        let it = Fixture::new().await;
        let removed = ok(it.remove(&it.development).await);
        assert_eq!(removed["message"], "Team removed successfully.");
        assert_eq!(count(&it.teams().await), 2);
    }

    #[tokio::test]
    async fn keeps_the_last_team_unless_all_may_be_removed() {
        let it = Fixture::new().await;
        ok(it.remove(&it.development).await);
        ok(it.remove(&it.marketing).await);
        let last = it.teams().await;
        assert_eq!(count(&last), 1);
        // The active team could not be removed anyway.
        let body = json!({ "teamId": null });
        ok(it.it.post(&it.it.owner, "set-active-team", body).await);
        let response = it.remove(&id(&last[0])).await;
        assert_error(&response, 400, "UNABLE_TO_REMOVE_LAST_TEAM");
    }

    #[tokio::test]
    async fn updates_a_team_of_an_organization_that_is_not_active() {
        let it = Fixture::new().await;
        let other = it.it.organization("new-test-org").await;
        let team = it.it.team(&it.it.owner, &other, "Team in New Org").await;
        let active = it.organization.as_str();
        it.it.set_active(&it.it.owner, active).await;
        let data = json!({ "name": "Updated Team Name", "organizationId": other });
        let body = json!({ "teamId": team, "data": data });
        let updated = ok(it.it.post(&it.it.owner, "update-team", body).await);
        assert_eq!(updated["name"], "Updated Team Name");
        assert_eq!(id(&updated), team);
        assert_eq!(updated["organizationId"], other);
    }

    #[tokio::test]
    async fn adds_and_removes_a_member_with_an_explicit_organization() {
        let it = Fixture::new().await;
        // The owner joins, to be allowed to list the members.
        let (organization, team) = (&it.organization, &it.development);
        let owner = &it.it.owner;
        let joined = it.it.add_to_team(organization, team, &owner.id).await;
        joined.unwrap();
        let person = it.it.member(organization, "teamuser@email.com", "member");
        let person = person.await;
        // Neither call depends on the active organization.
        it.it.set_active(owner, Value::Null).await;
        let added = it.it.add_to_team(organization, team, &person.id).await;
        let expected = json!({ "teamId": team, "userId": person.id });
        assert_matches(&added.unwrap(), &expected);
        it.it.set_active(owner, organization.as_str()).await;
        assert!(it.it.team_members(owner, team).await.contains(&person.id));
        let body = json!({
            "userId": person.id,
            "teamId": team,
            "organizationId": organization,
        });
        let removed = it.it.call(owner, "removeTeamMember", body).await.unwrap();
        assert_eq!(removed["message"], "Team member removed successfully.");
        assert!(!it.it.team_members(owner, team).await.contains(&person.id));
    }

    #[tokio::test]
    async fn does_not_invite_anyone_to_a_full_team() {
        let it = kit(with_team_size(1)).await;
        let organization = it.organization("test-org").await;
        let team = it.team(&it.owner, &organization, "Development Team").await;
        let invite = async |email: &str| {
            let body = json!({ "teamId": team, "email": email, "role": "member" });
            it.post(&it.owner, "invite-member", body).await
        };
        let invitation = id(&ok(invite("invited@email.com").await));
        let person = it.person("invited@email.com").await;
        let accepted = ok(it.accept(&person, &invitation).await);
        assert_eq!(accepted["member"]["userId"], person.id);
        assert_eq!(accepted["invitation"]["status"], "accepted");
        let response = invite("test2@test.com").await;
        assert_error(&response, 403, "TEAM_MEMBER_LIMIT_REACHED");
    }
}

mod set_active_team {
    use super::*;

    /// Someone who is in a team of two organizations. The team of the first one
    /// is active.
    struct Fixture {
        it: Kit,
        organizations: [String; 2],
        teams: [String; 2],
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(plugin_options()).await;
            let mut organizations = vec![];
            let mut teams = vec![];
            for slug in ["scoped-org-one", "scoped-org-two"] {
                let body = json!({
                    "name": slug,
                    "slug": slug,
                    "keepCurrentActiveOrganization": slug == "scoped-org-two",
                });
                let organization = id(&ok(it.post(&it.owner, "create", body).await));
                let team = it.team(&it.owner, &organization, "Scoped Team").await;
                let joined = it.add_to_team(&organization, &team, &it.owner.id).await;
                joined.unwrap();
                organizations.push(organization);
                teams.push(team);
            }
            let it = Self {
                it,
                organizations: organizations.try_into().unwrap(),
                teams: teams.try_into().unwrap(),
            };
            let first = it.organizations[0].as_str();
            it.it.set_active(&it.it.owner, first).await;
            assert_eq!(id(&ok(it.set(&it.teams[0]).await)), it.teams[0]);
            it.assert_session(&it.organizations[0]).await;
            it
        }

        async fn set(&self, team: &str) -> TestResponse {
            let body = json!({ "teamId": team });
            self.it.post(&self.it.owner, "set-active-team", body).await
        }

        /// Checks the active organization. The active team is always the first.
        async fn assert_session(&self, organization: &str) {
            let session = self.it.session(&self.it.owner).await;
            assert_eq!(session["activeOrganizationId"], organization);
            assert_eq!(session["activeTeamId"], self.teams[0]);
        }
    }

    #[tokio::test]
    async fn rejects_teams_outside_the_active_organization() {
        let it = Fixture::new().await;
        let response = it.set(&it.teams[1]).await;
        assert_error(&response, 400, "TEAM_NOT_FOUND");
        it.assert_session(&it.organizations[0]).await;
    }

    #[tokio::test]
    async fn rejects_the_active_team_once_another_organization_is_active() {
        let it = Fixture::new().await;
        let session = id(&it.it.session(&it.it.owner).await);
        let other = record! { "activeOrganizationId" => it.organizations[1].as_str() };
        it.it.update("session", &session, other).await;
        let result = it.it.call(&it.it.owner, "setActiveTeam", json!({})).await;
        assert_fails(result, 400, "TEAM_NOT_FOUND");
        it.assert_session(&it.organizations[1]).await;
    }

    #[tokio::test]
    async fn requires_an_active_organization() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, Value::Null).await;
        let response = it.set(&it.teams[0]).await;
        assert_error(&response, 400, "NO_ACTIVE_ORGANIZATION");
        let session = it.it.session(&it.it.owner).await;
        assert_eq!(session["activeOrganizationId"], Value::Null);
    }
}

mod multiple_teams {
    use super::*;

    /// An organization with three teams, and an invitation to all of them.
    struct Fixture {
        it: Kit,
        organization: String,
        teams: Vec<String>,
        invitation: Value,
        invitee: Person,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(plugin_options()).await;
            let organization = it.organization("test-org").await;
            let mut teams = vec![];
            for name in ["Team One", "Team Two", "Team Three"] {
                teams.push(it.team(&it.owner, &organization, name).await);
            }
            let invitee = it.person("invited@email.com").await;
            let invitation =
                it.invite_to_teams(&it.owner, &organization, &invitee.email, json!(teams));
            Self {
                invitation: invitation.await.unwrap(),
                it,
                organization,
                teams,
                invitee,
            }
        }

        async fn accept(&self) -> Value {
            let body = json!({ "invitationId": self.invitation["id"] });
            let accepted = self.it.call(&self.invitee, "acceptInvitation", body).await;
            accepted.unwrap()
        }

        async fn accepted() -> Self {
            let it = Self::new().await;
            it.accept().await;
            it
        }

        async fn teams_of_invitee(&self) -> usize {
            count(&self.it.user_teams(&self.invitee, &[]).await.unwrap())
        }

        /// A new member who is in the first teams, just as the owner.
        async fn member_of(&self, teams: usize) -> Person {
            let (it, organization) = (&self.it, &self.organization);
            let person = it.member(organization, "leaving@email.com", "member").await;
            for team in &self.teams[..teams] {
                for user in [&person.id, &it.owner.id] {
                    it.add_to_team(organization, team, user).await.unwrap();
                }
                let members = it.team_members(&person, team).await;
                assert!(members.contains(&person.id));
            }
            person
        }

        /// Checks that someone is neither in the organization nor in a team.
        async fn assert_gone(&self, person: &Person, teams: usize) {
            assert!(!self.it.is_member(&self.organization, &person.id).await);
            for team in &self.teams[..teams] {
                let members = self.it.team_members(&self.it.owner, team).await;
                assert!(members.contains(&self.it.owner.id));
                assert!(!members.contains(&person.id));
            }
        }

        async fn membership(&self, person: &Person) -> String {
            let conditions = [
                Where::eq("organizationId", self.organization.as_str()),
                Where::eq("userId", person.id.as_str()),
            ];
            let members = rows(&self.it, "member", conditions).await;
            text(&members[0], "id").to_owned()
        }
    }

    #[tokio::test]
    async fn creates_an_organization() {
        let it = kit(plugin_options()).await;
        let body = json!({ "name": "Test Organization", "slug": "test-org" });
        let created = it.call(&it.owner, "createOrganization", body).await;
        assert_eq!(created.unwrap()["name"], "Test Organization");
    }

    #[tokio::test]
    async fn creates_three_teams() {
        let it = Fixture::new().await;
        for team in &it.teams {
            let team = it.it.row("team", team).await.unwrap();
            assert_eq!(text(&team, "organizationId"), it.organization);
        }
    }

    #[tokio::test]
    async fn invites_someone_to_all_teams() {
        let it = Fixture::new().await;
        assert_eq!(it.invitation["teamId"], it.teams.join(","));
    }

    #[tokio::test]
    async fn accepts_the_invitation() {
        let accepted = Fixture::new().await.accept().await;
        assert!(accepted["member"].is_object());
        assert!(accepted["invitation"].is_object());
    }

    #[tokio::test]
    async fn joins_all_teams() {
        assert_eq!(Fixture::accepted().await.teams_of_invitee().await, 3);
    }

    #[tokio::test]
    async fn sets_one_of_the_teams_as_active() {
        let it = Fixture::accepted().await;
        let body = json!({ "teamId": it.teams[0] });
        let team = it
            .it
            .call(&it.invitee, "setActiveTeam", body)
            .await
            .unwrap();
        assert_eq!(id(&team), it.teams[0]);
        assert_eq!(team["organizationId"], it.organization);
    }

    #[tokio::test]
    async fn lists_the_members_of_the_active_team() {
        let it = Fixture::accepted().await;
        let body = json!({ "teamId": it.teams[0] });
        ok(it.it.post(&it.invitee, "set-active-team", body).await);
        let members = it.it.ask(&it.invitee, "listTeamMembers", &[]).await;
        let members = members.unwrap();
        assert_eq!(count(&members), 1);
        assert_eq!(members[0]["teamId"], it.teams[0]);
    }

    #[tokio::test]
    async fn lists_the_members_of_any_team_the_user_is_in() {
        let it = Fixture::accepted().await;
        for team in &it.teams[1..] {
            let query = [("teamId", team.as_str())];
            let members = it.it.ask(&it.invitee, "listTeamMembers", &query).await;
            let members = members.unwrap();
            assert_eq!(count(&members), 1);
            assert_eq!(members[0]["teamId"], *team);
        }
    }

    #[tokio::test]
    async fn adds_a_member_to_a_team_directly() {
        let it = Fixture::accepted().await;
        let team = it.it.team(&it.it.owner, &it.organization, "Team Four");
        let body = json!({ "userId": it.invitee.id, "teamId": team.await });
        let added = it
            .it
            .call(&it.it.owner, "addTeamMember", body.clone())
            .await;
        assert_matches(&added.unwrap(), &body);
        assert_eq!(it.teams_of_invitee().await, 4);
    }

    #[tokio::test]
    async fn removes_a_member_from_a_team() {
        let it = Fixture::accepted().await;
        let body = json!({ "userId": it.invitee.id, "teamId": it.teams[2] });
        let removed = it.it.call(&it.it.owner, "removeTeamMember", body).await;
        removed.unwrap();
        assert_eq!(it.teams_of_invitee().await, 2);
    }

    #[tokio::test]
    async fn creates_an_invitation_without_a_team() {
        let it = Fixture::new().await;
        let body = json!({
            "email": "noteam@email.com",
            "role": "member",
            "organizationId": it.organization,
        });
        let invitation = it.it.call(&it.it.owner, "createInvitation", body).await;
        assert_eq!(invitation.unwrap()["teamId"], Value::Null);
    }

    #[tokio::test]
    async fn removes_a_member_from_all_teams_with_the_organization() {
        let it = Fixture::new().await;
        let person = it.member_of(1).await;
        let membership = it.membership(&person).await;
        let body = json!({
            "memberIdOrEmail": membership,
            "organizationId": it.organization,
        });
        let removed = it.it.call(&it.it.owner, "removeMember", body).await;
        assert_eq!(id(&removed.unwrap()["member"]), membership);
        it.assert_gone(&person, 1).await;
    }

    #[tokio::test]
    async fn removes_a_member_from_all_teams_when_they_leave() {
        let it = Fixture::new().await;
        let person = it.member_of(2).await;
        let membership = it.membership(&person).await;
        let body = json!({ "organizationId": it.organization });
        let left = it.it.call(&person, "leaveOrganization", body).await;
        assert_eq!(id(&left.unwrap()), membership);
        it.assert_gone(&person, 2).await;
    }
}

mod list_user_teams_with_a_user_id {
    use super::*;

    struct Fixture {
        it: Kit,
        team: String,
        member: Person,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(plugin_options()).await;
            let organization = it.organization("teams-test-org").await;
            let team = it.team(&it.owner, &organization, "Alpha Team").await;
            let member = it.member(&organization, "team-member@test.com", "member");
            let member = member.await;
            let joined = it.add_to_team(&organization, &team, &member.id).await;
            joined.unwrap();
            it.set_active(&member, organization).await;
            Self { it, team, member }
        }

        async fn list(&self, who: &Person, user: &str) -> Result<Value> {
            self.it.user_teams(who, &[("userId", user)]).await
        }
    }

    #[tokio::test]
    async fn sets_up_an_organization_with_a_team() {
        let it = Fixture::new().await;
        let members = it.it.stored_team_members(&it.team).await;
        assert_eq!(members, [it.member.id.as_str()]);
    }

    #[tokio::test]
    async fn lists_the_own_teams_without_a_user() {
        let it = Fixture::new().await;
        let teams = it.it.user_teams(&it.member, &[]).await.unwrap();
        assert_eq!(ids(&teams), [it.team.as_str()]);
    }

    #[tokio::test]
    async fn lists_the_own_teams_with_a_user() {
        let it = Fixture::new().await;
        let teams = it.list(&it.member, &it.member.id).await.unwrap();
        assert_eq!(ids(&teams), [it.team.as_str()]);
    }

    #[tokio::test]
    async fn lets_an_owner_list_the_teams_of_others() {
        let it = Fixture::new().await;
        let teams = it.list(&it.it.owner, &it.member.id).await.unwrap();
        assert_eq!(ids(&teams), [it.team.as_str()]);
    }

    #[tokio::test]
    async fn does_not_let_a_member_list_the_teams_of_others() {
        let it = Fixture::new().await;
        let error = api_error(it.list(&it.member, &it.it.owner.id).await);
        assert_eq!(error.status_code(), 403);
    }

    #[tokio::test]
    async fn fails_for_a_user_who_is_not_in_the_organization() {
        let it = Fixture::new().await;
        api_error(it.list(&it.it.owner, "non-existent-user-id").await);
    }

    #[tokio::test]
    async fn fails_for_others_without_an_active_organization() {
        let it = Fixture::new().await;
        let outsider = it.it.person("team-outsider@test.com").await;
        api_error(it.list(&outsider, &it.member.id).await);
    }
}

mod list_user_teams_with_an_organization_id {
    use super::*;

    /// Someone who is in a team of two organizations. Their active organization
    /// is the first one, and that of the owner is the second one.
    struct Fixture {
        it: Kit,
        organizations: Vec<String>,
        teams: Vec<String>,
        member: Person,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(plugin_options()).await;
            let member = it.person("multi-org-member@test.com").await;
            let (mut organizations, mut teams) = (vec![], vec![]);
            for slug in ["multi-org-a", "multi-org-b"] {
                let organization = it.organization(slug).await;
                let team = it.team(&it.owner, &organization, slug).await;
                it.add(&organization, &member, "member".into())
                    .await
                    .unwrap();
                let joined = it.add_to_team(&organization, &team, &member.id).await;
                joined.unwrap();
                organizations.push(organization);
                teams.push(team);
            }
            it.set_active(&member, organizations[0].as_str()).await;
            Self {
                it,
                organizations,
                teams,
                member,
            }
        }
    }

    #[tokio::test]
    async fn sets_up_two_organizations_with_teams() {
        let it = Fixture::new().await;
        for team in &it.teams {
            let members = it.it.stored_team_members(team).await;
            assert_eq!(members, [it.member.id.as_str()]);
        }
    }

    #[tokio::test]
    async fn returns_the_own_teams_of_all_organizations_without_one() {
        let it = Fixture::new().await;
        let teams = it.it.user_teams(&it.member, &[]).await.unwrap();
        let mut teams = ids(&teams);
        let mut expected = it.teams.clone();
        teams.sort();
        expected.sort();
        assert_eq!(teams, expected);
    }

    #[tokio::test]
    async fn limits_the_own_teams_to_an_organization() {
        let it = Fixture::new().await;
        let query = [("organizationId", it.organizations[1].as_str())];
        let teams = it.it.user_teams(&it.member, &query).await.unwrap();
        assert_eq!(ids(&teams), [it.teams[1].as_str()]);
    }

    #[tokio::test]
    async fn lets_an_owner_ask_about_an_organization_that_is_not_active() {
        let it = Fixture::new().await;
        let query = [
            ("userId", it.member.id.as_str()),
            ("organizationId", it.organizations[0].as_str()),
        ];
        let teams = it.it.user_teams(&it.it.owner, &query).await.unwrap();
        assert_eq!(ids(&teams), [it.teams[0].as_str()]);
    }

    #[tokio::test]
    async fn refuses_an_organization_the_user_is_not_in() {
        let it = Fixture::new().await;
        let outsider = it.it.person("multi-org-outsider@test.com").await;
        let query = [("organizationId", it.organizations[0].as_str())];
        let error = api_error(it.it.user_teams(&outsider, &query).await);
        assert_eq!(error.status_code(), 403);
    }
}

mod team_id_with_a_comma {
    use std::sync::Arc;

    use better_auth_core::types::{Callback, GenerateId, GenerateIdParams};

    use super::*;

    async fn setup() -> (Kit, String, String) {
        let it = kit_with(plugin_options(), |options| {
            verify_everyone(options);
            let generate = |params: GenerateIdParams<'_>| {
                let id = uuid::Uuid::new_v4();
                Some(match params.model {
                    "team" => format!("team,id,{id}"),
                    _ => id.to_string(),
                })
            };
            let generate = GenerateId::Custom(Callback(Arc::new(generate)));
            options.advanced.database.generate_id = Some(generate);
        })
        .await;
        let organization = it.organization("comma-org").await;
        let team = it.team(&it.owner, &organization, "Comma Team").await;
        (it, organization, team)
    }

    #[tokio::test]
    async fn is_possible() {
        let (_, _, team) = setup().await;
        assert!(team.contains(','));
    }

    #[tokio::test]
    async fn is_rejected_in_an_invitation() {
        let (it, organization, team) = setup().await;
        for teams in [json!(team), json!([team])] {
            let email = "comma-invitee@email.com";
            let result = it.invite_to_teams(&it.owner, &organization, email, teams);
            assert_fails(result.await, 400, "INVALID_TEAM_ID");
        }
    }
}

mod teams_of_another_organization {
    use chrono::Duration;

    use super::*;

    const INVITEE: &str = "team-scope-invitee@email.com";

    /// The first organization, and a team of the second one.
    async fn setup() -> (Kit, String, String) {
        let it = kit(plugin_options()).await;
        let first = it.organization("org-a").await;
        let other = it.person("org-b-owner@email.com").await;
        let second = id(&it.create(&other, "org-b").await);
        let team = it.team(&other, &second, "Org B Team").await;
        (it, first, team)
    }

    #[tokio::test]
    async fn are_rejected_in_a_new_invitation() {
        let (it, organization, team) = setup().await;
        let result = it.invite_to_teams(&it.owner, &organization, INVITEE, team.into());
        assert_fails(result.await, 400, "TEAM_NOT_FOUND");
    }

    #[tokio::test]
    async fn are_not_joined_through_an_older_invitation() {
        let (it, organization, team) = setup().await;
        let invitation = it.insert(
            "invitation",
            record! {
                "email" => INVITEE,
                "role" => "member",
                "organizationId" => organization,
                "teamId" => team.as_str(),
                "status" => "pending",
                "inviterId" => it.owner.id.as_str(),
                "expiresAt" => Utc::now() + Duration::hours(1),
                "createdAt" => Utc::now(),
            },
        );
        let invitation = invitation.await;
        let invitee = it.person(INVITEE).await;
        let body = json!({ "invitationId": text(&invitation, "id") });
        let result = it.call(&invitee, "acceptInvitation", body).await;
        assert_fails(result, 400, "TEAM_NOT_FOUND");
        let members = it.stored_team_members(&team).await;
        assert!(!members.contains(&invitee.id));
    }
}

/// Teams have room for two.
mod team_capacity {
    use super::*;

    struct Fixture {
        it: Kit,
        organization: String,
        team: String,
    }

    /// Someone with an invitation to the team.
    struct Invitee {
        person: Person,
        invitation: String,
    }

    const FULL: &str = "TEAM_MEMBER_LIMIT_REACHED";

    impl Fixture {
        /// A team with this many members already.
        async fn new(members: u32) -> Self {
            let it = kit(with_team_size(2)).await;
            let organization = it.organization("capacity-org").await;
            let team = it.team(&it.owner, &organization, "Capacity Team").await;
            let it = Self {
                it,
                organization,
                team,
            };
            for i in 0..members {
                it.fill(&format!("seed-{i}@email.com")).await;
            }
            it
        }

        /// Puts someone into the team, past the plugin.
        async fn fill(&self, email: &str) {
            let person = self.it.person(email).await;
            let row = record! {
                "teamId" => self.team.as_str(),
                "userId" => person.id,
                "createdAt" => Utc::now(),
            };
            self.it.insert("teamMember", row).await;
        }

        async fn invite(&self, email: &str) -> Invitee {
            let (it, team) = (&self.it, self.team.as_str().into());
            let invitation = it.invite_to_teams(&it.owner, &self.organization, email, team);
            let invitation = id(&invitation.await.unwrap());
            Invitee {
                person: it.person(email).await,
                invitation,
            }
        }

        async fn accept(&self, invitee: &Invitee) -> Result<Value> {
            let body = json!({ "invitationId": invitee.invitation });
            self.it
                .call(&invitee.person, "acceptInvitation", body)
                .await
        }

        async fn members(&self) -> Vec<String> {
            self.it.stored_team_members(&self.team).await
        }

        async fn assert_member_count(&self, expected: f64) {
            let team = self.it.row("team", &self.team).await.unwrap();
            assert_eq!(team["memberCount"].as_f64(), Some(expected));
        }

        async fn is_member(&self, person: &Person) -> bool {
            self.it.is_member(&self.organization, &person.id).await
        }

        async fn status(&self, invitee: &Invitee) -> String {
            let row = self.it.row("invitation", &invitee.invitation).await;
            text(&row.unwrap(), "status").to_owned()
        }
    }

    #[tokio::test]
    async fn accepts_the_last_member_that_fits() {
        let it = Fixture::new(1).await;
        let invitee = it.invite("capacity-fits@email.com").await;
        let accepted = it.accept(&invitee).await.unwrap();
        assert_eq!(accepted["member"]["userId"], invitee.person.id);
        assert_eq!(accepted["invitation"]["status"], "accepted");
        let members = it.members().await;
        assert_eq!(members.len(), 2);
        assert!(members.contains(&invitee.person.id));
        it.assert_member_count(2.0).await;
    }

    #[tokio::test]
    async fn limits_members_that_are_added_directly() {
        let it = Fixture::new(1).await;
        let organization = &it.organization;
        let first = it
            .it
            .member(organization, "direct-add-one@email.com", "member");
        let first = first.await;
        let second = it
            .it
            .member(organization, "direct-add-two@email.com", "member");
        let second = second.await;
        let added = it.it.add_to_team(organization, &it.team, &first.id).await;
        assert_eq!(added.unwrap()["userId"], first.id);
        let result = it.it.add_to_team(organization, &it.team, &second.id).await;
        assert_fails(result, 403, FULL);
        let members = it.members().await;
        assert_eq!(members.len(), 2);
        assert!(members.contains(&first.id));
    }

    #[tokio::test]
    async fn rolls_back_adding_a_member_when_the_team_is_full() {
        let it = Fixture::new(2).await;
        let person = it.it.person("full-team-add-member@email.com").await;
        let body = json!({
            "userId": person.id,
            "role": "member",
            "organizationId": it.organization,
            "teamId": it.team,
        });
        let result = it.it.call(&it.it.owner, "addMember", body).await;
        assert_fails(result, 403, FULL);
        assert!(!it.is_member(&person).await);
    }

    #[tokio::test]
    async fn rejects_the_invitee_when_the_team_filled_up_in_the_meantime() {
        let it = Fixture::new(1).await;
        let invitee = it.invite("capacity-overflows@email.com").await;
        it.fill("late@email.com").await;
        assert_fails(it.accept(&invitee).await, 403, FULL);
        let members = it.members().await;
        assert_eq!(members.len(), 2);
        assert!(!members.contains(&invitee.person.id));
        // They can try again later.
        assert_eq!(it.status(&invitee).await, "pending");
        assert!(!it.is_member(&invitee.person).await);
    }

    #[tokio::test]
    async fn gives_the_last_slot_to_one_of_two_concurrent_invitees() {
        let it = Fixture::new(1).await;
        let first = it.invite("final-slot-one@email.com").await;
        let second = it.invite("final-slot-two@email.com").await;
        let results = tokio::join!(it.accept(&first), it.accept(&second));
        assert_eq!(results.0.is_ok(), results.1.is_err());
        let members = it.members().await;
        assert_eq!(members.len(), 2);
        let joined = [&first, &second].map(|it| members.contains(&it.person.id));
        assert_eq!(joined, [results.0.is_ok(), results.1.is_ok()]);
        it.assert_member_count(2.0).await;
    }

    #[tokio::test]
    async fn accepts_an_invitation_only_once_when_it_is_accepted_concurrently() {
        let it = Fixture::new(0).await;
        let invitee = it.invite("concurrent-accept@email.com").await;
        let results = tokio::join!(it.accept(&invitee), it.accept(&invitee));
        assert_eq!(results.0.is_ok(), results.1.is_err());
        assert!(it.is_member(&invitee.person).await);
        assert_eq!(it.members().await, [invitee.person.id.as_str()]);
    }

    #[tokio::test]
    async fn does_not_reopen_an_invitation_with_a_stale_rollback() {
        use better_auth_core::db::adapter::UpdateArgs;

        let it = Fixture::new(0).await;
        let invitee = it.invite("rollback-guard@email.com").await;
        let database = it.it.db().await;
        let transition = async |from: &str, to: &str| {
            let conditions = [
                Where::eq("id", invitee.invitation.as_str()),
                Where::eq("status", from),
            ];
            let status = record! { "status" => to };
            let args = UpdateArgs::new("invitation", conditions, status);
            let row = database.update(args).await.unwrap();
            row.map(|row| text(&row, "status").to_owned())
        };
        let accepted = transition("pending", "accepted").await;
        assert_eq!(accepted.as_deref(), Some("accepted"));
        let rejected = transition("accepted", "rejected").await;
        assert_eq!(rejected.as_deref(), Some("rejected"));
        assert_eq!(transition("accepted", "pending").await, None);
        assert_eq!(it.status(&invitee).await, "rejected");
    }
}
