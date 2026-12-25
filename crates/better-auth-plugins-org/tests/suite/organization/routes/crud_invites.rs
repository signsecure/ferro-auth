//! Ported from `organization/routes/crud-invites.test.ts`.

use better_auth::test_utils::TestResponse;
use better_auth_core::db::adapter::{UpdateArgs, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::record;
use better_auth_plugins_org::organization::OrganizationOptions;
use serde_json::{Value, json};

use super::super::{Kit, ids, ignore, kit, kit_with, unverified, with_teams};
use crate::common::{Person, api_error, assert_error, id, ok, rows, text};

/// The ids of the teams someone is in.
async fn teams_of(it: &Kit, who: &Person) -> Vec<String> {
    let members = rows(it, "teamMember", [Where::eq("userId", who.id.as_str())]).await;
    let teams = members
        .iter()
        .map(|member| text(member, "teamId").to_owned());
    teams.collect()
}

/// Who reads, accepts, and rejects invitations by their id, and whether that
/// takes a verified email address.
mod recipient_ownership {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use better_auth::BetterAuthOptions;
    use better_auth_core::types::{Callback, GenerateId, GenerateIdParams};

    use super::*;

    const RECIPIENT: &str = "victim@target.example";

    /// A pending invitation, and its recipient, who has not verified their
    /// address.
    struct Fixture {
        it: Kit,
        organization: String,
        invitation: String,
        recipient: Person,
    }

    fn requiring_verification(is_required: Option<bool>) -> OrganizationOptions {
        OrganizationOptions {
            require_email_verification_on_invitation: is_required,
            ..Default::default()
        }
    }

    impl Fixture {
        async fn new(
            plugin: OrganizationOptions,
            change: impl FnOnce(&mut BetterAuthOptions),
        ) -> Self {
            let it = kit_with(plugin, change).await;
            let organization = it.organization("acme").await;
            let invitation = it.invite(&it.owner, &organization, RECIPIENT, "member".into());
            let invitation = id(&ok(invitation.await));
            let recipient = it.person(RECIPIENT).await;
            assert_eq!(recipient.body["user"]["emailVerified"], false);
            Self {
                it,
                organization,
                invitation,
                recipient,
            }
        }

        async fn default() -> Self {
            Self::new(requiring_verification(None), |_| {}).await
        }

        async fn accept(&self) -> TestResponse {
            self.it.accept(&self.recipient, &self.invitation).await
        }

        async fn reject(&self) -> TestResponse {
            let body = json!({ "invitationId": self.invitation });
            self.it
                .post(&self.recipient, "reject-invitation", body)
                .await
        }

        async fn get(&self) -> TestResponse {
            let query = [("id", self.invitation.as_str())];
            self.it.get(&self.recipient, "get-invitation", &query).await
        }

        async fn list(&self) -> TestResponse {
            self.it
                .get(&self.recipient, "list-user-invitations", &[])
                .await
        }

        async fn assert_accepts(&self) {
            let accepted = ok(self.accept().await);
            assert_eq!(accepted["invitation"]["status"], "accepted");
            let full = self.it.full(&self.it.owner, &self.organization).await;
            let members = full["members"].as_array().unwrap();
            let mut emails = members.iter().map(|member| &member["user"]["email"]);
            assert!(emails.any(|email| email == RECIPIENT));
        }

        async fn assert_requires_verification(&self) {
            assert_eq!(self.accept().await.status(), 403);
            assert_eq!(self.get().await.status(), 403);
            assert_eq!(self.reject().await.status(), 403);
        }
    }

    fn serial_ids(options: &mut BetterAuthOptions) {
        options.advanced.database.generate_id = Some(GenerateId::Serial);
    }

    #[tokio::test]
    async fn accepts_by_id_without_verification_by_default() {
        Fixture::default().await.assert_accepts().await;
    }

    #[tokio::test]
    async fn rejects_by_id_without_verification_by_default() {
        let it = Fixture::default().await;
        let rejected = ok(it.reject().await);
        assert_eq!(rejected["invitation"]["status"], "rejected");
    }

    #[tokio::test]
    async fn gets_by_id_without_verification_by_default() {
        let it = Fixture::default().await;
        assert_eq!(ok(it.get().await)["email"], RECIPIENT);
    }

    #[tokio::test]
    async fn does_not_list_the_invitations_of_unverified_users() {
        let it = Fixture::default().await;
        assert_eq!(it.list().await.status(), 403);
    }

    #[tokio::test]
    async fn never_lists_them_even_when_ids_need_no_verification() {
        let it = Fixture::new(requiring_verification(Some(false)), |_| {}).await;
        assert_eq!(it.list().await.status(), 403);
    }

    #[tokio::test]
    async fn requires_verification_when_enabled() {
        let it = Fixture::new(requiring_verification(Some(true)), |_| {}).await;
        it.assert_requires_verification().await;
    }

    #[tokio::test]
    async fn requires_verification_when_the_database_makes_ids() {
        let it = Fixture::new(requiring_verification(None), serial_ids).await;
        it.assert_requires_verification().await;
    }

    #[tokio::test]
    async fn requires_verification_when_ids_are_custom() {
        let it = Fixture::new(requiring_verification(None), |options| {
            let next = AtomicU32::new(0);
            let generate = move |params: GenerateIdParams<'_>| {
                let number = next.fetch_add(1, Ordering::Relaxed);
                Some(format!("{}-custom-id-{number}", params.model))
            };
            let generate = GenerateId::Custom(Callback(Arc::new(generate)));
            options.advanced.database.generate_id = Some(generate);
        });
        assert_eq!(it.await.accept().await.status(), 403);
    }

    #[tokio::test]
    async fn accepts_guessable_ids_when_verification_is_disabled() {
        let it = Fixture::new(requiring_verification(Some(false)), serial_ids);
        it.await.assert_accepts().await;
    }

    #[tokio::test]
    async fn accepts_once_the_recipient_verified_their_email() {
        let it = Fixture::new(requiring_verification(Some(true)), |_| {}).await;
        let verified = record! { "emailVerified" => true };
        it.it.update("user", &it.recipient.id, verified).await;
        let list = ok(it.list().await);
        assert_eq!(ids(&list), [it.invitation.as_str()]);
        it.assert_accepts().await;
    }
}

/// The teams of an invitation must belong to its organization, both when it is
/// created and when it is accepted.
mod team_scope {
    use std::sync::{Arc, OnceLock};

    use better_auth::BetterAuth;
    use better_auth_core::types::AsyncCallback;
    use better_auth_plugins_org::organization::{InvitationEvent, OrganizationHooks};
    use chrono::Utc;

    use super::*;

    const INVITEE: &str = "invitee@example.com";

    async fn setup() -> (Kit, String) {
        let it = kit(OrganizationOptions {
            send_invitation_email: ignore(),
            ..with_teams()
        })
        .await;
        let organization = it.organization("org-a").await;
        (it, organization)
    }

    async fn invite(it: &Kit, who: &Person, organization: &str, team: Value) -> TestResponse {
        let body = json!({
            "organizationId": organization,
            "email": INVITEE,
            "role": "member",
            "teamId": team,
        });
        it.post(who, "invite-member", body).await
    }

    async fn remove_team(it: &Kit, organization: &str, team: &str) {
        let body = json!({ "organizationId": organization, "teamId": team });
        ok(it.post(&it.owner, "remove-team", body).await);
    }

    async fn invitation(it: &Kit, id: &str) -> DbRecord {
        it.row("invitation", id).await.expect("it exists")
    }

    #[tokio::test]
    async fn rejects_creating_an_invitation_with_a_team_of_another_organization() {
        let (it, first) = setup().await;
        let first_team = it.team(&it.owner, &first, "Team A").await;
        let other = it.person("user-b@example.com").await;
        let second = id(&it.create(&other, "org-b").await);
        let response = invite(&it, &other, &second, first_team.into()).await;
        assert_error(&response, 400, "TEAM_NOT_FOUND");
    }

    #[tokio::test]
    async fn rejects_accepting_an_invitation_with_a_team_of_another_organization() {
        let (it, first) = setup().await;
        let first_team = it.team(&it.owner, &first, "Team A").await;
        let other = it.person("user-b@example.com").await;
        let second = id(&it.create(&other, "org-b").await);
        let second_team = it.team(&other, &second, "Team B").await;
        let invited = id(&ok(invite(&it, &other, &second, second_team.into()).await));
        // Stands in for a team that moved after the invitation was created.
        let moved = record! { "teamId" => first_team.as_str() };
        it.update("invitation", &invited, moved).await;
        let invitee = it.person(INVITEE).await;
        let response = it.accept(&invitee, &invited).await;
        assert_error(&response, 400, "TEAM_NOT_FOUND");
        let members = rows(&it, "teamMember", [Where::eq("teamId", first_team)]);
        assert!(members.await.is_empty());
    }

    #[tokio::test]
    async fn uses_the_teams_of_the_accepted_row_if_they_change_after_the_first_read() {
        type Shared = Arc<OnceLock<(BetterAuth, String)>>;
        let shared = Shared::default();
        let used = shared.clone();
        let before_accept = AsyncCallback::from_async(move |event: InvitationEvent| {
            let shared = used.clone();
            async move {
                let (auth, team) = shared.get().unwrap();
                let context = auth.context().await?;
                let adapter = &context.adapter;
                let by_id = [Where::eq("id", event.invitation.id())];
                let update = record! { "teamId" => team.as_str() };
                adapter
                    .update(UpdateArgs::new("invitation", by_id, update))
                    .await?;
                Ok(())
            }
        });
        let it = kit(OrganizationOptions {
            organization_hooks: OrganizationHooks {
                before_accept_invitation: Some(before_accept),
                ..Default::default()
            },
            ..with_teams()
        })
        .await;
        let organization = it.organization("org-a").await;
        let stale = it.team(&it.owner, &organization, "Stale Team").await;
        let current = it.team(&it.owner, &organization, "Current Team").await;
        assert!(shared.set((it.auth.clone(), current.clone())).is_ok());
        let response = invite(&it, &it.owner, &organization, stale.into()).await;
        let invited = id(&ok(response));
        let invitee = it.person(INVITEE).await;
        let accepted = ok(it.accept(&invitee, &invited).await);
        assert_eq!(accepted["invitation"]["teamId"], current);
        assert_eq!(teams_of(&it, &invitee).await, [current]);
    }

    #[tokio::test]
    async fn keeps_the_invitation_pending_when_a_team_no_longer_exists() {
        let (it, organization) = setup().await;
        let team = it.team(&it.owner, &organization, "Team A").await;
        it.team(&it.owner, &organization, "Team B").await;
        let response = invite(&it, &it.owner, &organization, team.as_str().into()).await;
        let invited = id(&ok(response));
        let by_id = WhereArgs::new("team", [Where::eq("id", team)]);
        it.db().await.delete(by_id).await.unwrap();
        let invitee = it.person(INVITEE).await;
        let response = it.accept(&invitee, &invited).await;
        assert_error(&response, 400, "TEAM_NOT_FOUND");
        assert_eq!(text(&invitation(&it, &invited).await, "status"), "pending");
    }

    #[tokio::test]
    async fn turns_the_invitation_into_one_without_a_team_when_its_team_is_removed() {
        let (it, organization) = setup().await;
        let team = it.team(&it.owner, &organization, "Team A").await;
        it.team(&it.owner, &organization, "Team B").await;
        let response = invite(&it, &it.owner, &organization, team.as_str().into()).await;
        let invited = id(&ok(response));
        remove_team(&it, &organization, &team).await;
        let stored = invitation(&it, &invited).await;
        assert_eq!(text(&stored, "status"), "pending");
        assert_eq!(stored["teamId"], DbValue::Null);
        let invitee = it.person(INVITEE).await;
        let accepted = ok(it.accept(&invitee, &invited).await);
        assert_eq!(accepted["member"]["userId"], invitee.id);
        assert!(teams_of(&it, &invitee).await.is_empty());
    }

    #[tokio::test]
    async fn keeps_the_other_teams_of_an_invitation_when_one_is_removed() {
        let (it, organization) = setup().await;
        let first = it.team(&it.owner, &organization, "Team A").await;
        let second = it.team(&it.owner, &organization, "Team B").await;
        let teams = json!([first, second]);
        let invited = id(&ok(invite(&it, &it.owner, &organization, teams).await));
        remove_team(&it, &organization, &first).await;
        let stored = invitation(&it, &invited).await;
        assert_eq!(text(&stored, "status"), "pending");
        assert_eq!(text(&stored, "teamId"), second);
        let invitee = it.person(INVITEE).await;
        ok(it.accept(&invitee, &invited).await);
        assert_eq!(teams_of(&it, &invitee).await, [second]);
    }

    #[tokio::test]
    async fn does_not_list_team_members_for_someone_outside_the_organization() {
        let (it, organization) = setup().await;
        let team = it.team(&it.owner, &organization, "Team A").await;
        let outsider = it.person("user-b@example.com").await;
        // Stands in for a row that was left behind.
        let row = record! {
            "teamId" => team.as_str(),
            "userId" => outsider.id.as_str(),
            "createdAt" => Utc::now(),
        };
        it.insert("teamMember", row).await;
        let query = [("teamId", team.as_str())];
        let response = it.get(&outsider, "list-team-members", &query).await;
        assert_eq!(response.code(), "USER_IS_NOT_A_MEMBER_OF_THE_TEAM");
    }
}

mod roles_with_spaces_after_the_comma {
    use super::*;

    const INVITEE: &str = "spaced-roles@example.com";
    const NOT_ALLOWED: &str = "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE";

    async fn setup() -> (Kit, String) {
        let it = kit(OrganizationOptions {
            send_invitation_email: ignore(),
            ..Default::default()
        })
        .await;
        let organization = it.organization("spaced").await;
        (it, organization)
    }

    async fn invite(
        it: &Kit,
        who: &Person,
        organization: &str,
        role: Value,
    ) -> better_auth_core::error::Result<Value> {
        let body = json!({ "organizationId": organization, "email": INVITEE, "role": role });
        it.call(who, "createInvitation", body).await
    }

    async fn accept(it: &Kit, who: &Person, invitation: &str) -> Value {
        let body = json!({ "invitationId": invitation });
        it.call(who, "acceptInvitation", body).await.unwrap()
    }

    #[tokio::test]
    async fn grants_every_role_once_the_invitation_is_accepted() {
        let (it, organization) = setup().await;
        let invitation = invite(&it, &it.owner, &organization, "member, admin".into()).await;
        let invitation = invitation.unwrap();
        assert_eq!(invitation["role"], "member,admin");
        let invitee = it.person(INVITEE).await;
        let accepted = accept(&it, &invitee, &id(&invitation)).await;
        assert_eq!(accepted["member"]["role"], "member,admin");
        let create = json!({ "invitation": ["create"] });
        assert!(it.permits(&invitee, &organization, create).await);
    }

    #[tokio::test]
    async fn does_not_let_others_invite_owners() {
        let (it, organization) = setup().await;
        let admin = it.member(&organization, "org-admin@example.com", "admin");
        let admin = admin.await;
        let response = it.invite(&admin, &organization, INVITEE, "member, owner".into());
        assert_error(&response.await, 403, NOT_ALLOWED);
    }

    #[tokio::test]
    async fn rejects_a_padded_creator_role_from_others() {
        let (it, organization) = setup().await;
        let admin = it.member(&organization, "org-admin@example.com", "admin");
        let admin = admin.await;
        for role in [json!("admin, owner"), json!(["admin", " owner "])] {
            let error = api_error(invite(&it, &admin, &organization, role).await);
            assert_eq!(error.code(), Some(NOT_ALLOWED));
        }
    }

    #[tokio::test]
    async fn rejects_a_role_list_that_is_empty_after_trimming() {
        let (it, organization) = setup().await;
        let error = api_error(invite(&it, &it.owner, &organization, " , ".into()).await);
        assert_eq!(error.status_code(), 400);
        assert_eq!(error.code(), Some("ROLE_NOT_FOUND"));
    }

    #[tokio::test]
    async fn normalizes_a_padded_role_of_a_stored_invitation() {
        let (it, organization) = setup().await;
        let invitation = invite(&it, &it.owner, &organization, "member".into()).await;
        let invitation = id(&invitation.unwrap());
        // Stands in for an invitation from before roles were trimmed.
        let padded = record! { "role" => "member, admin" };
        it.update("invitation", &invitation, padded).await;
        let invitee = it.person(INVITEE).await;
        let accepted = accept(&it, &invitee, &invitation).await;
        assert_eq!(accepted["member"]["role"], "member,admin");
    }

    #[tokio::test]
    async fn evaluates_a_padded_role_of_a_stored_member_consistently() {
        let (it, organization) = setup().await;
        let person = it.person(INVITEE).await;
        let member = it.add(&organization, &person, "member".into()).await;
        let padded = record! { "role" => "member, admin" };
        it.update("member", &id(&member.unwrap()), padded).await;
        let create = json!({ "invitation": ["create"] });
        assert!(it.permits(&person, &organization, create).await);
        // They are still no owner, and cannot invite one.
        let body = json!({
            "organizationId": organization,
            "email": "someone-else@example.com",
            "role": "owner",
        });
        let error = api_error(it.call(&person, "createInvitation", body).await);
        assert_eq!(error.code(), Some(NOT_ALLOWED));
    }
}

/// The ids of pending invitations work as links, so only those who may invite
/// others see them.
mod pending_invitation_visibility {
    use better_auth_access::{AccessControl, statements};
    use better_auth_plugins_org::organization::{default_roles, default_statements, member_ac};

    use super::super::super::extended;
    use super::*;

    const TARGET: &str = "future-admin@target.example";

    struct Fixture {
        it: Kit,
        organization: String,
        member: Person,
        invitation: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = unverified(OrganizationOptions::default()).await;
            let organization = it.organization("acme-visibility").await;
            let member = it.member(&organization, "plain-member@acme.example", "member");
            let member = member.await;
            it.set_active(&member, organization.as_str()).await;
            let invitation = it.invite(&it.owner, &organization, TARGET, "admin".into());
            Self {
                invitation: id(&ok(invitation.await)),
                it,
                organization,
                member,
            }
        }

        async fn list(&self, who: &Person) -> TestResponse {
            let query = [("organizationId", self.organization.as_str())];
            self.it.get(who, "list-invitations", &query).await
        }
    }

    #[tokio::test]
    async fn hides_them_from_members_in_the_full_organization() {
        let it = Fixture::new().await;
        let full = it.it.full(&it.member, &it.organization).await;
        assert_eq!(full["invitations"], json!([]));
    }

    #[tokio::test]
    async fn does_not_list_them_for_members() {
        let it = Fixture::new().await;
        assert_eq!(it.list(&it.member).await.status(), 403);
    }

    #[tokio::test]
    async fn shows_them_to_those_who_manage_them() {
        let it = Fixture::new().await;
        let full = it.it.full(&it.it.owner, &it.organization).await;
        assert_eq!(ids(&full["invitations"]), [it.invitation.as_str()]);
        let list = ok(it.list(&it.it.owner).await);
        assert_eq!(ids(&list), [it.invitation.as_str()]);
    }

    #[tokio::test]
    async fn hides_them_from_a_role_that_can_cancel_but_not_create_them() {
        let ac = AccessControl::new(default_statements());
        let mut roles = default_roles().clone();
        let cancel = statements! { "invitation" => ["cancel"] };
        roles.insert("moderator".into(), extended(&ac, &member_ac(), cancel));
        let it = unverified(OrganizationOptions {
            ac: Some(ac),
            roles: Some(roles),
            ..Default::default()
        })
        .await;
        let organization = it.organization("acme-moderator").await;
        let moderator = it.member(&organization, "moderator@acme.example", "moderator");
        let moderator = moderator.await;
        ok(it
            .invite(&it.owner, &organization, TARGET, "admin".into())
            .await);
        let query = [("organizationId", organization.as_str())];
        let error = api_error(it.ask(&moderator, "listInvitations", &query).await);
        assert_eq!(error.status_code(), 403);
        let full = it.ask(&moderator, "getFullOrganization", &query).await;
        assert_eq!(full.unwrap()["invitations"], json!([]));
    }
}

/// Only owners see and resend the invitations of future owners.
mod creator_role_invitations {
    use super::*;

    const OWNER: &str = "next-owner@acme.example";
    const MEMBER: &str = "next-member@acme.example";

    struct Fixture {
        it: Kit,
        organization: String,
        admin: Person,
        owner_invitation: String,
        member_invitation: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = unverified(OrganizationOptions {
                send_invitation_email: ignore(),
                ..Default::default()
            })
            .await;
            let organization = it.organization("acme-creator-invitations").await;
            let admin = it.member(&organization, "org-admin@acme.example", "admin");
            let admin = admin.await;
            let roles = json!(["admin", "owner"]);
            let owner_invitation = it.invite(&it.owner, &organization, OWNER, roles).await;
            let member_invitation = it.invite(&it.owner, &organization, MEMBER, "member".into());
            Self {
                owner_invitation: id(&ok(owner_invitation)),
                member_invitation: id(&ok(member_invitation.await)),
                it,
                organization,
                admin,
            }
        }

        /// The invitations someone sees in the list and in the organization.
        async fn seen_by(&self, who: &Person) -> [Vec<String>; 2] {
            let query = [("organizationId", self.organization.as_str())];
            let list = ok(self.it.get(who, "list-invitations", &query).await);
            let full = self.it.full(who, &self.organization).await;
            [ids(&list), ids(&full["invitations"])].map(|mut ids| {
                ids.sort();
                ids
            })
        }

        async fn resend(&self, who: &Person, email: &str, role: &str) -> TestResponse {
            let body = json!({
                "organizationId": self.organization,
                "email": email,
                "role": role,
                "resend": true,
            });
            self.it.post(who, "invite-member", body).await
        }
    }

    #[tokio::test]
    async fn hides_them_from_members_without_the_creator_role() {
        let it = Fixture::new().await;
        for seen in it.seen_by(&it.admin).await {
            assert_eq!(seen, [it.member_invitation.as_str()]);
        }
    }

    #[tokio::test]
    async fn shows_them_to_the_creator_role() {
        let it = Fixture::new().await;
        let mut expected = [&it.owner_invitation, &it.member_invitation];
        expected.sort();
        for seen in it.seen_by(&it.it.owner).await {
            assert!(seen.iter().eq(expected));
        }
    }

    #[tokio::test]
    async fn refuses_to_resend_them_for_members_without_the_creator_role() {
        let it = Fixture::new().await;
        let response = it.resend(&it.admin, OWNER, "member").await;
        let code = "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE";
        assert_error(&response, 403, code);
    }

    #[tokio::test]
    async fn resends_other_invitations_and_lets_the_creator_role_resend_its_own() {
        let it = Fixture::new().await;
        let resent = ok(it.resend(&it.admin, MEMBER, "member").await);
        assert_eq!(id(&resent), it.member_invitation);
        let resent = ok(it.resend(&it.it.owner, OWNER, "owner").await);
        assert_eq!(id(&resent), it.owner_invitation);
    }
}

/// Upstream looks at the arguments of the insert. Here the format of the id
/// tells who made it.
mod invitation_ids {
    use better_auth::BetterAuthOptions;
    use better_auth_core::types::GenerateId;

    use super::*;

    async fn create(change: impl FnOnce(&mut BetterAuthOptions)) -> String {
        let it = kit_with(OrganizationOptions::default(), change).await;
        let organization = it.organization("acme").await;
        let invitation = it.invite(&it.owner, &organization, "a@example.com", "member".into());
        let invitation = id(&ok(invitation.await));
        assert!(it.row("invitation", &invitation).await.is_some());
        invitation
    }

    #[tokio::test]
    async fn are_random_when_nothing_is_configured() {
        let id = create(|_| {}).await;
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[tokio::test]
    async fn are_left_to_the_database_when_configured() {
        let id = create(|options| {
            options.advanced.database.generate_id = Some(GenerateId::Uuid);
        });
        let id = id.await;
        assert_eq!(uuid::Uuid::parse_str(&id).unwrap().to_string(), id);
    }
}

#[tokio::test]
async fn returns_a_code_for_a_missing_invitation() {
    let it = unverified(OrganizationOptions::default()).await;
    let query = [("id", "missing-invitation-id")];
    let response = it.get(&it.owner, "get-invitation", &query).await;
    assert_error(&response, 400, "INVITATION_NOT_FOUND");
}
