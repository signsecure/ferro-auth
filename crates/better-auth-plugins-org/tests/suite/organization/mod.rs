//! The tests of the organization plugin, and what they share.

mod browser;
mod client;
mod has_permission;
mod organization_hook;
mod organization_test;
mod roles;
mod routes;
mod team;

use std::ops::Deref;

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_access::{AccessControl, Role, Statements};
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{CreateArgs, UpdateArgs, Where};
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, HookDecision};
use better_auth_plugins_org::organization::{OrganizationOptions, TeamOptions, organization};
use serde_json::{Value, json};

use crate::common::{Person, before, id, instance, ok, rows, session, sign_up, signed_in};

/// An instance with the plugin, where the test user has signed in.
struct Kit {
    test: TestInstance,
    /// The test user, who owns the organizations in most tests.
    owner: Person,
}

impl Deref for Kit {
    type Target = TestInstance;

    fn deref(&self) -> &TestInstance {
        &self.test
    }
}

/// An instance with other options besides those of the plugin.
async fn kit_with(plugin: OrganizationOptions, change: impl FnOnce(&mut BetterAuthOptions)) -> Kit {
    let test = instance(|options| {
        options.plugins = vec![organization(plugin)];
        change(options);
    })
    .await;
    let signed_in = test.sign_in_with_test_user().await;
    let owner = Person {
        id: signed_in.user_id().to_owned(),
        email: test.test_user.email.clone(),
        headers: signed_in.headers,
        body: signed_in.body,
    };
    Kit { test, owner }
}

/// An instance where nobody has verified their email address.
async fn unverified(plugin: OrganizationOptions) -> Kit {
    kit_with(plugin, |_| {}).await
}

/// An instance where everyone has verified their email address.
async fn kit(plugin: OrganizationOptions) -> Kit {
    kit_with(plugin, verify_everyone).await
}

fn verify_everyone(options: &mut BetterAuthOptions) {
    options.database_hooks.user.create.before =
        before(|_| Ok(HookDecision::Replace(record! { "emailVerified" => true })));
}

/// Options that turn teams on.
fn with_teams() -> OrganizationOptions {
    OrganizationOptions {
        teams: TeamOptions {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A role that permits what another does, and more.
fn extended(ac: &AccessControl, role: &Role, more: Statements) -> Role {
    let mut statements = role.statements().clone();
    statements.extend(more);
    ac.new_role(statements)
}

/// A callback that does nothing.
fn ignore<A: Send + 'static>() -> Option<AsyncCallback<A, ()>> {
    Some(AsyncCallback::from_async(|_| async { Ok(()) }))
}

impl Kit {
    /// Posts to an endpoint of the plugin.
    async fn post(&self, who: &Person, path: &str, body: Value) -> TestResponse {
        let path = format!("/organization/{path}");
        self.test.post(&path, body).headers(&who.headers).await
    }

    /// Gets something from an endpoint of the plugin.
    async fn get(&self, who: &Person, path: &str, query: &[(&str, &str)]) -> TestResponse {
        let mut request = self.test.get(&format!("/organization/{path}"));
        for (name, value) in query {
            request = request.query(name, value);
        }
        request.headers(&who.headers).await
    }

    /// Calls an endpoint with a body and a session.
    async fn call(&self, who: &Person, name: &str, body: Value) -> Result<Value> {
        let output = self.test.call(name, signed_in(&who.headers).body(body));
        Ok(output.await?.into_json())
    }

    /// Calls an endpoint with a query and a session.
    async fn ask(&self, who: &Person, name: &str, query: &[(&str, &str)]) -> Result<Value> {
        let input = query
            .iter()
            .fold(signed_in(&who.headers), |input, (name, value)| {
                input.query(*name, *value)
            });
        Ok(self.test.call(name, input).await?.into_json())
    }

    /// Calls an endpoint as server code, without a session.
    async fn server(&self, name: &str, body: Value) -> Result<Value> {
        let output = self.test.call(name, ApiInput::new().body(body)).await?;
        Ok(output.into_json())
    }

    /// Creates an organization with this name and slug.
    async fn create(&self, who: &Person, slug: &str) -> Value {
        let body = json!({ "name": slug, "slug": slug });
        ok(self.post(who, "create", body).await)
    }

    /// Creates an organization of the owner and returns its id.
    async fn organization(&self, slug: &str) -> String {
        id(&self.create(&self.owner, slug).await)
    }

    /// Signs someone up.
    async fn person(&self, email: &str) -> Person {
        sign_up(&self.test, email, email).await
    }

    /// Adds someone to an organization as server code.
    async fn add(&self, organization: &str, who: &Person, role: Value) -> Result<Value> {
        let body = json!({ "organizationId": organization, "userId": who.id, "role": role });
        self.server("addMember", body).await
    }

    /// Signs someone up and adds them to an organization.
    async fn member(&self, organization: &str, email: &str, role: &str) -> Person {
        let person = self.person(email).await;
        self.add(organization, &person, json!(role)).await.unwrap();
        person
    }

    async fn invite(
        &self,
        who: &Person,
        organization: &str,
        email: &str,
        role: Value,
    ) -> TestResponse {
        let body = json!({ "organizationId": organization, "email": email, "role": role });
        self.post(who, "invite-member", body).await
    }

    async fn accept(&self, who: &Person, invitation: &str) -> TestResponse {
        let body = json!({ "invitationId": invitation });
        self.post(who, "accept-invitation", body).await
    }

    /// Creates a team and returns its id.
    async fn team(&self, who: &Person, organization: &str, name: &str) -> String {
        let body = json!({ "name": name, "organizationId": organization });
        id(&ok(self.post(who, "create-team", body).await))
    }

    async fn full(&self, who: &Person, organization: &str) -> Value {
        let query = [("organizationId", organization)];
        ok(self.get(who, "get-full-organization", &query).await)
    }

    async fn set_active(&self, who: &Person, organization: impl Into<Value>) {
        let body = json!({ "organizationId": organization.into() });
        ok(self.post(who, "set-active", body).await);
    }

    async fn update_role(
        &self,
        who: &Person,
        organization: &str,
        member: &str,
        role: Value,
    ) -> TestResponse {
        let body = json!({ "organizationId": organization, "memberId": member, "role": role });
        self.post(who, "update-member-role", body).await
    }

    /// Whether someone may do something in an organization.
    async fn permits(&self, who: &Person, organization: &str, permissions: Value) -> bool {
        let body = json!({ "organizationId": organization, "permissions": permissions });
        let result = self.call(who, "hasPermission", body).await.unwrap();
        assert_eq!(result["error"], Value::Null);
        result["success"].as_bool().unwrap()
    }

    /// The session record of someone.
    async fn session(&self, who: &Person) -> Value {
        session(&self.test, &who.headers).await["session"].take()
    }

    /// A row by its id.
    async fn row(&self, model: &str, id: &str) -> Option<DbRecord> {
        rows(&self.test, model, [Where::eq("id", id)]).await.pop()
    }

    /// Adds a row, past the plugin.
    async fn insert(&self, model: &str, row: DbRecord) -> DbRecord {
        let args = CreateArgs::new(model, row);
        self.db().await.create(args).await.unwrap()
    }

    /// Changes a row, past the plugin.
    async fn update(&self, model: &str, id: &str, update: DbRecord) {
        let args = UpdateArgs::new(model, [Where::eq("id", id)], update);
        let updated = self.db().await.update(args).await.unwrap();
        assert!(updated.is_some());
    }
}

/// The ids in a list.
#[track_caller]
fn ids(list: &Value) -> Vec<String> {
    list.as_array()
        .expect("it is a list")
        .iter()
        .map(id)
        .collect()
}

/// The member with this role in a full organization.
#[track_caller]
fn with_role<'a>(organization: &'a Value, role: &str) -> &'a Value {
    let mut members = organization["members"].as_array().unwrap().iter();
    let member = members.find(|member| member["role"] == role);
    member.expect("someone has the role")
}
