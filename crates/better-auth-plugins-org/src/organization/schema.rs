//! The tables of the plugin.

use std::ops::{Deref, DerefMut};

use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::db::schema::{
    BetterAuthPluginDBSchema, DBFieldAttribute, OnDelete, PluginTableSchema,
};
use better_auth_core::db::{DbRecord, DbValue};
use serde_json::Value;

use super::OrganizationOptions;
use crate::route::now;

macro_rules! rows {
    ($($(#[$doc:meta])* $name:ident {
        $($(#[$getter_doc:meta])* $getter:ident => $field:literal,)*
    })*) => {$(
        $(#[$doc])*
        ///
        /// It dereferences to the row, which also has the additional fields.
        #[derive(Debug, Clone, PartialEq, Default)]
        pub struct $name(pub DbRecord);

        impl $name {
            $(
                $(#[$getter_doc])*
                pub fn $getter(&self) -> &str {
                    self.0.get($field).and_then(DbValue::as_str).unwrap_or_default()
                }
            )*
        }

        impl Deref for $name {
            type Target = DbRecord;

            fn deref(&self) -> &DbRecord {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut DbRecord {
                &mut self.0
            }
        }

        impl From<DbRecord> for $name {
            fn from(row: DbRecord) -> Self {
                Self(row)
            }
        }

        impl From<$name> for DbRecord {
            fn from(row: $name) -> Self {
                row.0
            }
        }

        impl From<$name> for Value {
            fn from(row: $name) -> Self {
                DbValue::Object(row.0).into()
            }
        }
    )*};
}

rows! {
    /// An organization.
    Organization {
        /// The primary key.
        id => "id",
        /// The display name.
        name => "name",
        /// The unique name, for URLs.
        slug => "slug",
    }

    /// The membership of a user in an organization. Lookups also put the public
    /// details of the user under `user`.
    Member {
        /// The primary key.
        id => "id",
        /// The organization.
        organization_id => "organizationId",
        /// The user.
        user_id => "userId",
        /// The roles, separated by commas.
        role => "role",
    }

    /// An invitation to an organization.
    Invitation {
        /// The primary key, which also is the secret of the invitation link.
        id => "id",
        /// The organization.
        organization_id => "organizationId",
        /// Who is invited.
        email => "email",
        /// The roles they get, separated by commas.
        role => "role",
        /// `pending`, `accepted`, `rejected`, or `canceled`.
        status => "status",
        /// The teams they join, separated by commas.
        team_id => "teamId",
        /// The user who sent it.
        inviter_id => "inviterId",
    }

    /// A team of an organization.
    Team {
        /// The primary key.
        id => "id",
        /// The display name.
        name => "name",
        /// The organization.
        organization_id => "organizationId",
    }

    /// The membership of a user in a team.
    TeamMember {
        /// The primary key.
        id => "id",
        /// The team.
        team_id => "teamId",
        /// The user.
        user_id => "userId",
    }

    /// A role that was created at runtime.
    OrganizationRole {
        /// The primary key.
        id => "id",
        /// The organization.
        organization_id => "organizationId",
        /// The name.
        role => "role",
        /// What it permits, as JSON.
        permission => "permission",
    }
}

fn text() -> DBFieldAttribute {
    DBFieldAttribute::string().required(true)
}

fn optional_text() -> DBFieldAttribute {
    DBFieldAttribute::string().required(false)
}

fn date() -> DBFieldAttribute {
    DBFieldAttribute::date().required(true)
}

/// The id of a row in another table.
fn id_of(model: &str) -> DBFieldAttribute {
    text().references(model, "id", OnDelete::Cascade)
}

/// A date that changes with the row.
fn updated_at() -> DBFieldAttribute {
    DBFieldAttribute::date()
        .required(false)
        .on_update(|| now().into())
}

fn created_now() -> DBFieldAttribute {
    date().default_fn(|| now().into())
}

fn organization() -> PluginTableSchema {
    PluginTableSchema::new([
        ("name", text().sortable()),
        ("slug", text().unique().sortable().index()),
        ("logo", optional_text()),
        ("createdAt", date()),
        ("metadata", optional_text()),
    ])
}

fn organization_role() -> PluginTableSchema {
    PluginTableSchema::new([
        ("organizationId", id_of("organization").index()),
        ("role", text().index()),
        ("permission", text()),
        ("createdAt", created_now()),
        ("updatedAt", updated_at()),
    ])
}

fn team() -> PluginTableSchema {
    let member_count = DBFieldAttribute::number()
        .required(true)
        .default_value(0)
        .input(false)
        .returned(false);
    PluginTableSchema::new([
        ("name", text()),
        ("memberCount", member_count),
        ("organizationId", id_of("organization").index()),
        ("createdAt", date()),
        ("updatedAt", updated_at()),
    ])
}

fn team_member() -> PluginTableSchema {
    let membership_key = optional_text().unique().input(false).returned(false);
    PluginTableSchema::new([
        ("teamId", id_of("team").index()),
        ("userId", id_of("user").index()),
        ("membershipKey", membership_key),
        ("createdAt", DBFieldAttribute::date().required(false)),
    ])
}

fn member() -> PluginTableSchema {
    PluginTableSchema::new([
        ("organizationId", id_of("organization").index()),
        ("userId", id_of("user").index()),
        ("role", text().sortable().default_value("member")),
        ("createdAt", date()),
    ])
}

fn invitation(has_teams: bool) -> PluginTableSchema {
    let mut fields = vec![
        ("organizationId", id_of("organization").index()),
        ("email", text().sortable().index()),
        ("role", optional_text().sortable()),
    ];
    if has_teams {
        fields.push(("teamId", optional_text().sortable()));
    }
    fields.extend([
        ("status", text().sortable().default_value("pending")),
        ("expiresAt", date()),
        ("createdAt", created_now()),
        ("inviterId", id_of("user")),
    ]);
    PluginTableSchema::new(fields)
}

fn session(has_teams: bool) -> PluginTableSchema {
    let mut fields = vec![("activeOrganizationId", optional_text().input(false))];
    if has_teams {
        fields.push(("activeTeamId", optional_text().input(false)));
    }
    PluginTableSchema::new(fields)
}

/// The tables and fields that go with some options.
pub(super) fn schema(options: &OrganizationOptions) -> BetterAuthPluginDBSchema {
    let has_teams = options.teams.enabled;
    let mut tables = vec![("organization", organization())];
    if options.dynamic_access_control.enabled {
        tables.push(("organizationRole", organization_role()));
    }
    if has_teams {
        tables.push(("team", team()));
        tables.push(("teamMember", team_member()));
    }
    tables.push(("member", member()));
    tables.push(("invitation", invitation(has_teams)));
    let tables = tables.into_iter().map(|(name, mut table)| {
        // Upstream has no additional fields for team members.
        if name != "teamMember" {
            table.fields.extend(options.additional_fields(name).clone());
        }
        (name.to_owned(), table)
    });
    let mut schema: BetterAuthPluginDBSchema = tables.collect();
    schema.insert("session".to_owned(), session(has_teams));
    merge_schema(&schema, &options.schema)
}
