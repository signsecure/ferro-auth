//! Database schema for the Passkey plugin (`passkey` table).

use better_auth_core::db::schema::{
    BetterAuthPluginDBSchema, DBFieldAttribute, OnDelete, PluginTableSchema,
};
use indexmap::IndexMap;

/// Table name for passkeys (`"passkey"`).
pub const PASSKEY_TABLE_NAME: &str = "passkey";

/// Builds the default database schema for the `passkey` table.
#[must_use]
pub fn passkey_schema() -> BetterAuthPluginDBSchema {
    let fields = [
        ("name", DBFieldAttribute::string().required(false)),
        ("publicKey", DBFieldAttribute::string().required(true)),
        (
            "userId",
            DBFieldAttribute::string()
                .references("user", "id", OnDelete::Cascade)
                .required(true)
                .index(),
        ),
        (
            "credentialID",
            DBFieldAttribute::string().required(true).unique(),
        ),
        ("counter", DBFieldAttribute::number().required(true)),
        ("deviceType", DBFieldAttribute::string().required(true)),
        ("backedUp", DBFieldAttribute::boolean().required(true)),
        ("transports", DBFieldAttribute::string().required(false)),
        ("createdAt", DBFieldAttribute::date().required(false)),
        ("aaguid", DBFieldAttribute::string().required(false)),
    ];

    let mut schema = IndexMap::new();
    schema.insert(
        PASSKEY_TABLE_NAME.to_owned(),
        PluginTableSchema::new(fields),
    );
    schema
}
