use ferro_auth_core::db::schema::{DBFieldAttribute, FerroAuthPluginDBSchema, PluginTableSchema};

/// The fields the plugin adds to `user` and `session`. Clients can read them,
/// but not set them.
pub fn schema() -> FerroAuthPluginDBSchema {
    let text = || DBFieldAttribute::string().required(false).input(false);
    let user = PluginTableSchema::new([
        ("role", text()),
        (
            "banned",
            DBFieldAttribute::boolean()
                .default_value(false)
                .required(false)
                .input(false),
        ),
        ("banReason", text()),
        (
            "banExpires",
            DBFieldAttribute::date().required(false).input(false),
        ),
    ]);
    let session = PluginTableSchema::new([("impersonatedBy", text())]);
    FerroAuthPluginDBSchema::from([("user".to_owned(), user), ("session".to_owned(), session)])
}
