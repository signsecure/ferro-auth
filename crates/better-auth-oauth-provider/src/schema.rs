//! The tables of the provider.

use better_auth_core::db::{
    BetterAuthPluginDBSchema, DBFieldAttribute, DBFieldType, DBTableIndex, DbValue, OnDelete,
    PluginTableSchema,
};
use better_auth_plugins_web::PluginSchemaOverrides;

type Fields<'a> = &'a mut dyn FnMut(&str, DBFieldAttribute);

fn string() -> DBFieldAttribute {
    DBFieldAttribute::string()
}

fn list() -> DBFieldAttribute {
    DBFieldAttribute::new(DBFieldType::StringArray)
}

fn date() -> DBFieldAttribute {
    DBFieldAttribute::date()
}

fn json() -> DBFieldAttribute {
    DBFieldAttribute::json()
}

fn boolean() -> DBFieldAttribute {
    DBFieldAttribute::boolean().required(false)
}

fn reference(model: &str, field: &str, on_delete: OnDelete) -> DBFieldAttribute {
    string().references(model, field, on_delete).index()
}

fn client(add: Fields<'_>) {
    let optional = |field: DBFieldAttribute| field.required(false);
    add("clientId", string().unique());
    add("clientSecret", optional(string()).returned(false));
    // When the secret expires.
    add("expiresAt", optional(date()));
    add("clientDiscoveryId", optional(string()));
    add("disabled", boolean().default_value(false));
    add("skipConsent", boolean());
    add("enableEndSession", boolean());
    add("subjectType", optional(string()));
    add("scopes", optional(list()));
    add(
        "clientCredentialsScopes",
        optional(list()).default_value(DbValue::Array(vec![])),
    );
    add(
        "userId",
        optional(reference("user", "id", OnDelete::Cascade)),
    );
    add("createdAt", optional(date()));
    add("updatedAt", optional(date()));
    for name in ["name", "uri", "icon"] {
        add(name, optional(string()));
    }
    add("contacts", optional(list()));
    for name in [
        "tos",
        "policy",
        "softwareId",
        "softwareVersion",
        "softwareStatement",
    ] {
        add(name, optional(string()));
    }
    add("redirectUris", list());
    add("postLogoutRedirectUris", optional(list()));
    add("backchannelLogoutUri", optional(string()));
    add("backchannelLogoutSessionRequired", boolean());
    for name in [
        "tokenEndpointAuthMethod",
        "applicationType",
        "jwks",
        "jwksUri",
    ] {
        add(name, optional(string()));
    }
    add("grantTypes", optional(list()));
    add("responseTypes", optional(list()));
    add("requirePKCE", boolean());
    add("dpopBoundAccessTokens", boolean().default_value(false));
    add("referenceId", optional(string()));
    add("metadata", optional(json()));
}

fn resource(add: Fields<'_>) {
    let optional = |field: DBFieldAttribute| field.required(false);
    add("identifier", string().unique());
    add("name", string());
    add("accessTokenTtl", optional(DBFieldAttribute::number()));
    add("refreshTokenTtl", optional(DBFieldAttribute::number()));
    add("signingAlgorithm", optional(string()));
    add("signingKeyId", optional(string()));
    add("allowedScopes", optional(list()));
    add("customClaims", optional(json()));
    add(
        "dpopBoundAccessTokensRequired",
        boolean().default_value(false),
    );
    add("disabled", boolean().default_value(false));
    add("createdAt", optional(date()));
    add("updatedAt", optional(date()));
    add(
        "policyVersion",
        optional(DBFieldAttribute::number()).default_value(1),
    );
    add("metadata", optional(json()));
}

fn client_resource(add: Fields<'_>) {
    add(
        "clientId",
        reference("oauthClient", "clientId", OnDelete::Cascade),
    );
    add(
        "resourceId",
        reference("oauthResource", "identifier", OnDelete::Cascade),
    );
    add("metadata", json().required(false));
    add("createdAt", date().required(false));
}

/// Fields opaque access tokens and refresh tokens share.
fn token(add: Fields<'_>, requires_user: bool) {
    let optional = |field: DBFieldAttribute| field.required(false);
    add("token", string().unique().returned(false));
    add(
        "clientId",
        reference("oauthClient", "clientId", OnDelete::Cascade),
    );
    add(
        "sessionId",
        optional(reference("session", "id", OnDelete::SetNull)),
    );
    add(
        "userId",
        reference("user", "id", OnDelete::Cascade).required(requires_user),
    );
    add("referenceId", optional(string()));
    add("authorizationCodeId", optional(string()).index());
    add("resources", optional(list()));
    add("requestedUserInfoClaims", optional(list()));
}

fn token_state(add: Fields<'_>) {
    add("expiresAt", date());
    add("createdAt", date());
    add("revoked", date().required(false));
}

fn refresh_token(add: Fields<'_>) {
    let optional = |field: DBFieldAttribute| field.required(false);
    token(add, true);
    token_state(add);
    add("rotatedAt", optional(date()));
    add("rotationReplayResponse", optional(string()).returned(false));
    add("rotationReplayExpiresAt", optional(date()));
    add("authTime", optional(date()));
    add("confirmation", optional(json()));
    add("scopes", list());
}

fn access_token(add: Fields<'_>) {
    token(add, false);
    add(
        "refreshId",
        reference("oauthRefreshToken", "id", OnDelete::Cascade).required(false),
    );
    token_state(add);
    add("confirmation", json().required(false));
    add("scopes", list());
}

fn consent(add: Fields<'_>) {
    add(
        "clientId",
        reference("oauthClient", "clientId", OnDelete::Cascade),
    );
    add(
        "userId",
        reference("user", "id", OnDelete::Cascade).required(false),
    );
    add("referenceId", string().required(false));
    add("resources", list().required(false));
    add("requestedUserInfoClaims", list().required(false));
    add("scopes", list());
    add("createdAt", date());
    add("updatedAt", date());
}

fn client_assertion(add: Fields<'_>) {
    add("expiresAt", date());
}

type DefineFn = fn(Fields<'_>);

/// The tables of the provider with the configured names.
pub fn get_schema(overrides: Option<&PluginSchemaOverrides>) -> BetterAuthPluginDBSchema {
    let tables: [(&str, DefineFn); 7] = [
        ("oauthClient", client),
        ("oauthResource", resource),
        ("oauthClientResource", client_resource),
        ("oauthRefreshToken", refresh_token),
        ("oauthAccessToken", access_token),
        ("oauthConsent", consent),
        ("oauthClientAssertion", client_assertion),
    ];
    tables
        .into_iter()
        .map(|(model, define)| {
            let mut table = PluginTableSchema {
                model_name: Some(model.to_owned()),
                ..PluginTableSchema::default()
            };
            define(&mut |name, field| {
                table.fields.insert(name.to_owned(), field);
            });
            if model == "oauthClientResource" {
                let index = DBTableIndex::new(["clientId", "resourceId"]).unique();
                table.indexes = Some(vec![index]);
            }
            if let Some(custom) = overrides.and_then(|overrides| overrides.get(model)) {
                if let Some(name) = custom.model_name.clone().filter(|name| !name.is_empty()) {
                    table.model_name = Some(name);
                }
                for (name, column) in &custom.fields {
                    if let Some(field) = table.fields.get_mut(name) {
                        field.field_name = Some(column.clone());
                    }
                }
            }
            (model.to_owned(), table)
        })
        .collect()
}
