//! `schema.test.ts`

use better_auth_core::db::DbValue;
use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType, FieldDefault};
use better_auth_oauth_provider::schema::get_schema;

fn field(model: &str, name: &str) -> Option<DBFieldAttribute> {
    get_schema(None)[model].fields.get(name).cloned()
}

fn default_of(model: &str, name: &str) -> DbValue {
    match field(model, name).unwrap().default_value {
        Some(FieldDefault::Value(value)) => value,
        other => panic!("{model}.{name} has the default {other:?}"),
    }
}

#[test]
fn never_returns_credentials() {
    for (model, name) in [
        ("oauthClient", "clientSecret"),
        ("oauthAccessToken", "token"),
        ("oauthRefreshToken", "token"),
        ("oauthRefreshToken", "rotationReplayResponse"),
    ] {
        let field = field(model, name).unwrap();
        assert_eq!(field.returned, Some(false), "{model}.{name}");
    }
}

#[test]
fn stores_when_a_secret_expires() {
    let expires_at = field("oauthClient", "expiresAt").unwrap();
    assert_eq!(expires_at.field_type, DBFieldType::Date);
    assert_eq!(expires_at.required, Some(false));
}

#[test]
fn indexes_foreign_keys() {
    for (model, name) in [
        ("oauthClient", "userId"),
        ("oauthRefreshToken", "clientId"),
        ("oauthRefreshToken", "sessionId"),
        ("oauthRefreshToken", "userId"),
        ("oauthAccessToken", "clientId"),
        ("oauthAccessToken", "sessionId"),
        ("oauthAccessToken", "userId"),
        ("oauthAccessToken", "refreshId"),
        ("oauthConsent", "clientId"),
        ("oauthConsent", "userId"),
        ("oauthClientResource", "clientId"),
        ("oauthClientResource", "resourceId"),
    ] {
        let field = field(model, name).unwrap();
        assert!(field.references.is_some(), "{model}.{name}");
        assert_eq!(field.index, Some(true), "{model}.{name}");
    }
}

#[test]
fn allows_one_link_per_client_and_resource() {
    let schema = get_schema(None);
    let indexes = schema["oauthClientResource"].indexes.as_ref().unwrap();
    let is_link = |index: &&better_auth_core::db::schema::DBTableIndex| {
        index.fields == ["clientId", "resourceId"] && index.unique == Some(true)
    };
    assert!(indexes.iter().any(|index| is_link(&index)));
}

#[test]
fn grants_no_client_credentials_scopes_by_default() {
    let scopes = field("oauthClient", "clientCredentialsScopes").unwrap();
    assert_eq!(scopes.field_type, DBFieldType::StringArray);
    assert_eq!(scopes.required, Some(false));
    let default = default_of("oauthClient", "clientCredentialsScopes");
    assert_eq!(default, DbValue::Array(Vec::new()));
}

#[test]
fn declares_the_policy_of_resources() {
    let of_resource = |name: &str| field("oauthResource", name).unwrap();
    assert_eq!(of_resource("identifier").unique, Some(true));
    assert_ne!(of_resource("identifier").required, Some(false));
    assert_ne!(of_resource("name").required, Some(false));
    for name in [
        "accessTokenTtl",
        "refreshTokenTtl",
        "signingAlgorithm",
        "signingKeyId",
        "allowedScopes",
        "customClaims",
        "metadata",
    ] {
        assert_eq!(of_resource(name).required, Some(false), "{name}");
    }
    assert_eq!(
        default_of("oauthResource", "disabled"),
        DbValue::Bool(false)
    );
    assert_eq!(default_of("oauthResource", "policyVersion"), 1.into());
}

#[test]
fn stores_sender_constraints() {
    let default = default_of("oauthClient", "dpopBoundAccessTokens");
    assert_eq!(default, DbValue::Bool(false));
    let default = default_of("oauthResource", "dpopBoundAccessTokensRequired");
    assert_eq!(default, DbValue::Bool(false));
    for model in ["oauthRefreshToken", "oauthAccessToken"] {
        assert!(field(model, "confirmation").is_some());
        assert!(field(model, "authorizationCodeId").is_some());
    }
    for (model, name) in [
        ("oauthResource", "tokenFormat"),
        ("oauthResource", "encryptionAlgorithm"),
        ("oauthResource", "encryptionKeyId"),
        ("oauthResource", "requireMtls"),
        ("oauthRefreshToken", "senderConstraintType"),
        ("oauthRefreshToken", "senderConstraintKey"),
    ] {
        assert!(field(model, name).is_none(), "{model}.{name}");
    }
}
