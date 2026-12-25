//! What of a stored record clients get to see.

use better_auth_adapters::field_validator;
use better_auth_core::db::{DbRecord, DbValue, get_auth_tables, to_record};
use better_auth_core::error::Result;
use better_auth_core::types::{Account, BetterAuthOptions, Session, User};
use serde_json::Value;

pub use better_auth_adapters::field_validator::{
    Action, build_synthetic_user_output, parse_session_input, parse_user_input,
};

/// The record as JSON, with its fields in the order of the schema and the id
/// last. Users that exist then look like those that are made up.
fn json(options: &BetterAuthOptions, model: &str, record: DbRecord) -> Result<Value> {
    let tables = get_auth_tables(options)?;
    let position = |name: &String| match tables.get(model) {
        _ if name == "id" => usize::MAX,
        Some(table) => table.fields.get_index_of(name).unwrap_or(usize::MAX - 1),
        None => 0,
    };
    let mut record = record;
    record.sort_by_cached_key(|name, _| position(name));
    Ok(DbValue::Object(record).into())
}

/// The user without fields that are not returned.
///
/// # Errors
///
/// Fails when the options describe an invalid schema.
pub fn parse_user_output(options: &BetterAuthOptions, user: &User) -> Result<Value> {
    json(
        options,
        "user",
        field_validator::parse_user_output(options, to_record(user)?)?,
    )
}

/// The session without fields that are not returned.
///
/// # Errors
///
/// Fails when the options describe an invalid schema.
pub fn parse_session_output(options: &BetterAuthOptions, session: &Session) -> Result<Value> {
    json(
        options,
        "session",
        field_validator::parse_session_output(options, to_record(session)?)?,
    )
}

/// The account without tokens, the password, and fields that are not returned.
///
/// # Errors
///
/// Fails when the options describe an invalid schema.
pub fn parse_account_output(options: &BetterAuthOptions, account: &Account) -> Result<Value> {
    json(
        options,
        "account",
        field_validator::parse_account_output(options, to_record(account)?)?,
    )
}

/// The session without fields that are not returned, whether the application or
/// a plugin defines them. The client can read what the cookie cache holds, also
/// when it is signed.
pub(crate) fn visible_session_fields(
    options: &BetterAuthOptions,
    session: &Session,
) -> Result<impl Iterator<Item = (String, Value)>> {
    let tables = get_auth_tables(options)?;
    let fields = tables.get("session").map(|table| &table.fields);
    let hidden: Vec<String> = fields
        .into_iter()
        .flatten()
        .filter(|(_, field)| field.returned == Some(false))
        .map(|(name, _)| name.clone())
        .collect();
    let Value::Object(fields) = serde_json::to_value(session)? else {
        unreachable!("a session is an object");
    };
    Ok(fields
        .into_iter()
        .filter(move |(name, _)| !hidden.contains(name)))
}

/// The body of a request as a record, unless it is not an object.
pub(crate) fn body_record(body: &Value) -> Option<DbRecord> {
    match DbValue::from(body.clone()) {
        DbValue::Object(record) => Some(record),
        _ => None,
    }
}
