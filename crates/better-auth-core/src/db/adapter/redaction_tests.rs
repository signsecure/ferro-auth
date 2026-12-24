//! The arguments of adapter operations hold credentials, so their debug output
//! only names the columns.

use super::*;
use crate::db::get_auth_tables;
use crate::db::schema::DBFieldAttribute;
use crate::db::value::{DbRecord, DbValue};
use crate::record;
use crate::types::BetterAuthOptions;
use crate::utils::redact::testing::{SENTINEL, assert_redacted};

fn data() -> DbRecord {
    record! { "token" => SENTINEL, "nested" => record! { "password" => SENTINEL } }
}

fn conditions() -> [Where; 1] {
    [Where::eq("token", SENTINEL)]
}

#[test]
fn conditions_show_everything_but_their_value() {
    let shown = assert_redacted(&Where::eq("token", SENTINEL));
    assert!(shown.contains(r#"field: "token""#), "{shown}");
    assert!(shown.contains("operator: Eq"), "{shown}");
}

#[test]
fn arguments_of_callers_show_columns_only() {
    let create = CreateArgs {
        model: "session".into(),
        data: data(),
        ..Default::default()
    };
    let shown = assert_redacted(&create);
    assert!(
        shown.contains("token") && shown.contains("session"),
        "{shown}"
    );
    let update = UpdateArgs {
        model: "session".into(),
        where_clause: conditions().into(),
        update: data(),
    };
    assert!(assert_redacted(&update).contains("nested"));
    let increment = IncrementArgs {
        set: Some(data()),
        ..IncrementArgs::new("session", conditions(), "uses", 1.0)
    };
    let shown = assert_redacted(&increment);
    assert!(
        shown.contains("uses") && shown.contains("nested"),
        "{shown}"
    );
    assert_redacted(&FindOneArgs::new("session", conditions()));
    assert_redacted(&FindManyArgs::new("session", conditions()));
    assert_redacted(&WhereArgs::new("session", conditions()));
}

#[test]
fn arguments_of_custom_adapters_show_columns_only() {
    let create = CustomCreateArgs {
        data: data(),
        ..Default::default()
    };
    assert!(assert_redacted(&create).contains("token"));
    let update = CustomUpdateArgs {
        where_clause: conditions().into(),
        update: data(),
        ..Default::default()
    };
    assert!(assert_redacted(&update).contains("nested"));
    let increment = CustomIncrementArgs {
        where_clause: conditions().into(),
        set: Some(data()),
        ..Default::default()
    };
    assert!(assert_redacted(&increment).contains("nested"));
    let find = CustomFindOneArgs {
        where_clause: conditions().into(),
        ..Default::default()
    };
    assert_redacted(&find);
}

#[test]
fn options_and_transform_arguments_hide_their_data() {
    let options = AdapterOptions {
        custom: Some(serde_json::json!({ "url": SENTINEL })),
        ..Default::default()
    };
    assert_redacted(&options);

    let options = BetterAuthOptions {
        secret: Some(SENTINEL.into()),
        ..Default::default()
    };
    let schema = get_auth_tables(&options).unwrap();
    let field = DBFieldAttribute::string();
    let input = CustomTransformInputArgs {
        data: Some(DbValue::from(SENTINEL)),
        field_attributes: &field,
        field: "token",
        action: AdapterAction::Create,
        model: "session",
        schema: &schema,
        options: &options,
    };
    assert!(assert_redacted(&input).contains("token"));
    let output = CustomTransformOutputArgs {
        data: Some(DbValue::from(SENTINEL)),
        field_attributes: &field,
        field: "token",
        select: &[],
        model: "session",
        schema: &schema,
        options: &options,
    };
    assert!(assert_redacted(&output).contains("token"));
}
