use crate::common::*;
use better_auth_adapters::field_validator::*;
use better_auth_core::{db::*, record, types::*};
use chrono::Utc;

fn schema() -> DBFields {
    DBFields::from([
        ("private".into(), DBFieldAttribute::string().returned(false)),
        ("role".into(), DBFieldAttribute::string().input(false)),
    ])
}
#[test]
fn hidden_field_is_input() {
    let row = record! {"private"=>"x","role"=>"admin"};
    assert_eq!(
        validate_fields(&schema(), &row, true).unwrap(),
        record! {"private"=>"x"}
    );
}
#[test]
fn hidden_field_is_not_output() {
    let row = record! {"private"=>"x","role"=>"admin"};
    assert_eq!(
        validate_fields(&schema(), &row, false).unwrap(),
        record! {"role"=>"admin"}
    );
}
#[test]
fn either_side() {
    for client in [true, false] {
        let row = record! {"role"=>"r","private"=>"p","extra"=>"x"};
        let out = validate_fields(&schema(), &row, client).unwrap();
        assert_eq!(out.len(), 1);
        assert!(!out.contains_key("extra"))
    }
}
#[test]
fn scalar_types() {
    for (ty, v) in [
        (DBFieldType::Number, 4.into()),
        (DBFieldType::Date, Utc::now().into()),
        (DBFieldType::String, "a".into()),
        (DBFieldType::Boolean, false.into()),
    ] {
        assert!(valid_type(&ty, &v));
        assert!(!valid_type(&ty, &DbValue::Array(vec![])))
    }
}
#[test]
fn json_must_be_json() {
    let ty = DBFieldType::Json;
    assert!(valid_type(
        &ty,
        &DbValue::Object(record! {"x"=>DbValue::Array(vec![1.into(),true.into(),DbValue::Null])})
    ));
    for v in [
        DbValue::Date(Utc::now()),
        DbValue::Float(f64::NAN),
        DbValue::Object(record! {"date"=>Utc::now()}),
    ] {
        assert!(!valid_type(&ty, &v))
    }
}
#[test]
fn arrays_and_enums() {
    let strings = DbValue::Array(vec!["a".into()]);
    let numbers = DbValue::Array(vec![1.into()]);
    assert!(valid_type(&DBFieldType::StringArray, &strings));
    assert!(!valid_type(&DBFieldType::StringArray, &numbers));
    assert!(valid_type(&DBFieldType::NumberArray, &numbers));
    assert!(!valid_type(&DBFieldType::NumberArray, &strings));
    assert!(!valid_type(
        &DBFieldType::Enum(vec!["a".into()]),
        &"b".into()
    ))
}
#[test]
fn optional_missing_null_string() {
    let fields = DBFields::from([("x".into(), DBFieldAttribute::string().required(false))]);
    for row in [
        DbRecord::new(),
        record! {"x"=>DbValue::Null},
        record! {"x"=>"a"},
    ] {
        assert_eq!(validate_fields(&fields, &row, true).unwrap(), row)
    }
}
#[test]
fn required_rejects_null() {
    let fields = DBFields::from([("x".into(), DBFieldAttribute::string().required(true))]);
    for row in [DbRecord::new(), record! {"x"=>DbValue::Null}] {
        assert!(validate_fields(&fields, &row, true).is_err())
    }
}
#[tokio::test]
async fn default_and_forbidden_update() {
    let mut o = config();
    o.user.model.additional_fields.insert(
        "role".into(),
        DBFieldAttribute::string()
            .input(false)
            .default_value("member"),
    );
    let data = record! {"role"=>"admin","random"=>"noise"};
    assert_eq!(
        parse_user_input(&o, &data, Action::Create).await.unwrap(),
        record! {"role"=>"member"}
    );
    assert!(parse_user_input(&o, &data, Action::Update).await.is_err())
}
#[tokio::test]
async fn required_and_type_checked() {
    let mut o = config();
    o.account
        .model
        .additional_fields
        .insert("age".into(), DBFieldAttribute::number().required(true));
    for (input, code) in [
        (DbRecord::new(), "MISSING_FIELD"),
        (record! {"age"=>"1"}, "VALIDATION_ERROR"),
    ] {
        let err = parse_account_input(&o, &input).await.unwrap_err();
        assert_eq!(err.as_api_error().unwrap().code(), Some(code));
    }
    assert_eq!(
        parse_account_input(&o, &record! {"age"=>1}).await.unwrap(),
        record! {"age"=>1}
    );
}
#[test]
fn redact_secrets_and_additional_fields() {
    let mut o = config();
    o.session.model.additional_fields = schema();
    o.user.model.additional_fields = schema();
    let data = record! {"private"=>"hidden","id"=>"u"};
    assert_eq!(
        parse_session_output(&o, data.clone()).unwrap(),
        record! {"id"=>"u"}
    );
    assert_eq!(parse_user_output(&o, data).unwrap(), record! {"id"=>"u"});
    assert_eq!(parse_account_output(&o,record!{"password"=>"x","idToken"=>"t","refreshToken"=>"r","accessToken"=>"a","scope"=>"s"}).unwrap(),record!{"scope"=>"s"})
}
#[test]
fn plugin_override_is_local() {
    let base = config().plugins[0].schema().unwrap();
    let mut m = ModelOptions {
        model_name: Some("things".into()),
        ..Default::default()
    };
    m.fields.insert("name".into(), "title".into());
    let new = merge_schema(&base, &indexmap::IndexMap::from([("widget".into(), m)]));
    assert!(base["widget"].model_name.is_none());
    assert!(base["widget"].fields["name"].field_name.is_none());
    let fields = &new["widget"].fields;
    let row = record! {"name"=>"a","id"=>"x"};
    let stored = convert_to_db(fields, &row);
    assert_eq!(stored["title"], "a".into());
    assert_eq!(convert_from_db(fields, &stored), row)
}
#[tokio::test]
async fn date_input_normalizes_offsets_and_rejects_invalid_dates() {
    let fields = DBFields::from([("at".into(), DBFieldAttribute::date())]);
    let result = parse_input_data(
        &fields,
        &record! {"at"=>"2025-01-01T05:30:00+05:30"},
        Action::Create,
    )
    .await
    .unwrap();
    assert_eq!(
        result["at"],
        DbValue::Date(parse_date("2025-01-01T00:00:00Z").unwrap())
    );
    let err = parse_input_data(&fields, &record! {"at"=>"2025-02-30"}, Action::Create)
        .await
        .unwrap_err();
    assert_eq!(err.as_api_error().unwrap().code(), Some("VALIDATION_ERROR"));
}
#[tokio::test]
async fn input_transform_precedes_type_check() {
    let field = DBFieldAttribute::number().transform_input(AsyncCallback::from_async(
        |value: Option<DbValue>| async move {
            assert_eq!(value, Some("42".into()));
            Ok(Some(42.into()))
        },
    ));
    let fields = DBFields::from([("age".into(), field)]);
    assert_eq!(
        parse_input_data(&fields, &record! {"age"=>"42"}, Action::Update)
            .await
            .unwrap(),
        record! {"age"=>42}
    );
}
#[tokio::test]
async fn protected_fields_ignore_null_and_absence() {
    let fields = DBFields::from([(
        "role".into(),
        DBFieldAttribute::string().required(true).input(false),
    )]);
    for action in [Action::Create, Action::Update] {
        for input in [DbRecord::new(), record! {"role"=>DbValue::Null}] {
            assert!(
                parse_input_data(&fields, &input, action)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        let err = parse_input_data(&fields, &record! {"role"=>"admin"}, action)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_api_error().unwrap().code(),
            Some("FIELD_NOT_ALLOWED")
        );
    }
}

#[tokio::test]
async fn validator_receives_raw_input_and_reports_validation_code() {
    let mut field = DBFieldAttribute::number();
    field.validator = Some(FieldValidator {
        input: Some(Callback(std::sync::Arc::new(|raw| {
            if raw.as_str() == Some("one") {
                Ok(1.into())
            } else {
                Err("invalid number".into())
            }
        }))),
        ..Default::default()
    });
    let fields = DBFields::from([("n".into(), field)]);
    assert_eq!(
        parse_input_data(&fields, &record! {"n"=>"one"}, Action::Create)
            .await
            .unwrap(),
        record! {"n"=>1}
    );
    let error = parse_input_data(&fields, &record! {"n"=>"two"}, Action::Create)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_api_error().unwrap().code(),
        Some("VALIDATION_ERROR")
    );
}
