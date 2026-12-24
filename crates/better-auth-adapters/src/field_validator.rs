use super::*;
use better_auth_core::db::*;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, RawError};
use better_auth_core::types::ModelOptions;
use http::StatusCode;
use indexmap::IndexMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Update,
}
fn is_json(v: &DbValue) -> bool {
    match v {
        DbValue::Date(_) => false,
        DbValue::Float(n) => n.is_finite(),
        DbValue::Object(o) => o.values().all(is_json),
        DbValue::Array(a) => a.iter().all(is_json),
        _ => true,
    }
}
pub fn valid_type(f: &DBFieldType, v: &DbValue) -> bool {
    use DBFieldType::*;
    match f {
        String => v.as_str().is_some(),
        Number => v.as_f64().is_some_and(f64::is_finite),
        Date => v.as_date().is_some(),
        Boolean => v.as_bool().is_some(),
        Json => is_json(v),
        Enum(keys) => v.as_str().is_some_and(|k| keys.iter().any(|x| x == k)),
        StringArray => v
            .as_array()
            .is_some_and(|a| a.iter().all(|x| x.as_str().is_some())),
        NumberArray => v
            .as_array()
            .is_some_and(|a| a.iter().all(|x| valid_type(&Number, x))),
    }
}
fn field_error(code: RawError, message: String) -> Error {
    ApiError::from_status(
        StatusCode::BAD_REQUEST,
        Some(serde_json::json!({"code":code.code,"message":message})),
    )
    .into()
}
fn invalid(s: String) -> Error {
    field_error(BASE_ERROR_CODES.VALIDATION_ERROR, s)
}
pub fn validate_fields(fields: &DBFields, data: &DbRecord, client: bool) -> Result<DbRecord> {
    let mut out = DbRecord::new();
    for (k, f) in fields {
        if (if client { f.input } else { f.returned }) == Some(false) {
            continue;
        }
        match data.get(k) {
            None if f.required == Some(false) => continue,
            Some(v)
                if (v.is_null() && f.required == Some(false))
                    || (!v.is_null() && valid_type(&f.field_type, v)) =>
            {
                out.insert(k.clone(), v.clone());
            }
            _ => return Err(invalid(format!("Invalid or missing field {k}"))),
        }
    }
    Ok(out)
}
fn fields(o: &BetterAuthOptions, model: &str, output: bool) -> Result<DBFields> {
    let mut fields = if output {
        get_auth_tables(o)?
            .shift_remove(model)
            .unwrap_or_default()
            .fields
    } else {
        DBFields::new()
    };
    extend_fields(o, model, &mut fields);
    Ok(fields)
}
fn extend_fields(o: &BetterAuthOptions, model: &str, fields: &mut DBFields) {
    let custom = match model {
        "user" => &o.user.model,
        "account" => &o.account.model,
        _ => &o.session.model,
    };
    fields.extend(custom.additional_fields.clone());
    for p in &o.plugins {
        if let Some(t) = p.schema().and_then(|mut s| s.shift_remove(model)) {
            fields.extend(t.fields)
        }
    }
}
pub(crate) struct OutputFields {
    pub user: DBFields,
    pub session: DBFields,
}
impl OutputFields {
    pub fn new(o: &BetterAuthOptions) -> Result<Self> {
        let mut tables = get_auth_tables(o)?;
        let mut take = |model: &str| {
            let mut fields = tables.shift_remove(model).unwrap_or_default().fields;
            extend_fields(o, model, &mut fields);
            fields
        };
        Ok(Self {
            user: take("user"),
            session: take("session"),
        })
    }
}
pub async fn parse_input_data(
    fields: &DBFields,
    data: &DbRecord,
    action: Action,
) -> Result<DbRecord> {
    let mut out = DbRecord::new();
    for (k, f) in fields {
        let value = data.get(k);
        if value.is_none() || f.input == Some(false) {
            if action == Action::Create
                && let Some(default) = &f.default_value
            {
                out.insert(k.clone(), default.resolve());
                continue;
            }
            if value.is_some_and(|v| !v.is_null()) {
                return Err(field_error(
                    BASE_ERROR_CODES.FIELD_NOT_ALLOWED,
                    format!("{k} is not allowed to be set"),
                ));
            }
            if action == Action::Create && f.input != Some(false) && f.required == Some(true) {
                return Err(field_error(
                    BASE_ERROR_CODES.MISSING_FIELD,
                    format!("{k} is required"),
                ));
            }
            continue;
        }
        let mut v = value.unwrap().clone();
        if let Some(validate) = f.validator.as_ref().and_then(|v| v.input.as_ref()) {
            v = validate(v).map_err(invalid)?
        } else if let Some(transform) = f.transform.as_ref().and_then(|v| v.input.as_ref()) {
            let Some(new) = transform(Some(v)).await? else {
                continue;
            };
            v = new;
        }
        if f.field_type == DBFieldType::Date
            && let DbValue::String(s) = &v
        {
            v = parse_date(s)
                .ok_or_else(|| invalid(format!("Invalid date for {k}")))?
                .into();
        }
        if (v.is_null() && f.required == Some(true))
            || (!v.is_null() && !valid_type(&f.field_type, &v))
        {
            return Err(invalid(format!("Invalid type for {k}")));
        }
        out.insert(k.clone(), v);
    }
    Ok(out)
}
pub async fn parse_user_input(o: &BetterAuthOptions, r: &DbRecord, a: Action) -> Result<DbRecord> {
    parse_input_data(&fields(o, "user", false)?, r, a).await
}
pub async fn parse_session_input(
    o: &BetterAuthOptions,
    r: &DbRecord,
    a: Action,
) -> Result<DbRecord> {
    parse_input_data(&fields(o, "session", false)?, r, a).await
}
pub async fn parse_account_input(o: &BetterAuthOptions, r: &DbRecord) -> Result<DbRecord> {
    parse_input_data(&fields(o, "account", false)?, r, Action::Create).await
}
pub fn parse_user_output(o: &BetterAuthOptions, r: DbRecord) -> Result<DbRecord> {
    Ok(filter_output_fields(r, &fields(o, "user", true)?))
}
pub fn parse_session_output(o: &BetterAuthOptions, r: DbRecord) -> Result<DbRecord> {
    Ok(filter_output_fields(r, &fields(o, "session", true)?))
}
pub fn parse_account_output(o: &BetterAuthOptions, r: DbRecord) -> Result<DbRecord> {
    let mut out = filter_output_fields(r, &fields(o, "account", true)?);
    for k in [
        "accessToken",
        "refreshToken",
        "idToken",
        "password",
        "accessTokenExpiresAt",
        "refreshTokenExpiresAt",
    ] {
        out.shift_remove(k);
    }
    Ok(out)
}
pub fn get_session_default_fields(o: &BetterAuthOptions) -> Result<DbRecord> {
    Ok(fields(o, "session", false)?
        .into_iter()
        .filter_map(|(k, f)| Some((k, f.default_value?.resolve())))
        .collect())
}
pub fn build_synthetic_user_output(o: &BetterAuthOptions, r: &DbRecord) -> Result<DbRecord> {
    let mut out = DbRecord::new();
    for (k, f) in fields(o, "user", true)? {
        if f.returned == Some(false) {
            continue;
        }
        if let Some(v) = r
            .get(&k)
            .cloned()
            .or_else(|| f.default_value.map(|v| v.resolve()))
            .or_else(|| (f.required != Some(true)).then_some(DbValue::Null))
        {
            out.insert(k, v);
        }
    }
    if let Some(id) = r.get("id") {
        out.insert("id".into(), id.clone());
    }
    Ok(out)
}
pub fn merge_schema(
    schema: &BetterAuthPluginDBSchema,
    overrides: &IndexMap<String, ModelOptions>,
) -> BetterAuthPluginDBSchema {
    let mut out = schema.clone();
    for (k, m) in overrides {
        if let Some(t) = out.get_mut(k) {
            if m.model_name.is_some() {
                t.model_name.clone_from(&m.model_name)
            }
            for (key, name) in &m.fields {
                if let Some(f) = t.fields.get_mut(key) {
                    f.field_name = Some(name.clone())
                }
            }
        }
    }
    out
}
fn convert(fields: &DBFields, r: &DbRecord, to_db: bool) -> DbRecord {
    let mut out = DbRecord::new();
    if let Some(id) = r.get("id") {
        out.insert("id".into(), id.clone());
    }
    for (k, f) in fields {
        let col = f.column_name(k);
        let (from, to) = if to_db {
            (k.as_str(), col)
        } else {
            (col, k.as_str())
        };
        if let Some(v) = r.get(from) {
            out.insert(to.into(), v.clone());
        }
    }
    out
}
pub fn convert_to_db(fields: &DBFields, r: &DbRecord) -> DbRecord {
    convert(fields, r, true)
}
pub fn convert_from_db(fields: &DBFields, r: &DbRecord) -> DbRecord {
    convert(fields, r, false)
}
