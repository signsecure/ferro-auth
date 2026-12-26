use super::*;
use regex::Regex;
fn path_error() -> Error {
    fail(400, "invalidPath", "Unsupported attribute path")
}
fn attrs(kind: &str) -> &'static [Value] {
    SCHEMAS[match kind {
        "User" => 0,
        "Group" => 2,
        _ => 1,
    }]["attributes"]
        .as_array()
        .unwrap()
}
fn canonical(k: &str) -> String {
    static NAMES: LazyLock<Vec<String>> = LazyLock::new(|| {
        fn add(items: &[Value], out: &mut Vec<String>) {
            for item in items {
                out.push(item["name"].as_str().unwrap().into());
                if let Some(a) = item["subAttributes"].as_array() {
                    add(a, out)
                }
            }
        }
        let mut names = vec![
            "schemas",
            "id",
            "meta",
            "externalId",
            ENTERPRISE,
            "Operations",
            "op",
            "path",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        for kind in ["User", "Group", "Enterprise"] {
            add(attrs(kind), &mut names)
        }
        names
    });
    NAMES
        .iter()
        .find(|n| n.eq_ignore_ascii_case(k))
        .cloned()
        .unwrap_or_else(|| k.into())
}
fn canonicalize(v: &mut Value) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (k, mut value) in std::mem::take(m) {
                canonicalize(&mut value)?;
                if m.insert(canonical(&k), value).is_some() {
                    return Err(syntax());
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                canonicalize(x)?
            }
        }
        _ => {}
    }
    Ok(())
}
fn boolean(v: &mut Value) -> Result<()> {
    match v.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("true") => *v = true.into(),
        Some("false") => *v = false.into(),
        _ if !v.is_boolean() => return Err(invalid()),
        _ => {}
    }
    Ok(())
}
fn scalar(v: &mut Value, max: usize) -> Result<()> {
    if let Some(a) = v.as_array_mut()
        && a.len() == 1
    {
        *v = a.pop().unwrap()
    }
    let s = v.as_str().ok_or_else(invalid)?.trim();
    if s.is_empty() || s.chars().count() > max {
        return Err(invalid());
    }
    *v = s.into();
    Ok(())
}
fn check(v: &mut Value, fields: &[Value], top: bool) -> Result<()> {
    let object = v.as_object_mut().ok_or_else(invalid)?;
    object.retain(|k, v| {
        (!v.is_null() || k == "active")
            && ((top && matches!(k.as_str(), "externalId" | "schemas" | ENTERPRISE))
                || fields
                    .iter()
                    .any(|a| a["name"] == *k && a["mutability"] != "readOnly"))
    });
    for field in fields {
        let k = text(field, "name")?;
        let Some(val) = object.get_mut(k) else {
            if field["required"] == true {
                return Err(invalid());
            }
            continue;
        };
        match field["type"].as_str() {
            Some("boolean") => {
                if k == "active"
                    && let Some([only]) = val.as_array().map(Vec::as_slice)
                {
                    *val = only.clone();
                }
                boolean(val)?
            }
            Some("complex") => {
                let children = field["subAttributes"].as_array().ok_or_else(invalid)?;
                if field["multiValued"] == true {
                    let a = val.as_array_mut().ok_or_else(invalid)?;
                    if a.len()
                        > match k {
                            "emails" => 20,
                            "members" => MAX_GROUP_MEMBERS,
                            _ => 10,
                        }
                    {
                        return Err(invalid());
                    }
                    let mut types = HashSet::new();
                    let mut primary = false;
                    let mut emails = HashSet::new();
                    for entry in a {
                        check(entry, children, false)?;
                        if entry["primary"] == true && std::mem::replace(&mut primary, true) {
                            return Err(invalid());
                        }
                        if let Some(t) = entry["type"].as_str() {
                            let t = t.to_lowercase();
                            if k == "members" {
                                if t != "user" {
                                    return Err(invalid());
                                }
                            } else if !types.insert(t.clone()) {
                                return Err(invalid());
                            }
                            if k == "emails" {
                                entry["type"] = t.into()
                            }
                        }
                        if k == "emails" {
                            let email = text(entry, "value")?.to_lowercase();
                            if !valid_email(&email)
                                || !emails.insert((entry["type"].clone(), email.clone()))
                            {
                                return Err(invalid());
                            }
                            entry["value"] = email.into();
                        }
                        if k == "addresses"
                            && entry
                                .as_object()
                                .unwrap()
                                .keys()
                                .all(|k| matches!(k.as_str(), "type" | "primary"))
                        {
                            return Err(invalid());
                        }
                    }
                } else {
                    if k == "manager" && val.is_string() {
                        *val = json!({"value":val});
                    }
                    check(val, children, false)?;
                    if k == "manager" && val.get("value").is_none() && val.get("$ref").is_none() {
                        return Err(invalid());
                    }
                }
            }
            _ => scalar(
                val,
                match k {
                    "userName" => 512,
                    "$ref" => 2048,
                    "displayName" | "formatted" | "title" | "organization" | "department"
                    | "division" | "streetAddress" | "value" => 1024,
                    _ => 256,
                },
            )?,
        }
    }
    Ok(())
}
fn valid_email(s: &str) -> bool {
    s.len() <= 254
        && !s.chars().any(char::is_whitespace)
        && s.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty()
                && !d.contains('@')
                && d.contains('.')
                && !d.ends_with('.')
                && !d.starts_with('.')
        })
}
pub fn primary(v: &Value) -> Result<&str> {
    text(
        v["emails"]
            .as_array()
            .and_then(|a| a.iter().find(|e| e["primary"] == true))
            .ok_or_else(invalid)?,
        "value",
    )
}
pub fn normalize(kind: &str, mut v: Value) -> Result<Value> {
    canonicalize(&mut v)?;
    let core = if kind == "User" { USER } else { GROUP };
    let schemas = v["schemas"].as_array().ok_or_else(syntax)?;
    if !schemas.contains(&json!(core))
        || !v[ENTERPRISE].is_null() && !schemas.contains(&json!(ENTERPRISE))
        || !(schemas.len() == 1
            || kind == "User" && schemas.len() == 2 && schemas.contains(&json!(ENTERPRISE)))
    {
        return Err(invalid());
    }
    check(&mut v, attrs(kind), true)?;
    if let Some(ext) = v.get_mut("externalId") {
        scalar(ext, 1024)?
    }
    if kind == "Group" {
        if v.get(ENTERPRISE).is_some() {
            return Err(invalid());
        }
        if v.get("members").is_none() {
            v["members"] = json!([])
        }
        let mut seen = HashSet::new();
        if let Some(m) = v["members"].as_array_mut() {
            m.retain(|e| seen.insert(e["value"].clone()));
            for item in m {
                *item = json!({"value":item["value"]})
            }
        }
        return Ok(v);
    }
    if let Some(ext) = v.get_mut(ENTERPRISE) {
        check(ext, attrs("Enterprise"), false)?;
        v["schemas"] = json!([USER, ENTERPRISE])
    }
    if v.get("active").is_none() {
        v["active"] = true.into()
    }
    if v["emails"].as_array().is_none_or(Vec::is_empty) {
        let username = text(&v, "userName")?.to_lowercase();
        if !valid_email(&username) {
            return Err(invalid());
        }
        v["emails"] = json!([{"value":username}])
    }
    let emails = v["emails"].as_array_mut().ok_or_else(invalid)?;
    let i = emails
        .iter()
        .position(|e| e["primary"] == true)
        .or_else(|| emails.iter().position(|e| e["type"] == "work"))
        .unwrap_or(0);
    for (j, e) in emails.iter_mut().enumerate() {
        e["primary"] = (i == j).into()
    }
    let full = ["givenName", "familyName"]
        .iter()
        .filter_map(|k| v["name"][k].as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let formatted = v["name"]["formatted"]
        .as_str()
        .or(v["displayName"].as_str())
        .unwrap_or(if full.is_empty() { primary(&v)? } else { &full })
        .to_owned();
    v["name"]["formatted"] = formatted.clone().into();
    if v["displayName"].is_null() {
        v["displayName"] = formatted.into()
    }
    if v.to_string().len() > 65535 {
        return Err(invalid());
    }
    Ok(v)
}
fn set(obj: &mut Value, key: &str, value: &Value, op: &str) -> Result<()> {
    if obj.is_null() {
        *obj = json!({})
    }
    let m = obj.as_object_mut().ok_or_else(path_error)?;
    if op == "remove" || value.is_null() {
        m.remove(key);
    } else if op == "add" && value.is_array() {
        m.entry(key)
            .or_insert(json!([]))
            .as_array_mut()
            .ok_or_else(invalid)?
            .extend(value.as_array().unwrap().clone())
    } else if (op == "add" || key == "name") && value.is_object() {
        m.entry(key)
            .or_insert(json!({}))
            .as_object_mut()
            .ok_or_else(invalid)?
            .extend(value.as_object().unwrap().clone())
    } else {
        m.insert(key.into(), value.clone());
    }
    Ok(())
}
fn apply(
    kind: &str,
    resource: &mut Value,
    raw: &str,
    supplied: Option<&Value>,
    op: &str,
) -> Result<()> {
    let value = supplied.unwrap_or(&Value::Null);
    static PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^([a-z]+)\s*(?:\[\s*(type|value|primary)\s+eq\s+("(?:[^"\\]|\\.)*"|true|false)\s*\])?(?:\s*\.\s*([a-z$]+))?$"#).unwrap()
    });
    let raw = query::unqualify(kind, raw.trim());
    if !resource.is_object() {
        return Err(invalid());
    }
    let enterprise = kind == "User"
        && raw
            .get(..ENTERPRISE.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(ENTERPRISE));
    let (root, path, fields) = if enterprise {
        if raw.len() == ENTERPRISE.len() {
            return set(resource, ENTERPRISE, value, op);
        }
        let path = raw[ENTERPRISE.len()..]
            .strip_prefix([':', '.'])
            .ok_or_else(path_error)?;
        (&mut resource[ENTERPRISE], path, attrs("Enterprise"))
    } else {
        (resource, raw, attrs(kind))
    };
    let cap = PATH.captures(path).ok_or_else(path_error)?;
    if !root.is_object() && !root.is_null() {
        return Err(invalid());
    }
    let k = canonical(&cap[1]);
    let key = k.as_str();
    if matches!(key, "id" | "schemas" | "meta") {
        return Err(fail(400, "mutability", "Read-only attribute"));
    }
    let field = fields.iter().find(|f| f["name"] == key);
    if field.is_none() && key != "externalId" {
        return Err(path_error());
    }
    if (op == "remove" || value.is_null())
        && (key == "userName" || key == "active" && op != "remove")
    {
        return Err(invalid());
    }
    let sub = cap.get(4).map(|v| canonical(v.as_str()));
    if let Some(s) = &sub
        && !field
            .and_then(|f| f["subAttributes"].as_array())
            .is_some_and(|a| a.iter().any(|f| f["name"] == *s))
    {
        return Err(path_error());
    }
    if cap.get(2).is_none() && sub.is_none() {
        if key == "emails" && (op == "remove" || value.is_null()) {
            return Err(invalid());
        }
        if key == "members"
            && op == "remove"
            && let Some(raw) = supplied
        {
            let remove = raw.as_array().ok_or_else(invalid)?;
            for member in remove {
                text(member, "value")?;
            }
            if let Some(items) = root[key].as_array_mut() {
                items.retain(|e| !remove.iter().any(|r| r["value"] == e["value"]))
            }
            return Ok(());
        }
        return set(root, key, value, op);
    }
    if field.is_none_or(|f| f["multiValued"] != true) {
        if cap.get(2).is_some() {
            return Err(path_error());
        }
        return set(
            &mut root[key],
            sub.as_deref().ok_or_else(path_error)?,
            value,
            op,
        );
    }
    let filter = cap.get(2).map(|s| canonical(s.as_str()));
    let mut expected: Value = if filter.is_some() {
        serde_json::from_str(&cap[3]).map_err(|_| path_error())?
    } else {
        Value::Null
    };
    if filter.as_deref() == Some("primary") {
        boolean(&mut expected)?;
    }
    if key == "members" && (filter.as_deref() != Some("value") || op != "remove" || sub.is_some()) {
        return Err(path_error());
    }
    if root[key].is_null() {
        root[key] = json!([])
    }
    let a = root[key].as_array_mut().ok_or_else(invalid)?;
    if !a.iter().all(Value::is_object) {
        return Err(invalid());
    }
    let mut indices = a
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            filter.as_ref().is_none_or(|k| {
                if k == "type" {
                    e[k].as_str()
                        .zip(expected.as_str())
                        .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
                } else {
                    e[k] == expected
                }
            })
        })
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    if indices.is_empty() && op != "remove" {
        if filter.as_deref() != Some("type")
            && !(filter.as_deref() == Some("primary") && expected == true)
        {
            return Err(fail(400, "noTarget", "No matching entry"));
        }
        indices.push(a.len());
        a.push(if filter.as_deref() == Some("primary") {
            json!({"primary":true})
        } else {
            json!({"type":expected})
        })
    }
    for i in indices.into_iter().rev() {
        if let Some(sub) = &sub {
            if sub == "primary"
                && (value == true
                    || value
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("true")))
            {
                for e in a.iter_mut() {
                    e["primary"] = false.into()
                }
            }
            set(&mut a[i], sub, value, op)?
        } else if op == "remove" || value.is_null() {
            a.remove(i);
        } else {
            let v = value.as_array().and_then(|a| a.first()).unwrap_or(value);
            if let Some(m) = v.as_object() {
                a[i].as_object_mut().ok_or_else(invalid)?.extend(m.clone())
            } else {
                a[i]["value"] = v.clone()
            }
        }
    }
    if key == "emails" && a.is_empty() {
        return Err(invalid());
    }
    Ok(())
}
pub fn patch(kind: &str, current: &Value, mut body: Value) -> Result<Value> {
    canonicalize(&mut body)?;
    if body["schemas"] != json!([PATCH]) {
        return Err(syntax());
    }
    let operations = body["Operations"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 1000)
        .ok_or_else(syntax)?;
    let mut out = current.clone();
    for action in operations {
        let op = text(action, "op")?.to_ascii_lowercase();
        if !matches!(op.as_str(), "add" | "replace" | "remove")
            || op != "remove" && action.get("value").is_none()
        {
            return Err(syntax());
        }
        let v = &action["value"];
        if let Some(path) = action.get("path") {
            apply(
                kind,
                &mut out,
                path.as_str().ok_or_else(path_error)?,
                action.get("value"),
                &op,
            )?
        } else {
            if op == "remove" {
                return Err(fail(400, "noTarget", "Path required"));
            }
            for (k, v) in v.as_object().ok_or_else(invalid)? {
                apply(kind, &mut out, k, Some(v), &op)?
            }
        }
    }
    if kind == "User" {
        if let Some(ext) = out.get_mut(ENTERPRISE).and_then(Value::as_object_mut)
            && ext
                .get("manager")
                .is_some_and(|m| m == "" || m.as_object().is_some_and(|v| v.is_empty()))
        {
            ext.remove("manager");
        }
        if out[ENTERPRISE].as_object().is_some_and(|m| m.is_empty()) {
            out.as_object_mut().ok_or_else(invalid)?.remove(ENTERPRISE);
        }
        out["schemas"] = if out[ENTERPRISE].is_null() {
            json!([USER])
        } else {
            json!([USER, ENTERPRISE])
        };
    }
    normalize(kind, out)
}
