use super::*;
use regex::Regex;
fn bad_filter() -> Error {
    fail(
        400,
        "invalidFilter",
        "Expected a supported attribute and a quoted equality value",
    )
}
pub(super) fn unqualify<'a>(kind: &str, path: &'a str) -> &'a str {
    let prefix = if kind == "User" { USER } else { GROUP };
    if path
        .get(..prefix.len())
        .is_some_and(|v| v.eq_ignore_ascii_case(prefix))
        && let Some(tail) = path[prefix.len()..].strip_prefix(':')
    {
        return tail;
    }
    path
}
/// Consume one equality at a time. Conjunctions inside quoted JSON are data.
pub fn filters(kind: &str, raw: &str) -> Result<Vec<(String, String)>> {
    static EQ: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^([a-z0-9:._-]+(?:\[\s*type\s+eq\s+"work"\s*\]\.value)?)\s+eq\s+("(?:[^"\\]|\\.)*")(?:(?:\s+and\s+)|$)"#).unwrap()
    });
    let mut input = raw.trim();
    let mut result = vec![];
    while !input.is_empty() {
        if result.len() == 10 {
            return Err(bad_filter());
        }
        let caps = EQ.captures(input).ok_or_else(bad_filter)?;
        let k = unqualify(kind, &caps[1]).to_ascii_lowercase();
        let key = match k.as_str() {
            "id" => "id",
            "externalid" => "externalId",
            "username" if kind == "User" => "userName",
            "displayname" if kind == "Group" => "displayName",
            "emails.value" if kind == "User" => "emails.value",
            _ if kind == "User" && k.starts_with("emails[") => "emails.work.value",
            _ => return Err(bad_filter()),
        };
        let v: String = serde_json::from_str(&caps[2]).map_err(|_| bad_filter())?;
        result.push((key.into(), v));
        input = &input[caps[0].len()..]
    }
    Ok(result)
}
pub(super) fn pagination(ctx: &Ctx) -> Result<(u64, u64)> {
    let integer = |key: &str, default: i64| -> Result<i64> {
        let Some(v) = ctx.query.get(key) else {
            return Ok(default);
        };
        v.as_i64()
            .or_else(|| {
                let s = v.as_str()?.trim();
                if s.starts_with('+') {
                    return None;
                }
                s.parse().ok()
            })
            .filter(|n| n.unsigned_abs() <= 9007199254740991)
            .ok_or_else(invalid)
    };
    Ok((
        integer("startIndex", 1)?.max(1) as u64,
        integer("count", 100)?.clamp(0, 100) as u64,
    ))
}
#[derive(Debug, Clone, Default)]
pub struct Projection {
    include: bool,
    paths: HashSet<String>,
}
impl Projection {
    pub fn parse(kind: &str, include: Option<&Value>, exclude: Option<&Value>) -> Result<Self> {
        let mut out = Self::default();
        for (inc, value) in [(true, include), (false, exclude)] {
            let Some(v) = value else { continue };
            for item in v
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(std::slice::from_ref(v))
            {
                let list = item.as_str().ok_or_else(invalid)?.trim();
                if list.is_empty() {
                    continue;
                }
                if !out.paths.is_empty() && inc != out.include {
                    return Err(invalid());
                }
                out.include = inc;
                for path in list.split(',') {
                    let path = path.trim();
                    if path.is_empty() || path.chars().any(char::is_whitespace) {
                        return Err(invalid());
                    }
                    let p = unqualify(kind, path).to_ascii_lowercase();
                    let p = p
                        .strip_prefix(&format!("{}:", ENTERPRISE.to_ascii_lowercase()))
                        .map(|s| format!("{ENTERPRISE}.{s}").to_ascii_lowercase())
                        .unwrap_or(p);
                    if kind == "User"
                        && matches!(
                            p.split('.').next(),
                            Some(
                                "employeenumber"
                                    | "costcenter"
                                    | "organization"
                                    | "division"
                                    | "department"
                                    | "manager"
                            )
                        )
                    {
                        out.paths
                            .insert(format!("{}.{p}", ENTERPRISE.to_ascii_lowercase()));
                    } else {
                        out.paths.insert(p);
                    }
                }
            }
        }
        Ok(out)
    }
    pub fn apply(&self, mut v: Value) -> Value {
        if !self.paths.is_empty() {
            self.select(&mut v, "")
        }
        v
    }
    fn select(&self, v: &mut Value, parent: &str) {
        if let Some(a) = v.as_array_mut() {
            for item in a {
                self.select(item, parent)
            }
        }
        if let Some(m) = v.as_object_mut() {
            m.retain(|k, child| {
                if parent.is_empty() && matches!(k.as_str(), "id" | "schemas") {
                    return true;
                }
                let path = format!("{parent}{}", k.to_ascii_lowercase());
                if self.paths.contains(&path) {
                    return self.include;
                }
                let prefix = format!("{path}.");
                if self.paths.iter().any(|p| p.starts_with(&prefix)) {
                    self.select(child, &prefix);
                    return !self.include || child.as_object().is_none_or(|m| !m.is_empty());
                }
                !self.include
            })
        }
    }
}
