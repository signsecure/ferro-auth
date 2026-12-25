//! Declarative validation of request parameters.
//!
//! Issues carry the same codes, paths, and messages as those of upstream's zod
//! schemas, since [`oauth_endpoint`](crate::oauth_endpoint) derives the OAuth
//! error from them.

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Number, Value};

/// A step to the invalid value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSegment {
    /// A member of an object.
    Key(String),
    /// An item of a list.
    Index(usize),
}

/// What is wrong with a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueCode {
    /// The value has the wrong type or is missing.
    InvalidType {
        /// The expected type.
        expected: String,
    },
    /// The value is not one of the allowed ones.
    InvalidValue {
        /// The allowed values.
        values: Vec<String>,
    },
    /// The value is shorter than allowed.
    TooSmall,
    /// The value does not have the required format.
    InvalidFormat,
    /// No member of a union accepts the value.
    InvalidUnion,
    /// A custom check failed.
    Custom,
}

/// A problem with a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// The kind of problem.
    pub code: IssueCode,
    /// The description.
    pub message: String,
    /// Where the value is.
    pub path: Vec<PathSegment>,
}

impl Issue {
    fn new(code: IssueCode, message: impl Into<String>, path: &[PathSegment]) -> Self {
        Self {
            code,
            message: message.into(),
            path: path.to_vec(),
        }
    }

    /// Whether a required value is absent.
    pub fn is_missing_value(&self) -> bool {
        matches!(self.code, IssueCode::InvalidType { .. })
            && self.message.ends_with("received undefined")
    }

    /// The path in dot notation, such as `resource[0].name`.
    pub fn dot_path(&self) -> String {
        let mut path = String::new();
        for segment in &self.path {
            match segment {
                PathSegment::Index(index) => path.push_str(&format!("[{index}]")),
                PathSegment::Key(key) => {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(key);
                }
            }
        }
        path
    }
}

/// A failed check. A fatal one makes the value unusable, so that no union
/// member that reports it can win.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFailure {
    /// The message.
    pub message: String,
    /// Whether validation of the value ends here.
    pub fatal: bool,
    /// Whether this is a format check.
    pub format: bool,
}

impl From<&str> for CheckFailure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl From<String> for CheckFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            fatal: false,
            format: false,
        }
    }
}

type Check = Arc<dyn Fn(&mut Value) -> Vec<CheckFailure> + Send + Sync>;

#[derive(Clone)]
enum Kind {
    Any,
    String,
    Number {
        integer: bool,
    },
    Boolean,
    Record(Option<Box<Schema>>),
    Array(Box<Schema>),
    Object {
        fields: Vec<(&'static str, Schema)>,
        loose: bool,
        catchall: Option<Box<Schema>>,
    },
    Enum(&'static [&'static str]),
    Union(Vec<Schema>),
    Never(&'static str),
}

/// The shape of a value.
#[derive(Clone)]
pub struct Schema {
    kind: Kind,
    optional: bool,
    nullable: bool,
    trim: bool,
    min: Option<usize>,
    checks: Vec<Check>,
    default: Option<Value>,
    one_of: Option<&'static [&'static str]>,
}

impl fmt::Debug for Schema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Schema")
    }
}

const fn with_kind(kind: Kind) -> Schema {
    Schema {
        kind,
        optional: false,
        nullable: false,
        trim: false,
        min: None,
        checks: Vec::new(),
        default: None,
        one_of: None,
    }
}

/// Any value.
pub fn any() -> Schema {
    with_kind(Kind::Any)
}
/// Text.
pub fn string() -> Schema {
    with_kind(Kind::String)
}
/// A number.
pub fn number() -> Schema {
    with_kind(Kind::Number { integer: false })
}
/// A whole number.
pub fn integer() -> Schema {
    with_kind(Kind::Number { integer: true })
}
/// `true` or `false`.
pub fn boolean() -> Schema {
    with_kind(Kind::Boolean)
}
/// An object with any members.
pub fn record() -> Schema {
    with_kind(Kind::Record(None))
}
/// An object whose members share a shape.
pub fn record_of(member: Schema) -> Schema {
    with_kind(Kind::Record(Some(Box::new(member))))
}
/// A list.
pub fn array(item: Schema) -> Schema {
    with_kind(Kind::Array(Box::new(item)))
}
/// An object with these members, which drops unknown ones.
pub fn object(fields: Vec<(&'static str, Schema)>) -> Schema {
    with_kind(Kind::Object {
        fields,
        loose: false,
        catchall: None,
    })
}
/// Text limited to these values.
pub fn one_of(values: &'static [&'static str]) -> Schema {
    with_kind(Kind::Enum(values))
}
/// Text limited to these values, for which any other type is a type error.
pub fn text_of(values: &'static [&'static str]) -> Schema {
    let mut schema = string();
    schema.one_of = Some(values);
    schema
}
/// A value one of these shapes accepts.
pub fn union(members: Vec<Schema>) -> Schema {
    with_kind(Kind::Union(members))
}
/// A value that must be absent.
pub fn never(message: &'static str) -> Schema {
    with_kind(Kind::Never(message))
}

impl Schema {
    /// Accepts an absent value.
    #[must_use]
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    /// Accepts `null`.
    #[must_use]
    pub fn nullable(mut self) -> Self {
        self.nullable = true;
        self
    }

    /// Uses a value when none is present.
    #[must_use]
    pub fn default_value(mut self, value: impl Into<Value>) -> Self {
        self.default = Some(value.into());
        self
    }

    /// Requires a minimum length, or a minimum value for numbers.
    #[must_use]
    pub fn min(mut self, min: usize) -> Self {
        self.min = Some(min);
        self
    }

    /// Removes surrounding whitespace.
    #[must_use]
    pub fn trim(mut self) -> Self {
        self.trim = true;
        self
    }

    /// Keeps unknown members.
    #[must_use]
    pub fn loose(mut self) -> Self {
        if let Kind::Object { loose, .. } = &mut self.kind {
            *loose = true;
        }
        self
    }

    /// Requires unknown members to have a shape, and keeps them.
    #[must_use]
    pub fn catchall(mut self, schema: Schema) -> Self {
        if let Kind::Object { catchall, .. } = &mut self.kind {
            *catchall = Some(Box::new(schema));
        }
        self
    }

    /// Adds a member, or replaces it.
    #[must_use]
    pub fn field(mut self, name: &'static str, schema: Schema) -> Self {
        if let Kind::Object { fields, .. } = &mut self.kind {
            fields.retain(|(key, _)| *key != name);
            fields.push((name, schema));
        }
        self
    }

    /// Removes a member.
    #[must_use]
    pub fn omit(mut self, name: &str) -> Self {
        if let Kind::Object { fields, .. } = &mut self.kind {
            fields.retain(|(key, _)| *key != name);
        }
        self
    }

    /// Adds a check, which may also replace the value.
    #[must_use]
    pub fn check(
        mut self,
        check: impl Fn(&mut Value) -> Vec<CheckFailure> + Send + Sync + 'static,
    ) -> Self {
        self.checks.push(Arc::new(check));
        self
    }

    /// Requires text to satisfy a predicate.
    #[must_use]
    pub fn refine(
        self,
        predicate: impl Fn(&Value) -> bool + Send + Sync + 'static,
        message: &'static str,
    ) -> Self {
        self.check(move |value| {
            if predicate(value) {
                vec![]
            } else {
                vec![message.into()]
            }
        })
    }

    /// Validates a value and returns it with defaults and transformations
    /// applied.
    ///
    /// # Errors
    ///
    /// Returns every issue found, in the order of the declared members.
    pub fn parse(&self, value: Option<&Value>) -> Result<Option<Value>, Vec<Issue>> {
        let mut issues = Vec::new();
        let parsed = self.run(value.cloned(), &mut Vec::new(), &mut issues).0;
        if issues.is_empty() {
            Ok(parsed)
        } else {
            Err(issues)
        }
    }

    /// Validates an object.
    ///
    /// # Errors
    ///
    /// Returns every issue found.
    pub fn parse_object(&self, value: Option<&Value>) -> Result<Map<String, Value>, Vec<Issue>> {
        Ok(match self.parse(value)? {
            Some(Value::Object(object)) => object,
            _ => Map::new(),
        })
    }

    /// Whether the value is valid.
    pub fn accepts(&self, value: &Value) -> bool {
        self.parse(Some(value)).is_ok()
    }

    /// Returns the value and whether it is unusable.
    fn run(
        &self,
        value: Option<Value>,
        path: &mut Vec<PathSegment>,
        issues: &mut Vec<Issue>,
    ) -> (Option<Value>, bool) {
        let value = match value.or_else(|| self.default.clone()) {
            None if self.optional => return (None, false),
            Some(Value::Null) if self.nullable => return (Some(Value::Null), false),
            value => value,
        };
        let before = issues.len();
        let (value, aborted) = self.run_kind(value, path, issues);
        // Checks run on values of the right type only.
        let Some(mut value) = value.filter(|_| !aborted) else {
            return (None, issues.len() > before);
        };
        if let Some(values) = self.one_of {
            let (_, invalid) = one_of(values).run_kind(Some(value.clone()), path, issues);
            if invalid {
                return (None, true);
            }
        }
        self.check_size(&value, path, issues);
        for check in &self.checks {
            for failure in check(&mut value) {
                let code = if failure.format {
                    IssueCode::InvalidFormat
                } else {
                    IssueCode::Custom
                };
                issues.push(Issue::new(code, failure.message, path));
                if failure.fatal {
                    return (None, true);
                }
            }
        }
        (Some(value), false)
    }

    fn check_size(&self, value: &Value, path: &[PathSegment], issues: &mut Vec<Issue>) {
        let Some(min) = self.min else { return };
        let message = match value {
            Value::String(text) if text.encode_utf16().count() < min => {
                format!("Too small: expected string to have >={min} characters")
            }
            Value::Array(items) if items.len() < min => {
                format!("Too small: expected array to have >={min} items")
            }
            Value::Number(number) if number.as_f64().is_some_and(|n| n < min as f64) => {
                format!("Too small: expected number to be >={min}")
            }
            _ => return,
        };
        issues.push(Issue::new(IssueCode::TooSmall, message, path));
    }

    fn run_kind(
        &self,
        value: Option<Value>,
        path: &mut Vec<PathSegment>,
        issues: &mut Vec<Issue>,
    ) -> (Option<Value>, bool) {
        let mut wrong_type = |expected: &str, value: Option<&Value>, path: &[PathSegment]| {
            let received = type_name(value);
            let message = format!("Invalid input: expected {expected}, received {received}");
            let code = IssueCode::InvalidType {
                expected: expected.to_owned(),
            };
            issues.push(Issue::new(code, message, path));
            (None, true)
        };
        match (&self.kind, value) {
            (Kind::Any, value) => (Some(value.unwrap_or(Value::Null)), false),
            (Kind::Never(message), _) => {
                let code = IssueCode::InvalidType {
                    expected: "never".into(),
                };
                issues.push(Issue::new(code, *message, path));
                (None, true)
            }
            (Kind::String, Some(Value::String(text))) => {
                let text = if self.trim {
                    text.trim().to_owned()
                } else {
                    text
                };
                (Some(Value::String(text)), false)
            }
            (Kind::String, value) => wrong_type("string", value.as_ref(), path),
            (Kind::Number { integer }, Some(Value::Number(number))) => {
                if *integer && !is_integer(&number) {
                    return wrong_type("int", Some(&Value::Number(number)), path);
                }
                (Some(Value::Number(number)), false)
            }
            (Kind::Number { .. }, value) => wrong_type("number", value.as_ref(), path),
            (Kind::Boolean, Some(Value::Bool(value))) => (Some(Value::Bool(value)), false),
            (Kind::Boolean, value) => wrong_type("boolean", value.as_ref(), path),
            (Kind::Enum(values), value) => {
                if let Some(Value::String(text)) = &value
                    && values.contains(&text.as_str())
                {
                    return (value, false);
                }
                let options: Vec<_> = values.iter().map(|v| format!("\"{v}\"")).collect();
                let message = match options.as_slice() {
                    [only] => format!("Invalid input: expected {only}"),
                    options => {
                        format!("Invalid option: expected one of {}", options.join("|"))
                    }
                };
                let code = IssueCode::InvalidValue {
                    values: values.iter().map(|v| (*v).to_owned()).collect(),
                };
                issues.push(Issue::new(code, message, path));
                (None, true)
            }
            (Kind::Record(member), Some(Value::Object(mut object))) => {
                let mut aborted = false;
                if let Some(member) = member {
                    for (key, slot) in &mut object {
                        path.push(PathSegment::Key(key.clone()));
                        let (value, bad) = member.run(Some(slot.take()), path, issues);
                        path.pop();
                        aborted |= bad;
                        *slot = value.unwrap_or_default();
                    }
                }
                (Some(Value::Object(object)), aborted)
            }
            (Kind::Record(_), value) => wrong_type("record", value.as_ref(), path),
            (Kind::Array(item), Some(Value::Array(items))) => {
                let mut aborted = false;
                let mut parsed = Vec::with_capacity(items.len());
                for (index, value) in items.into_iter().enumerate() {
                    path.push(PathSegment::Index(index));
                    let (value, bad) = item.run(Some(value), path, issues);
                    path.pop();
                    aborted |= bad;
                    parsed.push(value.unwrap_or_default());
                }
                (Some(Value::Array(parsed)), aborted)
            }
            (Kind::Array(_), value) => wrong_type("array", value.as_ref(), path),
            (
                Kind::Object {
                    fields,
                    loose,
                    catchall,
                },
                Some(Value::Object(mut object)),
            ) => {
                let mut parsed = Map::new();
                let mut aborted = false;
                for (name, schema) in fields {
                    path.push(PathSegment::Key((*name).to_owned()));
                    let (value, bad) = schema.run(object.remove(*name), path, issues);
                    path.pop();
                    aborted |= bad;
                    if let Some(value) = value {
                        parsed.insert((*name).to_owned(), value);
                    }
                }
                for (key, value) in object {
                    match catchall {
                        Some(schema) => {
                            path.push(PathSegment::Key(key.clone()));
                            let (value, bad) = schema.run(Some(value), path, issues);
                            path.pop();
                            aborted |= bad;
                            parsed.insert(key, value.unwrap_or_default());
                        }
                        None if *loose => {
                            parsed.insert(key, value);
                        }
                        None => {}
                    }
                }
                (Some(Value::Object(parsed)), aborted)
            }
            (Kind::Object { .. }, value) => wrong_type("object", value.as_ref(), path),
            (Kind::Union(members), value) => {
                let mut usable: Vec<Vec<Issue>> = Vec::new();
                for member in members {
                    let mut own = Vec::new();
                    let (parsed, aborted) = member.run(value.clone(), path, &mut own);
                    if own.is_empty() {
                        return (parsed, false);
                    }
                    if !aborted {
                        usable.push(own);
                    }
                }
                if usable.len() == 1 {
                    issues.extend(usable.remove(0));
                    return (None, true);
                }
                issues.push(Issue::new(IssueCode::InvalidUnion, "Invalid input", path));
                (None, true)
            }
        }
    }
}

fn is_integer(number: &Number) -> bool {
    number.as_f64().is_some_and(|number| number.fract() == 0.0)
}

fn type_name(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}
