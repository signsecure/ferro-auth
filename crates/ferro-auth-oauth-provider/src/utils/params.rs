//! Ordered URL query parameters with the semantics of `URLSearchParams`.

use std::fmt;

use indexmap::IndexMap;
use serde_json::Value;

/// Query parameters that keep their order and may repeat a name.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SearchParams(Vec<(String, String)>);

impl SearchParams {
    /// Parses a query string, with or without a leading `?`.
    pub fn parse(query: &str) -> Self {
        let query = query.strip_prefix('?').unwrap_or(query);
        Self(
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect(),
        )
    }

    /// The first value of a parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.iter().find(|(key, _)| *key == name).map(|(_, v)| v)
    }

    /// Every value of a parameter.
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.iter()
            .filter(|(key, _)| *key == name)
            .map(|(_, v)| v)
            .collect()
    }

    /// Whether the parameter is present.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Adds a value.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }

    /// Replaces every value of a parameter, in the place of the first one.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let (name, value) = (name.into(), value.into());
        let mut value = Some(value);
        self.0.retain_mut(|(key, current)| {
            if *key != name {
                return true;
            }
            match value.take() {
                Some(value) => {
                    *current = value;
                    true
                }
                None => false,
            }
        });
        if let Some(value) = value {
            self.0.push((name, value));
        }
    }

    /// Removes every value of a parameter.
    pub fn delete(&mut self, name: &str) {
        self.0.retain(|(key, _)| key != name);
    }

    /// The parameters in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// The parameters ordered by name and value.
    pub fn sorted(&self) -> Self {
        let mut entries = self.0.clone();
        // JavaScript compares UTF-16 code units.
        entries.sort_by(|a, b| {
            let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
            (units(&a.0), units(&a.1)).cmp(&(units(&b.0), units(&b.1)))
        });
        Self(entries)
    }

    /// The parameters as an endpoint receives them, where a repeated name
    /// becomes a list.
    pub fn to_query(&self) -> IndexMap<String, Value> {
        let mut query: IndexMap<String, Value> = IndexMap::new();
        for (key, _) in self.iter() {
            if query.contains_key(key) {
                continue;
            }
            let values = self.get_all(key);
            let value = match values.as_slice() {
                [value] => Value::from(*value),
                values => Value::from(values.to_vec()),
            };
            query.insert(key.to_owned(), value);
        }
        query
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for SearchParams {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        Self(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect(),
        )
    }
}

impl fmt::Display for SearchParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs(self.iter());
        f.write_str(&serializer.finish())
    }
}

impl fmt::Debug for SearchParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|(key, _)| key))
            .finish()
    }
}
