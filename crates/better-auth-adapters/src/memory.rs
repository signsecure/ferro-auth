use super::*;
use better_auth_core::db::{DriverError, get_auth_tables_with_resolved_indexes};
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

pub type Tables = HashMap<String, Vec<DbRecord>>;
#[derive(Clone, Default)]
pub struct MemoryDb {
    rows: Arc<Mutex<Tables>>,
    serial: Arc<Mutex<HashMap<String, i64>>>,
}

impl MemoryDb {
    pub fn new(rows: Tables) -> Self {
        Self {
            rows: Arc::new(Mutex::new(rows)),
            ..Self::default()
        }
    }
    pub fn snapshot(&self) -> Tables {
        self.rows.lock().unwrap().clone()
    }
    pub fn adapter(
        &self,
        options: impl Into<Arc<BetterAuthOptions>>,
    ) -> Result<Arc<AdapterFactory>> {
        MemoryAdapter::new(self.clone(), options)?.factory()
    }
}

#[derive(Clone)]
pub struct MemoryAdapter {
    db: MemoryDb,
    options: Arc<BetterAuthOptions>,
    names: SchemaNames,
    unique: Arc<HashMap<String, Vec<Vec<String>>>>,
}

impl MemoryAdapter {
    pub fn new(db: MemoryDb, options: impl Into<Arc<BetterAuthOptions>>) -> Result<Self> {
        let options = options.into();
        let schema = get_auth_tables_with_resolved_indexes(&options)?;
        let mut unique = HashMap::new();
        for t in schema.tables.values() {
            let keys = unique
                .entry(t.model_name.clone())
                .or_insert_with(|| vec![vec!["id".into()]]);
            for (k, f) in &t.fields {
                if f.unique == Some(true) {
                    keys.push(vec![f.column_name(k).into()]);
                }
            }
        }
        for (name, idx) in schema.indexes_by_table {
            unique.entry(name).or_default().extend(
                idx.into_iter()
                    .filter(|i| i.unique == Some(true))
                    .map(|i| i.columns),
            );
        }
        Ok(Self {
            db,
            options,
            names: SchemaNames::new(schema.tables, false),
            unique: Arc::new(unique),
        })
    }
    pub fn factory(&self) -> Result<Arc<AdapterFactory>> {
        let mut cfg = AdapterFactoryConfig::new("memory");
        cfg.supports_arrays = true;
        cfg.supports_json = true;
        let outer = self.clone();
        cfg.transaction = Some(Callback(Arc::new(move |mut callback| {
            let outer = outer.clone();
            Box::pin(async move {
                let base = outer.db.snapshot();
                let mut tx = outer.clone();
                tx.db.rows = Arc::new(Mutex::new(base.clone()));
                callback(tx.factory()?).await?;
                outer.commit(base, tx.db.snapshot())
            })
        })));
        Ok(AdapterFactory::new(self.options.clone(), cfg, |_| {
            Arc::new(self.clone())
        })?)
    }
    // Merge only this transaction's delta, preserving other transactions' rows.
    fn commit(&self, mut base: Tables, after: Tables) -> Result<()> {
        let mut db = self.db.rows.lock().unwrap();
        let mut merged = db.clone();
        for (name, rows) in after {
            let old = base.remove(&name).unwrap_or_default();
            if old == rows {
                continue;
            }
            let live = merged.entry(name.clone()).or_default();
            for original in &old {
                let next = rows.iter().find(|r| r.get("id") == original.get("id"));
                if next == Some(original) {
                    continue;
                }
                let Some(i) = live.iter().position(|r| r == original) else {
                    return Err(Error::msg("Concurrent transaction modified this row"));
                };
                if let Some(next) = next {
                    live[i] = next.clone();
                } else {
                    live.remove(i);
                }
            }
            live.extend(
                rows.into_iter()
                    .filter(|r| !old.iter().any(|o| o.get("id") == r.get("id"))),
            );
            self.validate(&name, live)?;
        }
        *db = merged;
        Ok(())
    }
    fn validate(&self, name: &str, rows: &[DbRecord]) -> Result<()> {
        for key in self.unique.get(name).into_iter().flatten() {
            let mut seen = HashSet::new();
            for row in rows {
                let values: Vec<_> = key
                    .iter()
                    .filter_map(|k| row.get(k).filter(|v| !v.is_null()))
                    .collect();
                if values.len() == key.len() && !seen.insert(serde_json::to_string(&values)?) {
                    return Err(Error::other(
                        DriverError::new(format!(
                            "Unique constraint failed on {name}.{}",
                            key.join(",")
                        ))
                        .with_code(2067),
                    ));
                }
            }
        }
        Ok(())
    }
    fn change(
        &self,
        a: CustomUpdateArgs,
        inc: indexmap::IndexMap<String, f64>,
        single: bool,
    ) -> Result<(u64, Option<DbRecord>)> {
        let mut db = self.db.rows.lock().unwrap();
        let table = db.entry(a.target.model.clone()).or_default();
        let mut rows = table.clone();
        let mut count = 0;
        let mut first = None;
        for r in rows.iter_mut().filter(|r| matches_row(r, &a.where_clause)) {
            for (key, delta) in &inc {
                let value = r.get(key).and_then(DbValue::as_f64).unwrap_or_default();
                r.insert(key.clone(), DbValue::number(value + delta));
            }
            r.extend(a.update.clone());
            count += 1;
            if first.is_none() {
                first = Some(r.clone());
            }
            if single {
                break;
            }
        }
        self.validate(&a.target.model, &rows)?;
        *table = rows;
        Ok((count, first))
    }
}

fn compare(a: &DbValue, b: &DbValue) -> Option<Ordering> {
    match (a, b) {
        (DbValue::String(x), DbValue::String(y)) => Some(x.cmp(y)),
        (DbValue::Date(x), DbValue::Date(y)) => Some(x.cmp(y)),
        (DbValue::Bool(x), DbValue::Bool(y)) => Some(x.cmp(y)),
        (DbValue::Integer(x), DbValue::Integer(y)) => Some(x.cmp(y)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}
fn predicate(v: &DbValue, w: &Where) -> bool {
    use Operator::*;
    let fold = |value: &DbValue| match value {
        DbValue::String(x) if w.mode == WhereMode::Insensitive => DbValue::String(x.to_lowercase()),
        _ => value.clone(),
    };
    let a = fold(v);
    let b = fold(&w.value);
    match w.operator {
        Eq => a == b,
        Ne => a != b,
        In | NotIn => b
            .as_array()
            .is_some_and(|xs| xs.iter().any(|x| fold(x) == a) != (w.operator == NotIn)),
        Contains | StartsWith | EndsWith => {
            a.as_str()
                .zip(b.as_str())
                .is_some_and(|(x, y)| match w.operator {
                    Contains => x.contains(y),
                    StartsWith => x.starts_with(y),
                    _ => x.ends_with(y),
                })
        }
        op => compare(&a, &b).is_some_and(|o| match op {
            Lt => o.is_lt(),
            Lte => o.is_le(),
            Gt => o.is_gt(),
            _ => o.is_ge(),
        }),
    }
}
fn matches_row(r: &DbRecord, ws: &[Where]) -> bool {
    let mut any = None;
    for w in ws {
        let yes = predicate(r.get(&w.field).unwrap_or(&DbValue::Null), w);
        if w.connector == Connector::Or {
            any = Some(any.unwrap_or(false) || yes)
        } else if !yes {
            return false;
        }
    }
    any.unwrap_or(true)
}

#[async_trait]
impl CustomAdapter for MemoryAdapter {
    async fn create(&self, mut a: CustomCreateArgs) -> Result<DbRecord> {
        let mut db = self.db.rows.lock().unwrap();
        let rows = db.entry(a.target.model.clone()).or_default();
        if matches!(
            self.options.advanced.database.generate_id,
            Some(GenerateId::Serial)
        ) {
            let mut serial = self.db.serial.lock().unwrap();
            let n = serial.entry(a.target.model.clone()).or_default();
            *n = (*n).max(
                rows.iter()
                    .filter_map(|r| r.get("id")?.as_i64())
                    .max()
                    .unwrap_or_default(),
            ) + 1;
            a.data.insert("id".into(), (*n).into());
        }
        rows.push(a.data.clone());
        if let Err(e) = self.validate(&a.target.model, rows) {
            rows.pop();
            return Err(e);
        }
        Ok(a.data)
    }
    async fn find_one(&self, a: CustomFindOneArgs) -> Result<Option<DbRecord>> {
        Ok(self.find_many(many(a)).await?.pop())
    }
    async fn find_many(&self, a: CustomFindManyArgs) -> Result<Vec<DbRecord>> {
        let db = self.db.rows.lock().unwrap();
        let mut rows: Vec<_> = db
            .get(&a.target.model)
            .into_iter()
            .flatten()
            .filter(|r| matches_row(r, &a.where_clause))
            .cloned()
            .collect();
        if let Some(s) = a.sort_by {
            let key = self.names.get_field_name(&a.target.model_key, &s.field)?;
            rows.sort_by(|x, y| {
                let o = match (x.get(key), y.get(key)) {
                    (Some(x), Some(y)) => {
                        compare(x, y).unwrap_or_else(|| y.is_null().cmp(&x.is_null()))
                    }
                    (x, y) => x.is_some().cmp(&y.is_some()),
                };
                if s.direction == SortDirection::Desc {
                    o.reverse()
                } else {
                    o
                }
            });
        }
        let mut page: Vec<_> = rows
            .into_iter()
            .skip(a.offset.unwrap_or_default() as usize)
            .take(a.limit as usize)
            .collect();
        for row in &mut page {
            for (name, j) in a
                .join
                .as_ref()
                .and_then(Join::resolved)
                .into_iter()
                .flatten()
            {
                let found = db
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter(|other| {
                        row.get(&j.on.from)
                            .is_some_and(|v| !v.is_null() && other.get(&j.on.to) == Some(v))
                    })
                    .take(j.limit.unwrap_or(100) as usize)
                    .cloned()
                    .collect();
                row.insert(name.clone(), joined(found, j.relation));
            }
        }
        if let Some(fields) = a.select.filter(|fields| !fields.is_empty()) {
            let selected = fields
                .iter()
                .map(|k| self.names.get_field_name(&a.target.model_key, k))
                .collect::<Result<HashSet<_>, _>>()?;
            let joins = a.join.as_ref().and_then(Join::resolved);
            for row in &mut page {
                row.retain(|k, _| {
                    selected.contains(k.as_str()) || joins.is_some_and(|j| j.contains_key(k))
                });
            }
        }
        Ok(page)
    }
    async fn count(&self, a: CustomWhereArgs) -> Result<u64> {
        Ok(self
            .db
            .rows
            .lock()
            .unwrap()
            .get(&a.target.model)
            .into_iter()
            .flatten()
            .filter(|r| matches_row(r, &a.where_clause))
            .count() as u64)
    }
    async fn update(&self, a: CustomUpdateArgs) -> Result<Option<DbRecord>> {
        if a.where_clause.is_empty() {
            return Ok(None);
        }
        Ok(self.change(a, Default::default(), false)?.1)
    }
    async fn update_many(&self, a: CustomUpdateArgs) -> Result<u64> {
        Ok(self.change(a, Default::default(), false)?.0)
    }
    async fn delete(&self, a: CustomWhereArgs) -> Result<()> {
        if !a.where_clause.is_empty() {
            self.delete_many(a).await?;
        }
        Ok(())
    }
    async fn delete_many(&self, a: CustomWhereArgs) -> Result<u64> {
        let mut db = self.db.rows.lock().unwrap();
        let table = db.entry(a.target.model).or_default();
        let n = table.len();
        table.retain(|r| !matches_row(r, &a.where_clause));
        Ok((n - table.len()) as u64)
    }
    fn supports_consume_one(&self) -> bool {
        true
    }
    async fn consume_one(&self, a: CustomWhereArgs) -> Result<Option<DbRecord>> {
        let mut db = self.db.rows.lock().unwrap();
        let rows = db.entry(a.target.model).or_default();
        Ok(rows
            .iter()
            .position(|r| matches_row(r, &a.where_clause))
            .map(|i| rows.remove(i)))
    }
    fn supports_increment_one(&self) -> bool {
        true
    }
    async fn increment_one(&self, a: CustomIncrementArgs) -> Result<Option<DbRecord>> {
        Ok(self
            .change(
                CustomUpdateArgs {
                    target: a.target,
                    where_clause: a.where_clause,
                    update: a.set.unwrap_or_default(),
                },
                a.increment,
                true,
            )?
            .1)
    }
}
