use super::*;
use better_auth_core::db::schema_diff::{diff_schema, get_expected_schema};
use better_auth_core::db::{DriverError, SchemaMismatchError, SchemaSource, format_date};
use rusqlite::{Connection, params_from_iter, types::Value};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex as Gate, OwnedMutexGuard};

tokio::task_local! {
    static HELD_GATES: Vec<Arc<Gate<()>>>;
}

async fn acquire(gate: &Arc<Gate<()>>) -> Result<OwnedMutexGuard<()>> {
    if HELD_GATES
        .try_with(|held| held.iter().any(|g| Arc::ptr_eq(g, gate)))
        .unwrap_or(false)
    {
        return Err(Error::msg(
            "SQLite transaction re-entry: use the transaction adapter instead of its parent",
        ));
    }
    Ok(gate.clone().lock_owned().await)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    if tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    tokio::task::spawn_blocking(f).await.map_err(Error::other)?
}

fn connection(
    db: &Mutex<Connection>,
    nested: bool,
) -> Result<std::sync::MutexGuard<'_, Connection>> {
    let conn = db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !nested && !conn.is_autocommit() {
        conn.execute_batch("ROLLBACK").map_err(sql_error)?;
    }
    Ok(conn)
}

pub(crate) fn sql_error(e: rusqlite::Error) -> Error {
    let mut d = DriverError::new(e.to_string());
    if let Some(code) = e.sqlite_error() {
        d.code = Some("ERR_SQLITE_ERROR".into());
        d.errcode = Some(code.extended_code.into());
    }
    Error::other(d.with_cause(e))
}
pub(crate) fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}
fn param(v: &DbValue) -> Value {
    match v {
        DbValue::Null => Value::Null,
        DbValue::Date(d) => Value::Text(format_date(d)),
        DbValue::String(s) => Value::Text(s.clone()),
        DbValue::Integer(n) => Value::Integer(*n),
        DbValue::Float(n) => Value::Real(*n),
        DbValue::Bool(b) => Value::Integer((*b).into()),
        _ => Value::Text(serde_json::to_string(v).expect("serializable db value")),
    }
}
fn predicate(w: &Where, args: &mut Vec<Value>) -> Result<String> {
    use Operator::*;
    let mut col = quote(&w.field);
    let insensitive = w.mode == WhereMode::Insensitive;
    if insensitive {
        col = format!("lower({col})")
    }
    let bind = |args: &mut Vec<Value>, v: &DbValue| {
        args.push(param(v));
        if insensitive { "lower(?)" } else { "?" }
    };
    let op = match w.operator {
        Eq if w.value.is_null() => return Ok(format!("{col} IS NULL")),
        Ne if w.value.is_null() => return Ok(format!("{col} IS NOT NULL")),
        Eq => "=",
        Ne => "<>",
        Lt => "<",
        Lte => "<=",
        Gt => ">",
        Gte => ">=",
        In | NotIn => {
            let list = w
                .value
                .as_array()
                .ok_or_else(|| Error::msg("Expected an array"))?;
            let neg = w.operator == NotIn;
            if list.is_empty() {
                return Ok(if neg { "1" } else { "0" }.into());
            }
            let placeholders = list
                .iter()
                .filter(|v| !v.is_null())
                .map(|v| bind(args, v))
                .collect::<Vec<_>>();
            let mut parts = vec![];
            if !placeholders.is_empty() {
                parts.push(format!(
                    "{col} {}IN ({})",
                    if neg { "NOT " } else { "" },
                    placeholders.join(",")
                ))
            }
            if placeholders.len() != list.len() {
                parts.push(format!("{col} IS {}NULL", if neg { "NOT " } else { "" }))
            }
            return Ok(format!(
                "({})",
                parts.join(if neg { " AND " } else { " OR " })
            ));
        }
        Contains | StartsWith | EndsWith => {
            let Some(s) = w.value.as_str() else {
                return Ok("0".into());
            };
            let mut pattern = s
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            if w.operator != StartsWith {
                pattern.insert(0, '%')
            }
            if w.operator != EndsWith {
                pattern.push('%')
            }
            return Ok(format!(
                "{col} LIKE {} ESCAPE '\\'",
                bind(args, &pattern.into())
            ));
        }
    };
    Ok(format!("{col} {op} {}", bind(args, &w.value)))
}
fn filter(ws: &[Where], args: &mut Vec<Value>) -> Result<String> {
    let mut parts = vec![];
    for (connector, sep) in [(Connector::And, " AND "), (Connector::Or, " OR ")] {
        let group = ws
            .iter()
            .filter(|w| w.connector == connector)
            .map(|w| predicate(w, args))
            .collect::<Result<Vec<_>>>()?;
        if !group.is_empty() {
            parts.push(format!("({})", group.join(sep)))
        }
    }
    Ok(if parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", parts.join(" AND "))
    })
}
fn query(conn: &Connection, sql: &str, args: Vec<Value>) -> Result<Vec<DbRecord>> {
    let mut stmt = conn.prepare(sql).map_err(sql_error)?;
    let names = stmt
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut cursor = stmt.query(params_from_iter(args)).map_err(sql_error)?;
    let mut out = vec![];
    while let Some(row) = cursor.next().map_err(sql_error)? {
        let mut r = DbRecord::new();
        for (i, key) in names.iter().enumerate() {
            let v = match row.get(i).map_err(sql_error)? {
                Value::Integer(n) => n.into(),
                Value::Real(n) => DbValue::number(n),
                Value::Text(s) => s.into(),
                Value::Null => DbValue::Null,
                Value::Blob(_) => return Err(Error::msg("Binary columns are unsupported")),
            };
            r.insert(key.clone(), v);
        }
        out.push(r)
    }
    Ok(out)
}

// Each transaction holds its parent's gate across the async callback. Its
// child handle has a separate gate, invalidated on commit or cancellation.
#[derive(Clone)]
pub struct SqliteAdapter {
    conn: Arc<Mutex<Connection>>,
    gate: Arc<Gate<()>>,
    active: Arc<AtomicBool>,
    nested: bool,
    options: Arc<BetterAuthOptions>,
    helpers: Option<Arc<AdapterHelpers>>,
    native: bool,
}
struct Rollback {
    db: SqliteAdapter,
    parent: SqliteAdapter,
    permit: Option<OwnedMutexGuard<()>>,
}
impl Drop for Rollback {
    fn drop(&mut self) {
        self.db.active.store(false, Ordering::Release);
        let Some(permit) = self.permit.take() else {
            return;
        };
        let parent = self.parent.clone();
        let rollback = move || {
            // Cancellation must not release the parent gate before cleanup.
            let _permit = permit;
            let conn = parent
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if parent.active.load(Ordering::Acquire) && !conn.is_autocommit() {
                let _ = conn.execute_batch(if parent.nested {
                    "ROLLBACK TO ba_tx; RELEASE ba_tx"
                } else {
                    "ROLLBACK"
                });
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(rollback);
        } else {
            rollback();
        }
    }
}
impl SqliteAdapter {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_connection(Connection::open(path).map_err(sql_error)?)
    }
    pub fn in_memory() -> Result<Self> {
        Self::open(":memory:")
    }
    pub fn from_connection(c: Connection) -> Result<Self> {
        c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA case_sensitive_like=ON;")
            .map_err(sql_error)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(c)),
            gate: Default::default(),
            active: Arc::new(AtomicBool::new(true)),
            nested: false,
            options: Default::default(),
            helpers: None,
            native: true,
        })
    }
    pub fn with_atomic_fallback(mut self) -> Self {
        self.native = false;
        self
    }
    pub fn adapter(
        &self,
        options: impl Into<Arc<BetterAuthOptions>>,
    ) -> Result<Arc<AdapterFactory>> {
        self.factory(options.into(), AdapterFactoryConfig::new("sqlite"))
    }
    pub fn factory(
        &self,
        options: Arc<BetterAuthOptions>,
        mut config: AdapterFactoryConfig,
    ) -> Result<Arc<AdapterFactory>> {
        let mut db = self.clone();
        db.options = options.clone();
        config.supports_dates = false;
        config.supports_booleans = false;
        let parent = db.clone();
        let inner = config.clone();
        config.transaction = Some(Callback(Arc::new(move |mut callback| {
            let parent = parent.clone();
            let inner = inner.clone();
            Box::pin(async move {
                let permit = acquire(&parent.gate).await?;
                let mut held = HELD_GATES.try_with(Clone::clone).unwrap_or_default();
                held.push(parent.gate.clone());
                let mut guard = blocking(move || {
                    parent.run(|c| {
                        c.execute_batch(if parent.nested {
                            "SAVEPOINT ba_tx"
                        } else {
                            "BEGIN IMMEDIATE"
                        })
                        .map_err(sql_error)
                    })?;
                    let mut db = parent.clone();
                    db.gate = Default::default();
                    db.active = Arc::new(AtomicBool::new(true));
                    db.nested = true;
                    Ok(Rollback {
                        db,
                        parent,
                        permit: Some(permit),
                    })
                })
                .await?;
                let tx = &guard.db;
                let adapter = tx.factory(tx.options.clone(), inner)?;
                HELD_GATES
                    .scope(held, async { callback(adapter).await })
                    .await?;
                let child = acquire(&tx.gate).await?;
                blocking(move || {
                    let _child = child;
                    guard.db.run(|c| {
                        c.execute_batch(if guard.parent.nested {
                            "RELEASE ba_tx"
                        } else {
                            "COMMIT"
                        })
                        .map_err(sql_error)?;
                        guard.db.active.store(false, Ordering::Release);
                        Ok(())
                    })?;
                    guard.permit.take();
                    Ok(())
                })
                .await
            })
        })));
        let plural = config.use_plural;
        let adapter = AdapterFactory::new(options.clone(), config, |helpers| {
            db.helpers = Some(helpers);
            Arc::new(db)
        })?;
        if !self.nested && better_auth_core::db::schema_check::checks_schema(&options) {
            let expected = Arc::new(get_expected_schema(&options, plural)?);
            // The registry can outlive its adapter until another check is
            // registered. Do not keep file handles open through that registry.
            let conn = Arc::downgrade(&self.conn);
            let gate = self.gate.clone();
            let check = better_auth_core::db::SchemaCheck::new(
                move || {
                    let expected = expected.clone();
                    let conn = conn.upgrade();
                    let gate = gate.clone();
                    async move {
                        let conn = conn.ok_or_else(|| Error::msg("Database closed"))?;
                        let permit = acquire(&gate).await?;
                        let catalog = blocking(move || {
                            let _permit = permit;
                            let c = connection(&conn, false)?;
                            crate::migrations::inspect(&c)
                        })
                        .await?;
                        Ok(diff_schema(&expected, &catalog))
                    }
                },
                SchemaSource::Database,
            )
            .for_database(&self.conn)
            .shared();
            better_auth_core::db::schema_check::register_schema_check(
                &(adapter.clone() as Arc<dyn DbAdapter>),
                check,
                true,
            );
        }
        Ok(adapter)
    }
    pub(crate) fn invalidate(&self) {
        better_auth_core::db::schema_check::invalidate_schema_checks(&self.conn);
    }
    fn column(&self, target: &ModelTarget, field: &str) -> Result<String> {
        let Some(helpers) = &self.helpers else {
            return Ok(quote(field));
        };
        let mapped = helpers.config().map_keys_transform_input.get(field);
        let column = match mapped {
            Some(column) => column,
            None => helpers.get_field_name(&target.model_key, field)?,
        };
        Ok(quote(column))
    }
    fn run<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = connection(&self.conn, self.nested)?;
        if !self.active.load(Ordering::Acquire) {
            return Err(Error::msg("Transaction has ended"));
        }
        f(&conn)
    }
    pub async fn with_connection<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = acquire(&self.gate).await?;
        let db = self.clone();
        blocking(move || {
            let _permit = permit;
            db.run(f)
        })
        .await
    }
    pub async fn execute_batch(&self, sql: &str) -> Result<()> {
        let sql = sql.to_owned();
        self.with_connection(move |c| c.execute_batch(&sql).map_err(sql_error))
            .await
    }
    pub async fn check_schema(&self, options: &BetterAuthOptions, plural: bool) -> Result<()> {
        if options.advanced.database.validate_schema == Some(false) {
            return Ok(());
        }
        let findings = diff_schema(
            &get_expected_schema(options, plural)?,
            &get_sqlite_introspected_tables(self).await?.tables,
        );
        if findings.is_empty() {
            Ok(())
        } else {
            Err(SchemaMismatchError::new(findings, SchemaSource::Database).into())
        }
    }
    pub async fn migrate(&self, options: &BetterAuthOptions) -> Result<()> {
        crate::migrations::sqlite_migrations(self, options)
            .await?
            .run_migrations(self)
            .await
    }
    async fn modify(
        &self,
        a: CustomUpdateArgs,
        inc: indexmap::IndexMap<String, f64>,
        one: bool,
        returning: bool,
    ) -> Result<(u64, Option<DbRecord>)> {
        let table = quote(&a.target.model);
        let mut args = vec![];
        let mut sets = vec![];
        for (k, n) in inc {
            if a.update.contains_key(&k) {
                continue;
            }
            let key = quote(&k);
            sets.push(format!("{key}=COALESCE({key},0)+?"));
            args.push(param(&DbValue::number(n)));
        }
        for (k, v) in a.update {
            sets.push(format!("{}=?", quote(&k)));
            args.push(param(&v));
        }
        if sets.is_empty() {
            if returning {
                let clause = filter(&a.where_clause, &mut args)?;
                return self
                    .with_connection(move |c| {
                        let row =
                            query(c, &format!("SELECT * FROM {table}{clause} LIMIT 1"), args)?
                                .pop();
                        Ok((0, row))
                    })
                    .await;
            }
            return Ok((0, None));
        }
        let mut clause = filter(&a.where_clause, &mut args)?;
        if one {
            clause = format!(" WHERE rowid IN (SELECT rowid FROM {table}{clause} LIMIT 1)")
        }
        let sql = format!("UPDATE {table} SET {}{clause}", sets.join(","));
        self.with_connection(move |c| {
            if returning {
                let rows = query(c, &format!("{sql} RETURNING *"), args)?;
                Ok((rows.len() as u64, rows.into_iter().next()))
            } else {
                Ok((
                    c.execute(&sql, params_from_iter(args)).map_err(sql_error)? as u64,
                    None,
                ))
            }
        })
        .await
    }
}
pub async fn get_sqlite_introspected_tables(
    db: &SqliteAdapter,
) -> Result<crate::migrations::Catalog> {
    db.with_connection(crate::migrations::inspect).await
}
#[async_trait]
impl CustomAdapter for SqliteAdapter {
    async fn create(&self, a: CustomCreateArgs) -> Result<DbRecord> {
        let fields = a
            .data
            .keys()
            .map(|k| quote(k))
            .collect::<Vec<_>>()
            .join(",");
        let values = if fields.is_empty() {
            "DEFAULT VALUES".into()
        } else {
            format!("({fields}) VALUES ({})", vec!["?"; a.data.len()].join(","))
        };
        let sql = format!(
            "INSERT INTO {} {values} RETURNING *",
            quote(&a.target.model)
        );
        self.with_connection(move |c| {
            query(c, &sql, a.data.values().map(param).collect())?
                .pop()
                .ok_or_else(|| Error::msg("Insert returned no row"))
        })
        .await
    }
    async fn update(&self, a: CustomUpdateArgs) -> Result<Option<DbRecord>> {
        if a.where_clause.is_empty() {
            return Ok(None);
        }
        Ok(self.modify(a, Default::default(), false, true).await?.1)
    }
    async fn update_many(&self, a: CustomUpdateArgs) -> Result<u64> {
        Ok(self.modify(a, Default::default(), false, false).await?.0)
    }
    async fn find_one(&self, a: CustomFindOneArgs) -> Result<Option<DbRecord>> {
        Ok(self.find_many(many(a)).await?.pop())
    }
    async fn find_many(&self, a: CustomFindManyArgs) -> Result<Vec<DbRecord>> {
        let table = quote(&a.target.model);
        let mut args = vec![];
        let clause = filter(&a.where_clause, &mut args)?;
        let projection = if let Some(fields) = a.select.as_ref().filter(|f| !f.is_empty()) {
            let mut columns = fields
                .iter()
                .map(|f| self.column(&a.target, f))
                .collect::<Result<indexmap::IndexSet<_>>>()?;
            if let Some(joins) = a.join.as_ref().and_then(Join::resolved) {
                columns.extend(joins.values().map(|j| quote(&j.on.from)));
            }
            columns.into_iter().collect::<Vec<_>>().join(", ")
        } else {
            "*".into()
        };
        let mut sql = format!("SELECT {projection} FROM {table}{clause}");
        if let Some(s) = a.sort_by {
            sql.push_str(&format!(
                " ORDER BY {} {}",
                self.column(&a.target, &s.field)?,
                if s.direction == SortDirection::Desc {
                    "DESC"
                } else {
                    "ASC"
                }
            ));
        }
        sql.push_str(" LIMIT ? OFFSET ?");
        args.extend([
            Value::Integer(a.limit.min(i64::MAX as u64) as i64),
            Value::Integer(a.offset.unwrap_or_default().min(i64::MAX as u64) as i64),
        ]);
        self.with_connection(move |c| {
            let mut rows = query(c, &sql, args)?;
            // Page the base table first. A bounded page of parent keys lets
            // each relation use one query without multiplying sibling rows.
            for (name, j) in a
                .join
                .as_ref()
                .and_then(Join::resolved)
                .into_iter()
                .flatten()
            {
                for page in rows.chunks_mut(500) {
                    let parents = (0..page.len())
                        .map(|i| format!("({i},?)"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let child = quote(name);
                    let to = quote(&j.on.to);
                    let sql = format!(
                        "WITH parents(pos, val) AS (VALUES {parents})
                         SELECT parents.pos AS __ba_pos, child.* FROM parents
                         JOIN {child} AS child ON child.rowid IN
                         (SELECT candidate.rowid FROM {child} AS candidate
                          WHERE candidate.{to} = parents.val ORDER BY candidate.rowid LIMIT ?)
                         ORDER BY parents.pos, child.rowid"
                    );
                    let mut keys: Vec<_> = page
                        .iter()
                        .map(|r| param(r.get(&j.on.from).unwrap_or(&DbValue::Null)))
                        .collect();
                    let limit = if j.relation == JoinRelation::OneToOne {
                        1
                    } else {
                        j.limit.unwrap_or(100)
                    };
                    keys.push(Value::Integer(limit.min(i64::MAX as u64) as i64));
                    let mut groups = vec![Vec::new(); page.len()];
                    for mut child in query(c, &sql, keys)? {
                        let group = child
                            .shift_remove("__ba_pos")
                            .and_then(|v| v.as_i64())
                            .and_then(|i| groups.get_mut(i as usize))
                            .ok_or_else(|| Error::msg("Invalid join position"))?;
                        group.push(child);
                    }
                    for (row, items) in page.iter_mut().zip(groups) {
                        row.insert(name.clone(), joined(items, j.relation));
                    }
                }
            }
            Ok(rows)
        })
        .await
    }
    async fn count(&self, a: CustomWhereArgs) -> Result<u64> {
        let mut args = vec![];
        let sql = format!(
            "SELECT COUNT(*) FROM {}{}",
            quote(&a.target.model),
            filter(&a.where_clause, &mut args)?
        );
        self.with_connection(move |c| {
            c.query_row(&sql, params_from_iter(args), |r| r.get(0))
                .map_err(sql_error)
        })
        .await
    }
    async fn delete(&self, a: CustomWhereArgs) -> Result<()> {
        if !a.where_clause.is_empty() {
            self.delete_many(a).await?;
        }
        Ok(())
    }
    async fn delete_many(&self, a: CustomWhereArgs) -> Result<u64> {
        let mut args = vec![];
        let sql = format!(
            "DELETE FROM {}{}",
            quote(&a.target.model),
            filter(&a.where_clause, &mut args)?
        );
        self.with_connection(move |c| {
            Ok(c.execute(&sql, params_from_iter(args)).map_err(sql_error)? as u64)
        })
        .await
    }
    fn supports_consume_one(&self) -> bool {
        self.native
    }
    fn supports_increment_one(&self) -> bool {
        self.native
    }
    async fn consume_one(&self, a: CustomWhereArgs) -> Result<Option<DbRecord>> {
        let table = quote(&a.target.model);
        let mut args = vec![];
        let clause = filter(&a.where_clause, &mut args)?;
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table}{clause} LIMIT 1) RETURNING *"
        );
        self.with_connection(move |c| Ok(query(c, &sql, args)?.pop()))
            .await
    }
    async fn increment_one(&self, a: CustomIncrementArgs) -> Result<Option<DbRecord>> {
        Ok(self
            .modify(
                CustomUpdateArgs {
                    target: a.target,
                    where_clause: a.where_clause,
                    update: a.set.unwrap_or_default(),
                },
                a.increment,
                true,
                true,
            )
            .await?
            .1)
    }
}
