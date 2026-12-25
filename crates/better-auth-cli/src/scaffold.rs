//! Source rendering helpers for projects that use the TypeScript adapters.
use anyhow::{Result, ensure};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Import<'a> {
    pub path: &'a str,
    pub name: &'a str,
    pub alias: Option<&'a str>,
    pub as_type: bool,
    pub default: bool,
}
pub fn imports(items: &[Import<'_>]) -> String {
    let mut named: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut defaults = vec![];
    for i in items {
        let mut name = if i.as_type {
            format!("type {}", i.name)
        } else {
            i.name.into()
        };
        if let Some(alias) = i.alias {
            name.push_str(&format!(" as {alias}"))
        }
        if i.default {
            defaults.push((i.path, name))
        } else {
            named.entry(i.path).or_default().push(name)
        }
    }
    defaults.sort_by_key(|v| v.0);
    named
        .into_iter()
        .map(|(p, n)| (p, format!("{{ {} }}", n.join(", "))))
        .chain(defaults)
        .map(|(p, n)| format!("import {n} from {};", Value::from(p)))
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn database_code(adapter: &str) -> Option<(&'static str, &'static str)> {
    Some(match adapter {
        "prisma-sqlite" => (
            "const client = new PrismaClient();",
            "prismaAdapter(client, { provider: \"sqlite\" })",
        ),
        "prisma-mysql" => (
            "const client = new PrismaClient();",
            "prismaAdapter(client, { provider: \"mysql\" })",
        ),
        "prisma-postgresql" => (
            "const client = new PrismaClient();",
            "prismaAdapter(client, { provider: \"postgresql\" })",
        ),
        "drizzle-sqlite-better-sqlite3" => (
            "const db = drizzle(new Database(\"database.sqlite\"), { schema });",
            "drizzleAdapter(db, { provider: \"sqlite\", schema })",
        ),
        "drizzle-sqlite-bun" => (
            "const db = drizzle({ client: new Database('sqlite.db'), schema });",
            "drizzleAdapter(db, { provider: \"sqlite\", schema })",
        ),
        "drizzle-postgresql" => (
            "const db = drizzle(new Pool({ connectionString: process.env.DATABASE_URL }), { schema });",
            "drizzleAdapter(db, { provider: \"pg\", schema })",
        ),
        "drizzle-mysql" => (
            "const db = drizzle(createPool(process.env.DATABASE_URL!), { schema, mode: \"default\" });",
            "drizzleAdapter(db, { provider: \"mysql\", schema })",
        ),
        "sqlite-better-sqlite3" => ("const database = new Database(\"auth.db\")", "database"),
        "sqlite-bun" => ("const database = new Database(\"auth.db\")", "database"),
        "sqlite-node" => ("const database = new DatabaseSync(\"auth.db\")", "database"),
        "mysql" => (
            "const database = createPool({ host: \"localhost\", user: \"root\", password: \"password\", database: \"database\", timezone: \"Z\" })",
            "database",
        ),
        "postgresql" => (
            "const database = new Pool({ connectionString: \"postgresql://postgres:password@localhost:5432/database\" })",
            "database",
        ),
        "mssql" => (
            "const dialect = new MssqlDialect({ tarn: { ...Tarn, options: { min: 0, max: 10, }, }, tedious: { ...Tedious, connectionFactory: () => new Tedious.Connection({ authentication: { options: { password: 'password', userName: 'username', }, type: 'default', }, options: { database: 'some_db', port: 1433, trustServerCertificate: true, }, server: 'localhost', }), TYPES: { ...Tedious.TYPES, DateTime: Tedious.TYPES.DateTime2, }, }, })",
            "{ dialect, type: \"mssql\" }",
        ),
        "mongodb" => (
            "const client = new MongoClient(process.env.DATABASE_URL!); const db = client.db();",
            "mongodbAdapter(db)",
        ),
        _ => return None,
    })
}
/// Function expressions are explicit and must come from a trusted source template.
#[derive(Clone, Debug, Default)]
pub enum Argument {
    #[default]
    Undefined,
    Literal(Value),
    Function(String),
    Object(indexmap::IndexMap<String, Argument>),
}
impl Argument {
    pub fn set(&mut self, path: &[&str], value: Argument) -> Result<()> {
        if let Some((k, rest)) = path.split_first() {
            if matches!(self, Self::Undefined) {
                *self = Self::Object(Default::default())
            }
            let Self::Object(fields) = self else {
                anyhow::bail!("Argument is not an object")
            };
            fields.entry(k.to_string()).or_default().set(rest, value)?;
        } else {
            *self = value
        }
        Ok(())
    }
    fn render(&self) -> Option<String> {
        match self {
            Self::Undefined => None,
            Self::Literal(v) => Some(v.to_string()),
            Self::Function(f) => Some(f.clone()),
            Self::Object(fields) => {
                let values = fields
                    .iter()
                    .filter_map(|(k, v)| {
                        v.render().map(|v| {
                            let name = if k
                                .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                            {
                                k.clone()
                            } else {
                                Value::from(k.clone()).to_string()
                            };
                            format!("{name}: {v}")
                        })
                    })
                    .collect::<Vec<_>>();
                (!values.is_empty()).then(|| format!("{{ {} }}", values.join(", ")))
            }
        }
    }
}
#[derive(Default, Clone)]
pub struct PluginCall {
    pub function: String,
    pub arguments: Vec<Argument>,
}
impl PluginCall {
    pub fn render(&self) -> Result<String> {
        ensure!(
            !self.function.is_empty()
                && self
                    .function
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "Invalid plugin function"
        );
        let mut args = self
            .arguments
            .iter()
            .map(Argument::render)
            .collect::<Vec<_>>();
        while matches!(args.last(), Some(None)) {
            args.pop();
        }
        Ok(format!(
            "{}({})",
            self.function,
            args.into_iter()
                .map(|v| v.unwrap_or_else(|| "undefined".into()))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}
pub fn plugins_code(plugins: &[Option<PluginCall>]) -> Result<Option<String>> {
    let calls = plugins
        .iter()
        .flatten()
        .map(PluginCall::render)
        .collect::<Result<Vec<_>>>()?;
    Ok((!calls.is_empty()).then(|| format!("[{}]", calls.join(", "))))
}
pub fn inner_auth_config(
    database: Option<&str>,
    app: Option<&str>,
    url: Option<&str>,
    password: bool,
    plugins: &[Option<PluginCall>],
) -> Result<String> {
    let mut result = String::new();
    if let Some(db) = database {
        result.push_str(&format!(
            "database: {},\n",
            database_code(db)
                .ok_or_else(|| anyhow::anyhow!("Unknown database"))?
                .1
        ))
    }
    if let Some(name) = app {
        result.push_str(&format!("appName: {},\n", Value::from(name)))
    }
    if let Some(url) = url {
        result.push_str(&format!(
            "baseURL: {},\n",
            Value::from(reqwest::Url::parse(url)?.as_str())
        ))
    }
    if password {
        result.push_str("emailAndPassword: { enabled: true },\n")
    }
    if let Some(calls) = plugins_code(plugins)? {
        result.push_str(&format!("plugins: {calls},\n"))
    }
    Ok(result)
}
