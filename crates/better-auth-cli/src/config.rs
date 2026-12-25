use crate::generators::*;
use anyhow::{Context, Result, bail, ensure};
use better_auth_core::{
    db::*,
    types::{BetterAuthOptions, GenerateId, ModelOptions, Plugin, RateLimitStorageKind},
};
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Default)]
pub struct Config {
    pub auth: BetterAuthOptions,
    pub generator: GeneratorOptions,
    pub database: Option<PathBuf>,
}

pub fn config_path(cwd: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    ensure!(
        cwd.is_dir(),
        "Working directory does not exist or is not a directory"
    );
    if let Some(path) = explicit {
        let file = cwd.join(path);
        if file.is_file() {
            return Ok(Some(file));
        }
        if file.extension().is_none() && file.with_extension("json").is_file() {
            return Ok(Some(file.with_extension("json")));
        }
        bail!("Config file {} does not exist", file.display())
    }
    for root in ["", "src", "app"] {
        for dir in [
            "",
            "lib/server",
            "server/auth",
            "server",
            "auth",
            "lib",
            "utils",
        ] {
            for name in [
                "auth.json",
                "better-auth.json",
                "auth.server.json",
                "auth/index.json",
                "auth/index.server.json",
            ] {
                let path = cwd.join(root).join(dir).join(name);
                if path.is_file() {
                    return Ok(Some(path));
                }
            }
        }
    }
    Ok(None)
}
fn merge(base: &mut Value, next: Value) {
    if let (Some(a), Some(b)) = (base.as_object_mut(), next.as_object()) {
        for (key, value) in b {
            merge(a.entry(key).or_insert(Value::Null), value.clone())
        }
    } else {
        *base = next
    }
}
fn read(path: &Path, seen: &mut HashSet<PathBuf>) -> Result<Value> {
    ensure!(
        seen.len() < 64 && seen.insert(path.canonicalize()?),
        "circular config reference"
    );
    let mut value: Value = serde_json::from_slice(&fs::read(path)?)
        .with_context(|| format!("Invalid JSON in {}", path.display()))?;
    ensure!(value.is_object(), "Expected a configuration object");
    if let Some(parent) = value["extends"].as_str() {
        let path = config_path(path.parent().unwrap(), Some(Path::new(parent)))?.unwrap();
        let mut base = read(&path, seen)?;
        merge(&mut base, value);
        value = base;
    }
    Ok(value)
}

struct ConfigPlugin {
    id: String,
    schema: BetterAuthPluginDBSchema,
}
impl Plugin for ConfigPlugin {
    fn id(&self) -> &str {
        &self.id
    }
    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.schema.clone())
    }
}
fn strings(v: &Value) -> Result<Vec<String>> {
    serde_json::from_value(v.clone()).context("expected an array of strings")
}
fn fields(input: &Value) -> Result<DBFields> {
    let mut fields = IndexMap::new();
    if input.is_null() {
        return Ok(fields);
    }
    for (name, f) in input.as_object().context("expected field definitions")? {
        let ty = if f.is_string() { f } else { &f["type"] };
        let mut field = DBFieldAttribute::new(match ty.as_str() {
            Some("string") => DBFieldType::String,
            Some("number") => DBFieldType::Number,
            Some("boolean") => DBFieldType::Boolean,
            Some("date") => DBFieldType::Date,
            Some("json") => DBFieldType::Json,
            Some("number[]") => DBFieldType::NumberArray,
            Some("string[]") => DBFieldType::StringArray,
            None if ty.is_array() => DBFieldType::Enum(strings(ty)?),
            _ => bail!("Unsupported field type for {name}"),
        });
        field.field_name = f["fieldName"].as_str().map(String::from);
        field.required = f["required"].as_bool();
        field.unique = f["unique"].as_bool();
        field.index = f["index"].as_bool();
        field.bigint = f["bigint"].as_bool();
        field.sortable = f["sortable"].as_bool();
        if f["defaultNow"] == true && field.field_type == DBFieldType::Date {
            field = field.default_fn(|| chrono::Utc::now().into());
        }
        if f["onUpdateNow"] == true && field.field_type == DBFieldType::Date {
            field = field.on_update(|| chrono::Utc::now().into());
        }
        if let Some(value) = f.get("defaultValue") {
            field = field.default_value(serde_json::from_value::<DbValue>(value.clone())?)
        }
        if let Some(reference) = f.get("references") {
            let action = match reference["onDelete"].as_str() {
                Some("no action") => OnDelete::NoAction,
                Some("restrict") => OnDelete::Restrict,
                Some("set null") => OnDelete::SetNull,
                Some("set default") => OnDelete::SetDefault,
                Some("cascade") | None => OnDelete::Cascade,
                _ => bail!("invalid onDelete"),
            };
            field = field.references(
                reference["model"]
                    .as_str()
                    .context("missing reference model")?,
                reference["field"].as_str().unwrap_or("id"),
                action,
            );
        }
        fields.insert(name.clone(), field);
    }
    Ok(fields)
}
fn apply_model(model: &mut ModelOptions, v: &Value) -> Result<()> {
    model.model_name = v["modelName"].as_str().map(String::from);
    if let Some(names) = v.get("fields") {
        model.fields = serde_json::from_value(names.clone())?
    }
    model.additional_fields = fields(&v["additionalFields"])?;
    Ok(())
}
// The bundled schemas use the same field and index format as auth.json. Tables
// and fields that depend on a plugin option also have a `when` condition.
fn builtin_schema(id: &str) -> Result<&'static Value> {
    static BUILTINS: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("plugin_schemas.json")).expect("valid built-in schemas")
    });
    let key = match id {
        "twoFactor" => "two-factor",
        "phoneNumber" => "phone-number",
        "apiKey" => "api-key",
        "deviceAuthorization" => "device-authorization",
        "oauthProvider" => "oauth-provider",
        "oauthDeviceAuthorization" => "oauth-device-authorization",
        "lastLoginMethod" => "last-login-method",
        "bearer" | "magicLink" | "magic-link" | "emailOTP" | "email-otp" | "oneTap" | "one-tap"
        | "multiSession" | "multi-session" | "openAPI" | "open-api" | "customSession"
        | "custom-session" | "haveIBeenPwned" | "have-i-been-pwned" | "captcha"
        | "genericOAuth" | "generic-oauth" | "oauthProxy" | "oauth-proxy" | "oneTimeToken"
        | "one-time-token" | "i18n" | "cimd" | "mcp" => return Ok(&Value::Null),
        _ => id,
    };
    BUILTINS
        .get(key)
        .with_context(|| format!("unknown plugin {id}: provide schema"))
}
/// Reads a boolean option by its dotted path, such as `teams.enabled`.
fn flag(id: &str, options: &Value, path: &str, default: bool) -> Result<bool> {
    let mut value = options;
    for key in path.split('.') {
        if value.is_null() {
            break;
        }
        ensure!(value.is_object(), "plugin {id}: invalid option {path}");
        value = &value[key];
    }
    match value {
        Value::Null => Ok(default),
        Value::Bool(enabled) => Ok(*enabled),
        _ => bail!("plugin {id}: option {path} must be a boolean"),
    }
}
/// Drops the entries whose `when` condition the options do not meet.
fn retain_enabled(id: &str, entries: &mut Value, options: &Value) -> Result<()> {
    let Some(entries) = entries.as_object_mut() else {
        return Ok(());
    };
    let mut disabled = vec![];
    for (name, entry) in entries.iter() {
        if let Some(path) = entry["when"]["option"].as_str()
            && !flag(id, options, path, entry["when"]["default"] == true)?
        {
            disabled.push(name.clone());
        }
    }
    entries.retain(|name, _| !disabled.contains(name));
    Ok(())
}
/// The bundled schema of a plugin with the given options.
fn configured_schema(id: &str, options: &Value) -> Result<Value> {
    let mut schema = builtin_schema(id)?.clone();
    retain_enabled(id, &mut schema, options)?;
    for table in schema
        .as_object_mut()
        .into_iter()
        .flat_map(|t| t.values_mut())
    {
        retain_enabled(id, &mut table["fields"], options)?;
    }
    if let Some(name) = options.get("twoFactorTable")
        && let Some(table) = schema.get_mut("twoFactor")
    {
        ensure!(
            name.is_string(),
            "plugin {id}: option twoFactorTable must be a string"
        );
        table["modelName"] = name.clone();
    }
    Ok(schema)
}
fn plugin(v: &Value) -> Result<ConfigPlugin> {
    let id: String = v
        .as_str()
        .or(v["id"].as_str())
        .context("missing plugin id")?
        .into();
    let mut schema = IndexMap::new();
    let definition = match v.get("schema") {
        Some(custom) => {
            ensure!(custom.is_object(), "plugin {id} schema must be an object");
            if id == "admin" {
                let mut merged = builtin_schema(&id)?.clone();
                merge(&mut merged, custom.clone());
                merged
            } else {
                custom.clone()
            }
        }
        None => {
            // A plugin given only by its id has no options.
            let options = if v.is_object() { v } else { &Value::Null };
            configured_schema(&id, options)?
        }
    };
    if let Some(tables) = definition.as_object() {
        for (name, t) in tables {
            let mut indexes = vec![];
            for i in t["indexes"].as_array().into_iter().flatten() {
                indexes.push(DBTableIndex {
                    fields: strings(&i["fields"])?,
                    unique: i["unique"].as_bool(),
                    name: i["name"].as_str().map(String::from),
                })
            }
            schema.insert(
                name.clone(),
                PluginTableSchema {
                    fields: fields(&t["fields"])?,
                    indexes: Some(indexes),
                    model_name: t["modelName"].as_str().map(String::from),
                    disable_migration: t["disableMigration"].as_bool(),
                },
            );
        }
    }
    Ok(ConfigPlugin { id, schema })
}
pub fn parse_config(value: &Value) -> Result<Config> {
    let v = value.get("default").unwrap_or(value);
    let v = v.get("auth").unwrap_or(v);
    ensure!(v.is_object(), "invalid auth config");
    for key in v.as_object().unwrap().keys() {
        ensure!(
            matches!(
                key.as_str(),
                "extends"
                    | "appName"
                    | "baseURL"
                    | "basePath"
                    | "secret"
                    | "secrets"
                    | "packageManager"
                    | "user"
                    | "account"
                    | "session"
                    | "verification"
                    | "rateLimit"
                    | "secondaryStorage"
                    | "plugins"
                    | "emailAndPassword"
                    | "advanced"
                    | "experimental"
                    | "database"
                    | "generateId"
                    | "generator"
                    | "adapter"
                    | "dialect"
                    | "schemaName"
                    | "camelCase"
                    | "usePlural"
                    | "joins"
                    | "prismaVersion"
            ),
            "unknown top-level config key {key}"
        );
    }
    let mut config = Config::default();
    let opts = &mut config.auth;
    opts.app_name = v["appName"].as_str().map(String::from);
    opts.base_url = v["baseURL"].as_str().map(Into::into);
    opts.base_path = v["basePath"].as_str().map(String::from);
    if let Some(policy) = v.get("emailAndPassword") {
        ensure!(policy.is_object(), "Invalid emailAndPassword options");
        let p = &mut opts.email_and_password;
        p.enabled = serde_json::from_value(policy["enabled"].clone())?;
        p.disable_sign_up = serde_json::from_value(policy["disableSignUp"].clone())?;
        p.require_email_verification =
            serde_json::from_value(policy["requireEmailVerification"].clone())?;
        p.min_password_length = serde_json::from_value(policy["minPasswordLength"].clone())?;
        p.max_password_length = serde_json::from_value(policy["maxPasswordLength"].clone())?;
        ensure!(
            p.min_password_length.unwrap_or(8) <= p.max_password_length.unwrap_or(128),
            "Invalid password length range"
        );
    }
    opts.secret = v["secret"].as_str().map(String::from);
    opts.advanced.database.generate_id = match v["advanced"]["database"]["generateId"]
        .as_str()
        .or(v["generateId"].as_str())
    {
        Some("uuid") => Some(GenerateId::Uuid),
        Some("serial") => Some(GenerateId::Serial),
        None => None,
        _ => bail!("invalid ID strategy"),
    };
    opts.session.store_session_in_database =
        serde_json::from_value(v["session"]["storeSessionInDatabase"].clone())?;
    opts.verification.store_in_database =
        serde_json::from_value(v["verification"]["storeInDatabase"].clone())?;
    if serde_json::from_value::<Option<bool>>(v["secondaryStorage"].clone())
        .context("secondaryStorage must be a boolean")?
        .unwrap_or(false)
    {
        // Only the presence of a secondary store affects the table selection.
        opts.secondary_storage =
            Some(Arc::new(better_auth_adapters::MemorySecondaryStorage::new()));
    }
    let rate = &v["rateLimit"];
    opts.rate_limit.storage = match rate.get("storage") {
        None => None,
        Some(storage) => Some(match storage.as_str() {
            Some("memory") => RateLimitStorageKind::Memory,
            Some("database") => RateLimitStorageKind::Database,
            Some("secondary-storage" | "secondaryStorage") => {
                RateLimitStorageKind::SecondaryStorage
            }
            _ => bail!("invalid rateLimit.storage"),
        }),
    };
    opts.rate_limit.model_name = rate["modelName"].as_str().map(String::from);
    if let Some(names) = rate.get("fields") {
        opts.rate_limit.fields = serde_json::from_value(names.clone())?;
    }
    apply_model(&mut opts.user.model, &v["user"])?;
    apply_model(&mut opts.session.model, &v["session"])?;
    apply_model(&mut opts.account.model, &v["account"])?;
    apply_model(&mut opts.verification.model, &v["verification"])?;
    if let Some(plugins) = v.get("plugins") {
        for p in plugins.as_array().context("plugins must be an array")? {
            opts.plugins.push(Arc::new(plugin(p)?))
        }
    }
    let db = &v["database"];
    config.database = db.as_str().or(db["path"].as_str()).map(PathBuf::from);
    let mut generator = json!({});
    for section in [v, db, &v["generator"]] {
        for k in [
            "adapter",
            "dialect",
            "schemaName",
            "camelCase",
            "usePlural",
            "joins",
            "prismaVersion",
        ] {
            if let Some(value) = section.get(k) {
                generator[k] = value.clone()
            }
        }
    }
    if let Some(joins) = v["experimental"].get("joins") {
        generator["joins"] = joins.clone()
    }
    config.generator = serde_json::from_value(generator)
        .map_err(|_| anyhow::anyhow!("Invalid adapter, dialect or generator options"))?;
    Ok(config)
}
pub fn get_config(cwd: &Path, explicit: Option<&Path>) -> Result<Option<Config>> {
    let Some(path) = config_path(cwd, explicit)? else {
        return Ok(None);
    };
    let mut cfg = parse_config(&read(&path, &mut HashSet::new())?)?;
    if cfg.generator.prisma_version.is_none() {
        cfg.generator.prisma_version = prisma_version(cwd)
    }
    Ok(Some(cfg))
}
pub fn package_info(cwd: &Path) -> Value {
    fs::read(cwd.join("package.json"))
        .ok()
        .and_then(|v| serde_json::from_slice(&v).ok())
        .unwrap_or(json!({}))
}
pub fn package_version(cwd: &Path, package: &str) -> Option<String> {
    let info = package_info(cwd);
    let installed = package_info(&cwd.join("node_modules").join(package));
    installed["version"]
        .as_str()
        .or(info["dependencies"][package].as_str())
        .or(info["devDependencies"][package].as_str())
        .map(String::from)
}
pub fn prisma_version(cwd: &Path) -> Option<u32> {
    ["prisma", "@prisma/client"].into_iter().find_map(|p| {
        package_version(cwd, p)?
            .trim_start_matches(['~', '^', '>', '='])
            .split('.')
            .next()?
            .parse()
            .ok()
    })
}
