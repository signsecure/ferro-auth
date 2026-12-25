use crate::{config::*, generators::*};
use anyhow::{Context, Result, bail, ensure};
use better_auth_adapters::{
    SqliteAdapter,
    migrations::{Migrations, sqlite_migrations},
};
use clap::{Args, Parser, Subcommand};
use rand::RngCore;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
mod project;
pub use project::*;
mod device;
pub use device::*;

#[derive(Parser)]
#[command(name = "better-auth", version, about = "Manage a Better Auth project")]
pub struct Cli {
    #[arg(short = 'c', long, global = true, default_value = ".")]
    pub cwd: PathBuf,
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[arg(short = 'y', long, alias = "y", global = true)]
    pub yes: bool,
    #[arg(long, global = true)]
    pub database: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}
#[derive(Subcommand)]
pub enum Command {
    Generate {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        adapter: Option<Adapter>,
        #[arg(long)]
        dialect: Option<Dialect>,
        #[arg(long)]
        use_plural: bool,
        #[arg(long)]
        camel_case: bool,
        #[arg(long)]
        schema_name: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    Migrate,
    Check {
        #[arg(value_parser=["schema"])]
        target: Option<String>,
    },
    Secret,
    Info {
        #[arg(short, long)]
        json: bool,
        #[arg(long)]
        copy: bool,
    },
    Init {
        #[arg(long)]
        app_name: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        adapter: Option<Adapter>,
        #[arg(long)]
        dialect: Option<Dialect>,
        #[arg(long, value_delimiter = ',')]
        plugins: Vec<String>,
        #[arg(long)]
        package_manager: Option<String>,
    },
    Mcp(Mcp),
    Ai {
        #[arg(long)]
        output: Option<PathBuf>,
    },
    CreateAdmin(Admin),
    Login {
        #[arg(long,default_value=DEMO)]
        server_url: String,
        #[arg(long, default_value = "better-auth-cli")]
        client_id: String,
    },
    Logout,
    Upgrade,
}
#[derive(Args)]
pub struct Admin {
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long, conflicts_with = "password")]
    pub password_stdin: bool,
    #[arg(long, default_value = "Admin")]
    pub name: String,
    #[arg(long, default_value = "admin")]
    pub role: String,
    #[arg(long)]
    pub data: Option<String>,
    #[arg(long)]
    pub no_email_verified: bool,
    #[arg(long)]
    pub force: bool,
}
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Exit {
    pub code: u8,
    message: String,
}
pub fn interactive() -> bool {
    io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && std::env::var_os("CI").is_none_or(|s| s.is_empty())
}
async fn read_stdin_line() -> Result<String> {
    tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            return Err(cancel());
        }
        Ok(line)
    })
    .await?
}
async fn prompt(label: &str, action: &str, input: &str) -> Result<String> {
    if !interactive() {
        return Err(Exit {
            code: 2,
            message: format!("Can't {action} without {input} in non-interactive mode."),
        }
        .into());
    }
    eprint!("{label} ");
    Ok(read_stdin_line().await?.trim().to_owned())
}
fn cancel() -> anyhow::Error {
    Exit {
        code: 130,
        message: "Cancelled".into(),
    }
    .into()
}
async fn confirm(yes: bool, action: &str) -> Result<()> {
    if !yes
        && !matches!(
            prompt(&format!("Proceed to {action}? [y/N]"), action, "--yes")
                .await?
                .to_lowercase()
                .as_str(),
            "y" | "yes"
        )
    {
        return Err(cancel());
    }
    Ok(())
}
pub fn generate_secret() -> String {
    let mut bytes = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("BETTER_AUTH_SECRET={}", hex::encode(bytes))
}
pub fn update_file(path: &Path, content: &str) -> Result<bool> {
    if read_optional(path)?.as_deref() == Some(content) {
        return Ok(false);
    }
    let dir = path
        .parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(true)
}
fn read_optional(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
pub fn output_path(cwd: &Path, path: Option<&Path>, adapter: Adapter) -> PathBuf {
    let stamp = chrono::Utc::now()
        .format("%Y-%m-%dT%H-%M-%S%.3fZ.sql")
        .to_string();
    let (dir, name) = match adapter {
        Adapter::Prisma => ("prisma", "schema.prisma"),
        Adapter::Drizzle => ("", "auth-schema.ts"),
        Adapter::Seaorm => ("src", "entities.rs"),
        Adapter::AuthConfig => ("src", "auth.rs"),
        Adapter::Sql => ("better-auth_migrations", stamp.as_str()),
    };
    match path {
        Some(p) if cwd.join(p).is_dir() => cwd.join(p).join(name),
        Some(p) => cwd.join(p),
        None => cwd.join(dir).join(name),
    }
}
pub fn preview_migration(plan: &Migrations) -> String {
    let mut sql = String::new();
    if !plan.unsafe_changes.is_empty() {
        sql.push_str("-- DO NOT RUN THIS SCRIPT AS IT IS.\n");
        for change in &plan.unsafe_changes {
            for line in change.lines() {
                sql.push_str(&format!("-- {line}\n"))
            }
        }
    }
    sql + &plan.compile_migrations()
}
fn database_path(cwd: &Path, cfg: &Config) -> Result<PathBuf> {
    ensure!(
        cfg.generator.dialect == Dialect::Sqlite && cfg.generator.adapter == Adapter::Sql,
        "Live migrations require SQLite. Use generate for other adapters."
    );
    let path = cfg
        .database
        .as_ref()
        .context("Set database in auth.json or pass --database")?;
    if path == Path::new(":memory:") {
        return Ok(path.clone());
    }
    ensure!(
        !path.to_string_lossy().contains("://"),
        "Expected a SQLite file"
    );
    Ok(cwd.join(path))
}
fn open_db(cwd: &Path, cfg: &Config) -> Result<SqliteAdapter> {
    SqliteAdapter::open(database_path(cwd, cfg)?)
        .map_err(|_| anyhow::anyhow!("Could not open database"))
}
pub async fn run(cli: Cli) -> Result<()> {
    let Cli {
        cwd,
        config,
        yes,
        database,
        command,
    } = cli;
    let config_error = |err: anyhow::Error| -> anyhow::Error {
        if matches!(command, Command::Check { .. }) {
            Exit {
                code: 2,
                message: err.to_string(),
            }
            .into()
        } else {
            err
        }
    };
    if !cwd.is_dir() {
        return Err(config_error(anyhow::anyhow!(
            "Working directory does not exist or is not a directory"
        )));
    }
    match command {
        Command::Secret => {
            eprintln!("Add the following to your .env file");
            println!("{}", generate_secret());
            return Ok(());
        }
        Command::Info { json, copy } => {
            let cfg = get_config(&cwd, config.as_deref()).unwrap_or_default();
            let report = project_info(&cwd, cfg.as_ref());
            let text = if json {
                serde_json::to_string_pretty(&report)?
            } else {
                report
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| format!("{k}  {v}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            if copy && !copy_report(&text) {
                eprintln!("Clipboard unavailable. Copy the report from stdout.")
            }
            println!("{text}");
            return Ok(());
        }
        Command::Init {
            app_name,
            base_url,
            adapter,
            dialect,
            plugins,
            package_manager,
        } => {
            let name = match app_name {
                Some(n) => n,
                None if yes => "Better Auth".into(),
                None => prompt("Application name", "run auth init", "a terminal").await?,
            };
            let path = cwd.join(config.as_deref().unwrap_or(Path::new("auth.json")));
            ensure!(!path.exists(), "Configuration already exists");
            let mut v = json!({"appName":name,"database":database.unwrap_or_else(||"auth.db".into()),"adapter":adapter.unwrap_or_default(),"dialect":dialect.unwrap_or_default(),"plugins":plugins});
            if let Some(url) = base_url {
                v["baseURL"] = json!(url)
            }
            if let Some(pm) = package_manager {
                v["packageManager"] = json!(pm)
            }
            parse_config(&v)?;
            update_file(&path, &(serde_json::to_string_pretty(&v)? + "\n"))?;
            ensure_secret(&cwd)?;
            println!("Created {}", path.display());
            return Ok(());
        }
        Command::Mcp(opts) => return setup_mcp(&cwd, opts),
        Command::Ai { output } => {
            return setup_agent(&cwd.join(output.unwrap_or_else(|| "mcp.json".into())));
        }
        Command::Login {
            server_url,
            client_id,
        } => return login(&server_url, &client_id, &token_path()?).await,
        Command::Logout => return logout(&token_path()?).await,
        Command::Upgrade => return upgrade(&cwd, yes).await,
        _ => {}
    }
    let mut cfg = match get_config(&cwd, config.as_deref()).map_err(config_error)? {
        Some(c) => c,
        None if database.is_some() => Config::default(),
        None => {
            return Err(config_error(anyhow::anyhow!(
                "No configuration file found. Add auth.json or pass --config."
            )));
        }
    };
    cfg.database = database.or(cfg.database);
    match command {
        Command::Generate {
            adapter,
            dialect,
            output,
            camel_case,
            use_plural,
            schema_name,
            dry_run,
        } => {
            let g = &mut cfg.generator;
            g.adapter = adapter.unwrap_or(g.adapter);
            g.dialect = dialect.unwrap_or(g.dialect);
            g.camel_case |= camel_case;
            g.use_plural |= use_plural;
            g.schema_name = schema_name.or(g.schema_name.take());
            let path = output_path(&cwd, output.as_deref(), g.adapter);
            let old = read_optional(&path)?.unwrap_or_default();
            let result = if g.adapter == Adapter::Sql
                && g.dialect == Dialect::Sqlite
                && cfg.database.as_ref().is_some_and(|p| cwd.join(p).is_file())
            {
                let plan = sqlite_migrations(&open_db(&cwd, &cfg)?, &cfg.auth).await?;
                Generation {
                    code: preview_migration(&plan),
                    schema_problems: plan.schema_problems,
                }
            } else {
                generate_schema(&cfg.auth, g, &old)?
            };
            for problem in result.schema_problems {
                eprintln!("{problem}")
            }
            if result.code.is_empty() || old == result.code {
                println!("Schema is up to date");
                return Ok(());
            }
            if dry_run || !yes {
                print!(
                    "{}",
                    similar::TextDiff::from_lines(&old, &result.code)
                        .unified_diff()
                        .header("existing", "generated")
                )
            }
            if !dry_run {
                confirm(yes, "write the schema").await?;
                update_file(&path, &result.code)?;
                println!("Wrote {}", path.display())
            }
        }
        Command::Migrate => {
            let path = database_path(&cwd, &cfg)?;
            let missing = path != Path::new(":memory:") && !path.try_exists()?;
            let db = if missing {
                SqliteAdapter::in_memory()?
            } else {
                open_db(&cwd, &cfg)?
            };
            let plan = sqlite_migrations(&db, &cfg.auth).await?;
            ensure!(
                plan.unsafe_changes.is_empty(),
                "The migration was refused, and nothing ran.\n{}",
                plan.unsafe_changes.join("\n")
            );
            ensure!(
                plan.schema_problems.is_empty(),
                "{}",
                plan.schema_problems.join("\n")
            );
            for warning in &plan.warnings {
                eprintln!("{warning}")
            }
            let sql = plan.compile_migrations();
            if !sql.trim().is_empty() {
                println!("{sql}");
                confirm(yes, "run these migrations").await?;
                let db = if missing {
                    ensure!(
                        !path.try_exists()?,
                        "Database changed during confirmation. Retry migration."
                    );
                    open_db(&cwd, &cfg)?
                } else {
                    db
                };
                plan.run_migrations(&db).await?
            }
            println!("Database is up to date");
        }
        Command::Check { .. } => {
            cfg.auth.advanced.database.validate_schema = Some(true);
            let path = database_path(&cwd, &cfg).map_err(config_error)?;
            ensure!(
                path == Path::new(":memory:") || path.try_exists()?,
                "Database does not exist"
            );
            open_db(&cwd, &cfg)?.check_schema(&cfg.auth, false).await?;
            println!("Schema matches")
        }
        Command::CreateAdmin(args) => create_admin(&cwd, &cfg, args, yes).await?,
        _ => unreachable!(),
    }
    Ok(())
}
