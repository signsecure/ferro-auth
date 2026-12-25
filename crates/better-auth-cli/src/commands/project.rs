use super::*;
use base64::Engine;
use better_auth_core::{
    context::run_with_transaction,
    db::{DbAdapter, DbRecord},
    types::{InternalAdapter, UserProvisioningSource, ValidateUserInfoMethod},
};
use std::process::Command as Process;

pub(super) fn copy_report(text: &str) -> bool {
    use std::process::Stdio;
    if std::env::var_os("CI").is_some() {
        return false;
    }
    let programs: &[&[&str]] = if cfg!(windows) {
        &[&["clip.exe"]]
    } else if cfg!(target_os = "macos") {
        &[&["pbcopy"]]
    } else {
        &[
            &["wl-copy"],
            &["xclip", "-selection", "clipboard"],
            &["xsel", "--clipboard", "--input"],
        ]
    };
    programs.iter().any(|args| {
        let Ok(mut child) = Process::new(args[0])
            .args(&args[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let sent = child
            .stdin
            .take()
            .is_some_and(|mut pipe| pipe.write_all(text.as_bytes()).is_ok());
        child.wait().is_ok_and(|s| s.success()) && sent
    })
}

pub fn env_names(content: &str) -> Vec<&str> {
    content
        .lines()
        .filter_map(|s| {
            let (key, _) = s.split_once('=')?;
            let key = key.trim();
            Some(
                key.strip_prefix("export ")
                    .or_else(|| key.strip_prefix("export\t"))
                    .unwrap_or(key)
                    .trim_start(),
            )
        })
        .filter(|k| !k.is_empty() && !k.starts_with('#') && !k.contains(char::is_whitespace))
        .collect()
}
pub fn add_env(path: &Path, line: &str) -> Result<bool> {
    let mut text = read_optional(path)?.unwrap_or_default();
    let (key, _) = line.split_once('=').context("Expected KEY=value")?;
    if env_names(&text).contains(&key) {
        return Ok(false);
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n')
    }
    update_file(path, &format!("{text}{line}\n"))
}
pub(super) fn ensure_secret(cwd: &Path) -> Result<()> {
    for file in env_files(cwd)? {
        if env_names(&fs::read_to_string(file)?).contains(&"BETTER_AUTH_SECRET") {
            return Ok(());
        }
    }
    add_env(&cwd.join(".env"), &generate_secret())?;
    Ok(())
}
pub fn env_files(cwd: &Path) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    for item in fs::read_dir(cwd)? {
        let item = item?;
        let name = item.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".env") && name != ".env.example" && item.file_type()?.is_file() {
            files.push(item.path())
        }
    }
    files.sort();
    Ok(files)
}
pub fn detect_package_manager(cwd: &Path, agent: Option<&str>) -> &'static str {
    let pkg = package_info(cwd);
    for spec in [agent, pkg["packageManager"].as_str()]
        .into_iter()
        .flatten()
    {
        if let Some(pm) = ["npm", "pnpm", "bun", "yarn"]
            .into_iter()
            .find(|p| spec.split(['/', '@']).next() == Some(p))
        {
            return pm;
        }
    }
    for (file, pm) in [
        ("package-lock.json", "npm"),
        ("yarn.lock", "yarn"),
        ("pnpm-lock.yaml", "pnpm"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
        ("pnpm-workspace.yaml", "pnpm"),
        (".yarnrc.yml", "yarn"),
        (".yarnrc", "yarn"),
        ("bunfig.toml", "bun"),
    ] {
        if cwd.join(file).exists() {
            return pm;
        }
    }
    if pkg["workspaces"].get("nohoist").is_some() {
        "yarn"
    } else if pkg["workspaces"].get("catalog").is_some() {
        "bun"
    } else if pkg.get("pnpm").is_some() {
        "pnpm"
    } else {
        "npm"
    }
}
pub const FRAMEWORKS: &[(&str, &str, &[&str])] = &[
    (
        "astro",
        "astro",
        &[
            "astro.config.mjs",
            "astro.config.ts",
            "astro.config.js",
            "astro.config.cjs",
        ],
    ),
    ("remix", "@remix-run/server-runtime", &["remix.config.js"]),
    (
        "react-router-v7",
        "react-router",
        &["react-router.config.ts"],
    ),
    (
        "next",
        "next",
        &[
            "next.config.js",
            "next.config.ts",
            "next.config.mjs",
            ".next/server/next.config.js",
            ".next/server/next.config.ts",
            ".next/server/next.config.mjs",
        ],
    ),
    (
        "nuxt",
        "nuxt",
        &[
            "nuxt.config.js",
            "nuxt.config.ts",
            "nuxt.config.mjs",
            "nuxt.config.cjs",
        ],
    ),
    (
        "sveltekit",
        "@sveltejs/kit",
        &[
            "svelte.config.js",
            "svelte.config.ts",
            "svelte.config.mjs",
            "svelte.config.cjs",
        ],
    ),
    ("solid-start", "solid-start", &["app.config.ts"]),
    ("tanstack-start", "tanstack-start", &[]),
    ("hono", "hono", &[]),
    ("fastify", "fastify", &[]),
    ("express", "express", &[]),
    ("elysia", "elysia", &[]),
    ("nitro", "nitro", &["nitro.config.ts"]),
];
pub fn detect_framework(cwd: &Path) -> Option<&'static str> {
    FRAMEWORKS
        .iter()
        .find(|(_, p, _)| package_version(cwd, p).is_some())
        .or_else(|| {
            FRAMEWORKS
                .iter()
                .find(|(_, _, paths)| paths.iter().any(|p| cwd.join(p).is_file()))
        })
        .map(|t| t.0)
}
pub fn project_info(cwd: &Path, cfg: Option<&Config>) -> Value {
    // Build from an allowlist. No URLs, filenames, auth options or arbitrary plugin values.
    let deps = |packages: &[&str]| {
        packages
            .iter()
            .filter_map(|p| {
                package_version(cwd, p).map(|v| {
                    let version =
                        if semver::Version::parse(v.trim_start_matches(['^', '~'])).is_ok() {
                            v
                        } else {
                            "unknown".into()
                        };
                    json!({"name":p,"version":version})
                })
            })
            .collect::<Vec<_>>()
    };
    let config=cfg.map(|c|json!({"adapter":c.generator.adapter,"dialect":c.generator.dialect,"plugins":c.auth.plugins.iter().map(|p|p.id()).collect::<Vec<_>>()}));
    json!({"system":{"platform":std::env::consts::OS,"arch":std::env::consts::ARCH,"cpuCount":std::thread::available_parallelism().map_or(1,|n|n.get())},"runtime":{"name":"rust","cli":env!("CARGO_PKG_VERSION")},"packageManager":detect_package_manager(cwd,None),"frameworks":deps(&["astro","next","react","vue","nuxt","svelte","@sveltejs/kit","express","fastify","hono","react-router","solid-js","@builder.io/qwik"]),"databases":deps(&["pg","mysql2","better-sqlite3","mongodb","@prisma/client","drizzle-orm","kysely"]),"betterAuth":{"config":config,"packages":deps(&["better-auth"])}})
}
pub fn install_args(pm: &str, kind: &str, catalog: Option<&str>) -> Result<Vec<String>> {
    ensure!(
        matches!(pm, "npm" | "pnpm" | "yarn" | "bun"),
        "Invalid package manager"
    );
    let mut args = vec![if pm == "pnpm" {
        "add".into()
    } else {
        "install".into()
    }];
    if pm == "npm" {
        args.push("--force".into())
    }
    match kind {
        "prod" => {}
        "catalog" if pm == "pnpm" => {
            if let Some(n) = catalog {
                args.extend(["--save-catalog-name".into(), n.into()])
            } else {
                args.push("--save-catalog".into())
            }
        }
        "peer" if pm == "npm" => {}
        "peer" | "optional" | "dev" => args.push(if matches!(pm, "npm" | "pnpm") {
            format!("--save-{kind}")
        } else {
            format!("--{kind}")
        }),
        _ => bail!("Unsupported dependency flag"),
    }
    Ok(args)
}
pub const FIXED: &[&str] = &[
    "better-auth",
    "@better-auth/core",
    "@better-auth/api-key",
    "@better-auth/cimd",
    "@better-auth/drizzle-adapter",
    "@better-auth/electron",
    "@better-auth/expo",
    "@better-auth/i18n",
    "@better-auth/kysely-adapter",
    "@better-auth/mcp",
    "@better-auth/memory-adapter",
    "@better-auth/mongo-adapter",
    "@better-auth/oauth-provider",
    "@better-auth/passkey",
    "@better-auth/prisma-adapter",
    "@better-auth/redis-storage",
    "@better-auth/scim",
    "@better-auth/sso",
    "@better-auth/stripe",
    "@better-auth/telemetry",
    "@better-auth/test-utils",
];
pub fn upgrade_plan(pkg: &Value, target: &str) -> Result<Vec<(&'static str, Vec<String>)>> {
    let target = semver::Version::parse(target)?;
    let mut plan = vec![];
    for (dep, kind) in [("dependencies", "prod"), ("devDependencies", "dev")] {
        let mut packages = vec![];
        for name in FIXED {
            if let Some(v) = pkg[dep][*name].as_str()
                && let Ok(v) = semver::Version::parse(v.trim_start_matches(['~', '^']))
                && v < target
            {
                packages.push(format!("{name}@{target}"))
            }
        }
        if !packages.is_empty() {
            plan.push((kind, packages))
        }
    }
    Ok(plan)
}
fn resolve_executable(program: &str) -> PathBuf {
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("PATH") {
        let extensions = std::env::var("PATHEXT")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
        for dir in std::env::split_paths(&path).filter(|dir| !dir.as_os_str().is_empty()) {
            for ext in extensions
                .split(';')
                .map(str::trim)
                .filter(|ext| !ext.is_empty())
            {
                let candidate = dir.join(format!("{program}{ext}"));
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    program.into()
}

pub async fn upgrade(cwd: &Path, yes: bool) -> Result<()> {
    let plan = upgrade_plan(
        &serde_json::from_slice(&fs::read(cwd.join("package.json"))?)?,
        "1.7.32",
    )?;
    if plan.is_empty() {
        return Ok(());
    }
    confirm(yes, "upgrade Better Auth").await?;
    let pm = detect_package_manager(cwd, None);
    for (kind, deps) in plan {
        ensure!(
            Process::new(resolve_executable(pm))
                .args(install_args(pm, kind, None)?)
                .args(deps)
                .current_dir(cwd)
                .status()?
                .success(),
            "Package installation failed"
        )
    }
    Ok(())
}
#[derive(Args, Default)]
#[group(multiple = false)]
pub struct Mcp {
    #[arg(long)]
    pub cursor: bool,
    #[arg(long)]
    pub codex: bool,
    #[arg(long)]
    pub claude_code: bool,
    #[arg(long)]
    pub open_code: bool,
    #[arg(long)]
    pub manual: bool,
}
const REMOTE: &str = "https://mcp.better-auth.com/mcp";
pub fn merge_server(path: &Path, key: &str, name: &str, entry: Value) -> Result<()> {
    let mut cfg: Value =
        serde_json::from_str(&read_optional(path)?.unwrap_or_else(|| "{}".into()))?;
    let servers = cfg
        .as_object_mut()
        .context("Expected a JSON object")?
        .entry(key)
        .or_insert(json!({}))
        .as_object_mut()
        .context("Expected an object of servers")?;
    servers.insert(name.into(), entry);
    update_file(path, &(serde_json::to_string_pretty(&cfg)? + "\n"))?;
    Ok(())
}
pub fn setup_agent(path: &Path) -> Result<()> {
    merge_server(
        path,
        "mcpServers",
        "agent-auth",
        json!({"command":"npx","args":["-y","@auth/agent-cli","mcp"]}),
    )
}
fn mcp_succeeded(cursor: bool, status: std::process::ExitStatus) -> bool {
    // Explorer can return a nonzero status after handing a URI to its handler.
    status.success() || (cfg!(windows) && cursor)
}
pub fn setup_mcp(cwd: &Path, opts: Mcp) -> Result<()> {
    let entry = json!({"url":REMOTE});
    if opts.open_code {
        return merge_server(
            &cwd.join("opencode.json"),
            "mcp",
            "better-auth",
            json!({"type":"remote","url":REMOTE,"enabled":true}),
        );
    }
    if opts.manual {
        return merge_server(&cwd.join("mcp.json"), "mcpServers", "better-auth", entry);
    }
    let mut command = if opts.cursor {
        let data = base64::engine::general_purpose::STANDARD.encode(entry.to_string());
        let mut cmd = Process::new(if cfg!(windows) {
            "explorer.exe"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        });
        cmd.arg(format!(
            "cursor://anysphere.cursor-deeplink/mcp/install?name=better-auth&config={data}"
        ));
        cmd
    } else if opts.codex {
        let mut cmd = Process::new(resolve_executable("codex"));
        cmd.args(["mcp", "add", "better-auth", "--url", REMOTE]);
        cmd
    } else if opts.claude_code {
        let mut cmd = Process::new(resolve_executable("claude"));
        cmd.args(["mcp", "add", "--transport", "http", "better-auth", REMOTE]);
        cmd
    } else {
        println!("Use --cursor, --codex, --claude-code, --open-code or --manual for {REMOTE}");
        return Ok(());
    };
    ensure!(
        mcp_succeeded(opts.cursor, command.current_dir(cwd).status()?),
        "MCP setup failed"
    );
    Ok(())
}
pub async fn create_admin(cwd: &Path, cfg: &Config, args: Admin, yes: bool) -> Result<()> {
    ensure!(
        cfg.auth.plugins.iter().any(|p| p.id() == "admin"),
        "The admin plugin is required"
    );
    let db = open_db(cwd, cfg)?;
    let opts = Arc::new(cfg.auth.clone());
    let raw: Arc<dyn DbAdapter> = db.adapter(opts.clone())?;
    let adapter = better_auth_adapters::InternalAdapterImpl::new(raw.clone(), opts);
    if adapter
        .count_total_users(vec![])
        .await
        .map_err(|_| anyhow::anyhow!("Unable to inspect existing users"))?
        > 0
        && !args.force
    {
        confirm(yes, "create another admin").await?
    }
    let email = match args.email {
        Some(v) => v,
        None => prompt("Email", "create an admin", "--email").await?,
    }
    .to_lowercase();
    ensure!(better_auth_utils::is_valid_email(&email), "Invalid email");
    ensure!(!args.role.trim().is_empty(), "Role cannot be empty");
    ensure!(
        adapter.find_user_by_email(&email, false).await?.is_none(),
        "A user with this email already exists"
    );
    let password = if args.password_stdin {
        read_stdin_line()
            .await?
            .trim_end_matches(['\r', '\n'])
            .to_owned()
    } else {
        args.password
            .context("Pass --password or --password-stdin")?
    };
    let length = password.encode_utf16().count();
    let policy = &cfg.auth.email_and_password;
    ensure!(
        length >= policy.min_password_length.unwrap_or(8),
        "Password too short"
    );
    ensure!(
        length <= policy.max_password_length.unwrap_or(128),
        "Password too long"
    );
    let mut user: DbRecord = serde_json::from_str(args.data.as_deref().unwrap_or("{}"))?;
    user.shift_remove("id");
    user.insert("name".into(), args.name.into());
    user.insert("role".into(), args.role.into());
    user.insert("email".into(), email.into());
    user.insert("emailVerified".into(), (!args.no_email_verified).into());
    let mut account = DbRecord::new();
    account.insert("providerId".into(), "credential".into());
    account.insert(
        "password".into(),
        tokio::task::spawn_blocking(move || better_auth_crypto::hash_password(&password))
            .await??
            .into(),
    );
    run_with_transaction(&raw, || async {
        let user = adapter
            .create_user(
                user.clone(),
                UserProvisioningSource {
                    method: ValidateUserInfoMethod::Admin,
                    oauth: None,
                    sso: None,
                },
            )
            .await?;
        let mut account = account.clone();
        account.insert("userId".into(), user.id.clone().into());
        account.insert("accountId".into(), user.id.into());
        adapter.create_account(account).await?;
        Ok(())
    })
    .await?;
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
fn resolves_windows_cmd_shim() {
    // Isolate PATH changes in a child so other tests never observe them.
    if let Some(dir) = std::env::var_os("BA_TEST_SHIM") {
        let program = resolve_executable("codex");
        assert_eq!(program, PathBuf::from(dir).join("codex.cmd"));
        assert!(
            Process::new(program)
                .arg("test argument")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("codex.cmd"), "@echo off\r\nexit /b 0\r\n").unwrap();
    let output = Process::new(std::env::current_exe().unwrap())
        .arg("resolves_windows_cmd_shim")
        .env("BA_TEST_SHIM", dir.path())
        .env("PATH", dir.path())
        .env("PATHEXT", ".exe;.cmd")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[cfg(all(windows, test))]
#[test]
fn only_cursor_ignores_nonzero_explorer_status() {
    use std::os::windows::process::ExitStatusExt;
    let status = std::process::ExitStatus::from_raw(1);
    assert!(mcp_succeeded(true, status));
    assert!(!mcp_succeeded(false, status));
}
