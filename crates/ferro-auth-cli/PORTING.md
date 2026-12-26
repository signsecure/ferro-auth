# FerroAuth CLI

Install with `cargo install ferro-auth-cli`. In a new project directory, run these commands to create a configuration, preview SQL and apply the initial SQLite migration.

```sh
ferro-auth-cli init --yes
ferro-auth-cli generate --dry-run
ferro-auth-cli migrate --yes
ferro-auth-cli check schema
```

The default setup writes `auth.json` and adds a secret to `.env` if the project environment files do not already define one. Keep these secrets out of version control. The CLI uses this configuration for its own commands. Configure the server separately using its [environment variables](../ferro-auth-server/README.md#environment-variables).

Use `generate --help` to see dialect and output options. The available adapters are `sql` (also called `kysely`), `drizzle`, `prisma`, `seaorm` and `auth-config` for Rust configuration.

The default device login and MCP URLs are placeholders under `.invalid`. Supply your own `login --server-url` and configure your MCP client with a real endpoint. The `upgrade` command targets JavaScript packages in `package.json`. Use Cargo to update Rust dependencies.

## Modules

- [lib](src/lib.rs) exports the command, configuration and generator APIs. [main](src/main.rs) parses arguments, handles cancellation and sets the process exit code.
- [config](src/config.rs) loads declarative JSON, supports relative configuration inheritance and builds FerroAuthOptions with schema extensions.
- [generators](src/generators/mod.rs) dispatches generators, compiles SQL with the adapters crate and emits Rust auth options and SeaORM models.
- [drizzle](src/generators/drizzle.rs) generates tables, columns, references, indexes and relations.
- [prisma](src/generators/prisma.rs) generates and updates model blocks, including back-relations, index names and schema warnings.
- [commands](src/commands/mod.rs) handles generate, migrate, check, init, secret and info, previews changes and updates files.
- [project](src/commands/project.rs) covers system reports, framework detection, package managers, upgrades to the upstream package version, MCP and agent configuration, environment files and admin creation.
- [device](src/commands/device.rs) handles login and logout.
- [scaffold](src/scaffold.rs) supplies database, import and plugin configuration helpers.

## Plugin schemas

The [built-in schemas](src/plugin_schemas.json) match the tables of the Rust plugins. These plugin options change them:

| Plugin | Option | Effect |
|---|---|---|
| `organization` | `teams.enabled` | Adds `team`, `teamMember`, `session.activeTeamId` and `invitation.teamId` |
| `organization` | `dynamicAccessControl.enabled` | Adds `organizationRole` |
| `last-login-method` | `storeInDatabase` | Adds `user.lastLoginMethod` |
| `stripe` | `organization.enabled` | Adds `organization.stripeCustomerId` |
| `stripe` | `subscription.enabled` | `false` removes `subscription`, which is included by default |
| `username` | `displayUsername` | `false` removes `user.displayUsername` |
| `two-factor` | `twoFactorTable` | Renames the `twoFactor` table |

Use the plugin id `oauth-device-authorization` instead of `device-authorization` for the device flow of the OAuth provider. It has two more columns.

Supply an explicit `schema` for custom plugins and other variants. It replaces the built-in tables of the plugin, except for `admin`, where it is merged, and the options above then have no effect. A plugin with no database fields can declare `"schema": {}`. The boolean `secondaryStorage` flag models the presence of secondary storage for schema generation. SeaORM emits index comments for migration authors and uses explicit relation variants when several foreign keys reference the same target.

For admin creation, `--password-stdin` reads one line and preserves spaces in the password. The user and credential account are created in one transaction.

## Integration boundaries

The Rust CLI uses JSON or programmatic FerroAuthOptions. It does not execute JavaScript, TypeScript modules, AST transforms or framework build hooks. Init prompts for the app name and accepts flags for other settings. The generated Rust config includes basic URL and password settings and references the environment for its secret. Application-specific plugins and database wiring require application code. Live migrations, schema checks and admin creation use SQLite. Prisma merging recognizes one-line and multiline model blocks. It is not a full Prisma parser.

Tests cover all 30 [upstream snapshots](tests/snapshots). They use the upstream `twoFactor` and `passkey` columns, since Rust adds `twoFactor.lastTotpStep` and makes `passkey.credentialID` unique. The [schema parity tests](tests/cases/schema_parity.rs) compare the built-in schemas with the real plugin crates and check a database migrated by the CLI. Drizzle comparisons normalize whitespace, trailing commas, pure annotations and import order. Prisma comparisons normalize whitespace and equivalent single-column unique declarations, then require byte-identical output when merging into the existing snapshot. The SQL snapshot is compared through SQLite. Some upstream interactive, package installation, configuration loader, migration and command error scenarios have no exact Rust equivalents in this suite.

## Test file mapping

The [integration harness](tests/integration.rs) registers 281 Rust tests. Windows also runs two unit tests for executable resolution and Explorer exit handling. Some tests cover several inputs. The counts describe Rust test functions and do not imply one-to-one parity with upstream assertions.

| Upstream file under `packages/cli` | Rust module | Tests |
|---|---|---:|
| `test/ai.test.ts` | [ai.rs](tests/cases/ai.rs) | 3 |
| `src/commands/init/utility/auth-config.test.ts` | [auth_config.rs](tests/cases/auth_config.rs) | 5 |
| `test/check.test.ts` | [check.rs](tests/cases/check.rs) | 1 |
| `test/check-package-managers.test.ts` | [check_package_managers.rs](tests/cases/check_package_managers.rs) | 8 |
| `src/commands/check.test.ts` | [command_check.rs](tests/cases/command_check.rs) | 5 |
| `test/create-admin.test.ts` | [create_admin.rs](tests/cases/create_admin.rs) | 13 |
| `src/commands/init/utility/database.test.ts` | [database.rs](tests/cases/database.rs) | 14 |
| `src/commands/init/utility/env.test.ts` | [env.rs](tests/cases/env.rs) | 5 |
| `test/exit-codes.test.ts` | [exit_codes.rs](tests/cases/exit_codes.rs) | 3 |
| `src/commands/init/utility/framework.test.ts` | [framework.rs](tests/cases/framework.rs) | 13 |
| `test/generate.test.ts` | [generate.rs](tests/cases/generate.rs) | 48 |
| `test/generate-all-db.test.ts` | [generate_all_db.rs](tests/cases/generate_all_db.rs) | 29 |
| `test/get-config.test.ts` | [get_config.rs](tests/cases/get_config.rs) | 34 |
| `src/commands/init/utility/imports.test.ts` | [imports.rs](tests/cases/imports.rs) | 10 |
| `test/info.test.ts` | [info.rs](tests/cases/info.rs) | 7 |
| `test/init.test.ts` | [init.rs](tests/cases/init.rs) | 3 |
| `test/install-dependencies.test.ts` | [install_dependencies.rs](tests/cases/install_dependencies.rs) | 18 |
| `test/interactive.test.ts` | [interactive.rs](tests/cases/interactive.rs) | 3 |
| `test/login.test.ts` | [login.rs](tests/cases/login.rs) | 2 |
| `test/mcp.test.ts` | [mcp.rs](tests/cases/mcp.rs) | 2 |
| `test/migrate.test.ts` | [migrate.rs](tests/cases/migrate.rs) | 3 |
| `test/migrate-cli.test.ts` | [migrate_cli.rs](tests/cases/migrate_cli.rs) | 1 |
| `test/package-info.test.ts` | [package_info.rs](tests/cases/package_info.rs) | 2 |
| `src/commands/init/utility/plugin.test.ts` | [plugin.rs](tests/cases/plugin.rs) | 40 |
| `test/secret.test.ts` | [secret.rs](tests/cases/secret.rs) | 1 |
| `test/upgrade.test.ts` | [upgrade.rs](tests/cases/upgrade.rs) | 4 |
| None | [schema_parity.rs](tests/cases/schema_parity.rs) | 4 |
