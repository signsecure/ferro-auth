<p align="center">
  <img src="https://raw.githubusercontent.com/signsecure/ferro-auth/main/assets/icon.svg" width="96" height="96" alt="">
</p>

<h1 align="center">FerroAuth</h1>

<p align="center"><strong>Authentication and authorization for Rust applications</strong></p>

<p align="center">
  <a href="https://github.com/signsecure/ferro-auth/actions/workflows/ci.yml"><img src="https://github.com/signsecure/ferro-auth/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/ferro-auth"><img src="https://img.shields.io/crates/v/ferro-auth.svg" alt="crates.io"></a>
  <a href="https://docs.rs/ferro-auth"><img src="https://docs.rs/ferro-auth/badge.svg" alt="API documentation"></a>
  <a href="https://github.com/signsecure/ferro-auth/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-5745d6.svg" alt="MIT license"></a>
</p>

Mount sign-up, sign-in and session routes in Axum, or call the same endpoints directly from Rust. Start with email and password. Add passkeys, social sign-in, two-factor authentication or organization roles as your application grows.

[Run the example](#try-a-protected-route) · [Embed in Axum](#add-ferroauth-to-an-axum-app) · [Server guide](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-server/README.md) · [API reference](https://docs.rs/ferro-auth) · [Crate directory](#crate-directory)

## Try a protected route

Use a recent stable Rust toolchain with edition 2024 support and a C compiler for bundled SQLite. On Debian or Ubuntu, install `build-essential`, `pkg-config` and `libssl-dev` for the native build dependencies.

```sh
git clone https://github.com/signsecure/ferro-auth.git
cd ferro-auth
cargo run -p ferro-auth --example axum_session
```

When you see `Listening on http://127.0.0.1:3000`, open a second terminal. The [example](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth/examples/axum_session.rs) keeps accounts in memory and generates a new secret on each run. Restart it to reset the demo.

### Bash

```bash
base=http://127.0.0.1:3000
curl -i "$base/me"     # 401 Unauthorized

jar=$(mktemp)
curl -fsS -c "$jar" -o /dev/null "$base/api/auth/sign-up/email" \
  -H "Origin: $base" -H 'Content-Type: application/json' \
  -d '{"name":"Ada","email":"ada@example.com","password":"local-demo-only"}'
curl -fsS -b "$jar" "$base/me"
rm -f "$jar"
```

<details>
<summary>PowerShell</summary>

```powershell
$base = 'http://127.0.0.1:3000'
$body = @{ name = 'Ada'; email = 'ada@example.com'; password = 'local-demo-only' }
Invoke-RestMethod "$base/api/auth/sign-up/email" -Method Post -Headers @{ Origin = $base } `
  -ContentType 'application/json' -Body ($body | ConvertTo-Json) -SessionVariable demo | Out-Null
Invoke-RestMethod "$base/me" -WebSession $demo
```

</details>

You should see **`Hello, Ada!`**. Sign-up sets a session cookie. The `AuthSession` extractor checks that cookie before running the handler and returns `401` if the request has no valid session. The example defines `/me` itself. FerroAuth serves its routes under `/api/auth`.

## Add FerroAuth to an Axum app

```sh
cargo add ferro-auth@0.1 axum@0.8
cargo add tokio@1 --features macros,rt-multi-thread,net
```

Create a single instance at startup and share it between the auth routes and your handlers. This router expects a stable `FERRO_AUTH_SECRET` and your public origin in `FERRO_AUTH_URL`, for example `https://app.example.com`.

```rust
use axum::{Router, routing::get};
use ferro_auth::{FerroAuthOptions, ferro_auth};
use ferro_auth::integrations::axum::{AuthSession, ferro_auth_router};

async fn me(AuthSession(session): AuthSession) -> String {
    format!("Hello, {}!", session.user.name)
}

pub async fn app() -> Result<Router, Box<dyn std::error::Error>> {
    let mut options = FerroAuthOptions {
        secret: Some(std::env::var("FERRO_AUTH_SECRET")?),
        base_url: Some(std::env::var("FERRO_AUTH_URL")?.into()),
        ..Default::default()
    };
    options.email_and_password.enabled = Some(true);
    let auth = ferro_auth(options);
    auth.context().await?;

    Ok(Router::new()
        .route("/me", get(me))
        .with_state(auth.clone())
        .merge(ferro_auth_router(auth)))
}
```

- **Serving requests.** Use [Axum connection info](https://docs.rs/ferro-auth/latest/ferro_auth/integrations/axum/) to pass the peer address for rate limiting. Configure trusted proxies if you deploy behind a reverse proxy.
- **Persistence.** The default adapter stores data in memory. Add `ferro-auth-adapters`, open a `SqliteAdapter`, run `db.migrate(&options).await?` with the plugins enabled, then build with `FerroAuthBuilder::new(options).sqlite(db).build()`. See the [server implementation](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-server/src/auth_factory.rs).
- **Configuration.** Add [ferro-auth-core](https://docs.rs/ferro-auth-core) for nested option types. Keep a randomly generated secret in your deployment's secret store. Configure delivery callbacks for email verification and password resets.

## Standalone server and CLI

```sh
cargo install ferro-auth-server
cargo install ferro-auth-cli
ferro-auth-cli --help
```

The [server guide](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-server/README.md) covers startup, SQLite persistence and enabled plugins. The binary captures email and SMS in memory. **Keep test mode off on any shared or public server.** It exposes controls for reading messages, promoting users and resetting the database.

Use the [CLI guide](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-cli/PORTING.md) for project setup, schema generation and SQLite migrations. For enterprise identity, see [SSO setup](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-sso/README.md) and [SCIM provisioning](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-scim/README.md).

## Crate directory

| Area | API references |
| --- | --- |
| Authentication | [ferro-auth](https://docs.rs/ferro-auth), [ferro-auth-core](https://docs.rs/ferro-auth-core), [ferro-auth-crypto](https://docs.rs/ferro-auth-crypto), [ferro-auth-utils](https://docs.rs/ferro-auth-utils) |
| Storage and clients | [ferro-auth-adapters](https://docs.rs/ferro-auth-adapters), [ferro-auth-client](https://docs.rs/ferro-auth-client), [ferro-auth-i18n](https://docs.rs/ferro-auth-i18n), [ferro-auth-telemetry](https://docs.rs/ferro-auth-telemetry) |
| Sign-in and authorization | [ferro-auth-plugins-auth](https://docs.rs/ferro-auth-plugins-auth), [ferro-auth-plugins-org](https://docs.rs/ferro-auth-plugins-org), [ferro-auth-plugins-web](https://docs.rs/ferro-auth-plugins-web), [ferro-auth-access](https://docs.rs/ferro-auth-access) |
| OAuth and identity providers | [ferro-auth-oauth2](https://docs.rs/ferro-auth-oauth2), [ferro-auth-social-providers](https://docs.rs/ferro-auth-social-providers), [ferro-auth-oauth-provider](https://docs.rs/ferro-auth-oauth-provider), [ferro-auth-cimd](https://docs.rs/ferro-auth-cimd), [ferro-auth-mcp](https://docs.rs/ferro-auth-mcp) |
| Integrations | [ferro-auth-passkey](https://docs.rs/ferro-auth-passkey), [ferro-auth-api-key](https://docs.rs/ferro-auth-api-key), [ferro-auth-sso](https://docs.rs/ferro-auth-sso), [ferro-auth-scim](https://docs.rs/ferro-auth-scim), [ferro-auth-stripe](https://docs.rs/ferro-auth-stripe) |
| Tools | [ferro-auth-cli](https://docs.rs/ferro-auth-cli), [ferro-auth-server](https://docs.rs/ferro-auth-server) |

## Compatibility and limits

FerroAuth is a Rust port of [Better Auth at `7c1e9f9`](https://github.com/better-auth/better-auth/tree/7c1e9f9e669d0637004d2711d5866a10ab3d9916). The [Bun suite](https://github.com/signsecure/ferro-auth/blob/main/compat-tests/README.md) exercises selected HTTP and Web Crypto flows against the Rust server. When migrating, plan for the `FERRO_AUTH_*` environment variables, `ferro-auth.*` cookies and different key derivation labels. Existing sessions may require a fresh sign-in.

- Runtime storage includes memory and SQLite. Generating PostgreSQL or MySQL schemas does not install runtime drivers. Redis secondary storage requires a `RedisClient` implementation.
- SAML encrypted assertions and Single Logout are unsupported. The [SSO test map](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-sso/TESTS.md) describes supported flows.
- The Rust workspace omits the Expo and Electron bridges.

## Development

From the repository root, run the Rust checks and the live HTTP suite. Bun starts a local server for the tests.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
cargo test --workspace
cargo build -p ferro-auth-server
cd compat-tests
bun test
```

Maintainers can preview the release with [PowerShell](https://github.com/signsecure/ferro-auth/blob/main/scripts/publish-crates.ps1) (`./scripts/publish-crates.ps1 -DryRun`) or [Bash](https://github.com/signsecure/ferro-auth/blob/main/scripts/publish-crates.sh) (`bash scripts/publish-crates.sh --dry-run`). Both verify the three crates with no internal dependencies with `cargo publish --dry-run` and package the others without compiling the archives. Omitting the dry-run flag publishes unpublished versions.

## License

[MIT](https://github.com/signsecure/ferro-auth/blob/main/LICENSE). Portions derived from Better Auth, copyright © 2024–2026 Better Auth Contributors.
