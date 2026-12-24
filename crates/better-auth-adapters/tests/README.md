# Adapter test coverage

The integration target is `parity.rs`. Run all cases with `cargo test -p better-auth-adapters`. Each suite can also be filtered by module, for example `cargo test -p better-auth-adapters --test parity atomic::`.

| Rust suite | Upstream files | Coverage |
| --- | --- | --- |
| `suites/memory.rs` | `memory-adapter.test.ts` | All 29 named memory cases, SQLite joins, and uniqueness on update and commit |
| `suites/redis.rs` | `redis-storage.test.ts` | Mock client with GETDEL fallback, Lua command selection, SCAN, literal prefixes, TTL and failures. The trait uses unsigned integer seconds, so negative, fractional and nonfinite inputs cannot be supplied. |
| `suites/atomic.rs` | `core/src/db/adapter/factory.test.ts` | Real bundled SQLite with physical IDs, nullable columns, conditional writes, forced contention, races, affected counts and transaction tests |
| `suites/fields.rs` | `to-zod.test.ts`, `db.test.ts` | Runtime schema checks, input and output visibility, type validation, defaults and plugin schema isolation |
| `suites/migrations.rs` | `account-schema-compat.test.ts`, `get-migration.test.ts`, `get-migration-schema.test.ts`, `get-migration-unsafe-change.test.ts` | Live SQLite schema checks and migrations, dialect plans, populated-table guards, schema qualification, compound indexes and the upstream type matrix |
| `suites/internal.rs` | `db.test.ts`, `internal-adapter.test.ts`, `verification.test.ts`, `vetoed-verification.test.ts` | Core hook contracts, endpoint context, identity, OAuth, reservations, cleanup, token persistence and verification vetoes |
| `suites/secondary.rs` | `internal-adapter.test.ts`, `secondary-storage.test.ts`, `secondary-storage-errors.test.ts` | Cache lifecycle, rollback, hook races, expiry, audit retention, eviction, failures and redaction |

Several upstream scenarios cover layers outside the Rust adapter API. These tests do not execute HTTP endpoints, email delivery, plugin-specific cookie or header behavior, JavaScript type inference, Prisma/Kysely initialization, or a live PostgreSQL, MySQL, SQL Server or Redis server. Dialect tests supply catalog data and inspect generated SQL. The secondary storage trait returns strings, so cached objects are tested through JSON deserialization. The verification veto tests assert whether a value was stored or returned. They do not assert the caller's subsequent HTTP response or external effects.
