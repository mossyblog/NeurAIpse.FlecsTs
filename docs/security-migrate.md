# Migrating Legacy Tenants to Managed Security (`@mossyblog/flecs-ts/security/cli`)

`@mossyblog/flecs-ts/security/cli` includes a dry-run planner, atomic per-actor migrator, and rollback engine (`migrateTenant`, `runMigrateCli`, `rollbackMigration`) to transition existing tenants from static `flecs.memberships.permissions` arrays (for example `{docs.save, docs.read}`) to RBAC-managed security (`{security.managed}`).

Before running migration tooling:
1. Seed an active Superuser for the tenant using [docs/security-seed.md](security-seed.md).
2. Ensure `security.enabled` is `true` in `flecs.features` for the tenant (this tool never flips `security.enabled`).
3. Supply your host application's `SecurityEngineBuilder` (`(pool, verifyIdentity, db?) => EcsEngine`) so `engine.permissionCatalogue()` includes every action declared by your host domain slices.

## CLI Wrapper & Programmatic Usage

### CLI Wrapper in a Host Application

```ts
// bin/security-migrate.ts
import { runMigrateCli, type SecurityEngineBuilder } from "@mossyblog/flecs-ts/security/cli";
import { buildMyAppEngine } from "../src/engine";

const buildEngine: SecurityEngineBuilder = (pool, verifyIdentity, db) =>
  buildMyAppEngine(pool, verifyIdentity, db);

process.exitCode = await runMigrateCli(
  process.argv.slice(2),
  process.env,
  { log: (line) => console.log(line), error: (line) => console.error(line) },
  buildEngine,
);
```

### Programmatic API

- `migrateTenant(options, { adminUrl, runtimeUrl }, observe?, buildEngine)` (`options.db?: PostgresSchemaConfig`)
- `rollbackMigration({ mode: "rollback", report, tenant?, db? }, { adminUrl })`
- `runMigrateCli(argv, env, out, buildEngine?, db?)`

If you deploy FlecsTs under a custom PostgreSQL schema or role name (see [README.md](../README.md#custom-postgresql-schema-and-role-mapping)), pass `--schema <name>`, `--runtime-role <name>`, and `--guc-prefix <name>` (in plan, `--apply`, or `--rollback` modes), or pass `db?: PostgresSchemaConfig` programmatically and forward `db` to `postgresAdapter` inside your `SecurityEngineBuilder`.

## How Migration Works

```text
Legacy membership:  {docs.save, docs.read}   -->   {security.managed}  (admin compare-and-set, written last)
Managed ECS graph:  (none)                   -->   Subject "Migrated <actor>"
                                                   + Receives -> "Legacy permissions <digest> (2)"
                                                     Grants -> docs.save, docs.read
```

1. **Container repair first (`security.containers.repair`):** Ensures the four protected path segments (`Security`, `Security::Subject`, `Security::Role`, `Security::Permission`) are live and tagged `Container` before writing any roles or Subjects.
2. **One role per distinct permission set:** Distinct permissions are deduplicated and sorted in UTF-16 order (`roleOf`), generating a deterministic role keyed by SHA-256 digest (up to `256` grants per role). Actors holding `{}` receive a Subject with no role.
3. **One Subject per legacy member:** Missing members receive a new Subject labelled `Migrated <actorId>`; members who already have a live Subject retain it and receive the legacy role assignment.
4. **Verification before flip:** Before rewriting an actor's membership row from its legacy array to `{security.managed}`, the migrator asks the engine's `managedPolicy` resolver what permissions that actor effectively holds under the target state. Only an **exact set match** (no accidental extra roles, cohorts, or suspension mismatches) flips the membership row. Otherwise the actor stays safely on its legacy array and is recorded as `failed`.
5. **Durable `0600` rollback report:** Every `--apply` run writes the initial `0600` report file before modifying the database and atomically updates status (`planned` -> `flipped` / `failed`) via rename so `--rollback` can restore previous arrays in exact stored order.

## Workflow Steps

### 1. Dry Run (Default)

Reads tenant state and prints roles, actor plans, any `blocked:` items, and any `warning:` findings without writing to the database (exits `1` if any blocker exists):

```sh
export FLECS_ADMIN_URL='postgres://<admin role>:<password>@<host>:5432/<database>'
export FLECS_RUNTIME_URL='postgres://flecs_runtime:<password>@<host>:5432/<database>'
node dist/bin/security-migrate.js --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --report plan.json
```

### 2. Apply (`--apply --report <new-file>`)

Writes the report exclusively (`O_EXCL`, mode `0600`; never overwrites an existing file), repairs containers if needed, registers/saves roles and Subject assignments via `flecs_runtime`, and flips verified memberships via admin SQL:

```sh
node dist/bin/security-migrate.js --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --apply --report migrate-report.json
```

### 3. Rollback (`--rollback <report-file>`)

Requires only `FLECS_ADMIN_URL` (plus `--schema`/`--runtime-role`/`--guc-prefix` or `db` if targeting a custom schema). Restores each `flipped` (or interrupted `flipping`) actor whose membership row still equals `{security.managed}` back to its exact stored legacy permission array. Actors that are no longer members (offboarded) are never re-created, and rows modified away from `{security.managed}` are left untouched and reported:

```sh
node dist/bin/security-migrate.js --rollback migrate-report.json
```

## Blockers & Warnings

A single blocker aborts `--apply` before writing the report file or mutating the database:

| Blocker Reason | Resolution |
| --- | --- |
| `the tenant has no Superuser` | Seed a Superuser first ([docs/security-seed.md](security-seed.md)). |
| `no Superuser of the tenant has a security.managed membership` | Finish/resume the bootstrap seed so the acting Superuser holds `{security.managed}`. |
| `<actor> holds P, which no slice declares, so no role can grant it` | Declare `P` on one of your engine slices or remove stale `P` from SQL before migrating. |
| `<actor> holds security.bootstrap` | Complete or clean up the in-flight seed capability before migrating. |
| `<actor> holds N permissions, more than the 256 a role may grant` | Split permissions across roles manually first. |
| `<actor> has a Subject whose state is suspended / unresolved` | Lift suspension or repair Subject state before migrating. |
| `<actor> is a Superuser Subject whose membership is a legacy array` | Set that Superuser's membership row to `{security.managed}` or adjust roles explicitly. |
| `feature security.enabled is disabled / not set` | Enable `security.enabled` in `flecs.features`. |

**Warnings:**
- **Order-dependent cohorts (`findOrderDependentCohorts`):** Warns when any cohort lists an `include` rule before an `exclude` rule, highlighting that FlecsTs cohort evaluation uses **exclusion-wins** semantics (`@mossyblog/flecs-ts/rules`) rather than first-match-wins.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean dry-run (`planned` with 0 blockers), `complete` apply, or clean `--rollback`. |
| `1` | Refusal, one or more blockers during dry run, `incomplete` apply, or rollback with unexplained skipped rows. |
| `2` | Invalid arguments or missing/unparseable environment URLs (`--tenant` required unless `--rollback`, `--apply` requires `--report`). |

## Crash Recovery Summary

| Interrupted Point | Next Action |
| --- | --- |
| Before report creation | Fix cause and re-run `--apply` with the same or new `--report` path. |
| During ECS role/Subject creation or between actors | Start a fresh `--apply --report next-run.json` with the same `--actor`; idempotency keys (`digest`-keyed) replay cleanly and previously unflipped actors complete. Roll back with each report in reverse order if needed. |
| Mid-flip (`flipping` status in report) | Either re-run `--apply` (which skips already `{security.managed}` actors) or run `--rollback <report>` (which checks `{security.managed}` compare-and-set before restoring). |
