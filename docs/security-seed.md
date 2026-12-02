# Bootstrapping a Tenant's First Superuser (`@mossyblog/flecs-ts/security/cli`)

`@mossyblog/flecs-ts/security/cli` provides a fail-closed, crash-safe bootstrap mechanism to grant an initial tenant its first **Superuser** — the seed actor allowed to manage Subjects, Roles, Cohorts, Holds, and Delegation Ceilings over the security HTTP routes ([docs/specs/security-module.md](specs/security-module.md)).

Because nothing exposed over public HTTP routes is permitted to mint the first Superuser in an unseeded tenant, seeding runs out-of-band using privileged admin database credentials alongside the restricted runtime role.

## Programmatic & CLI Integration

Host applications compose their own slices (including `securitySlice` from `@mossyblog/flecs-ts/security`) and pass a `SecurityEngineBuilder` callback (`(pool, verifyIdentity, db?) => EcsEngine`) so the CLI runs `security.bootstrap.tryGenerateSeed` against the full application engine:

### CLI Wrapper in a Host Application

```ts
// bin/security-seed.ts
import { runSeedCli, type SecurityEngineBuilder } from "@mossyblog/flecs-ts/security/cli";
import { buildMyAppEngine } from "../src/engine";

const buildEngine: SecurityEngineBuilder = (pool, verifyIdentity, db) =>
  buildMyAppEngine(pool, verifyIdentity, db);

process.exitCode = await runSeedCli(
  process.argv.slice(2),
  process.env,
  { log: (line) => console.log(line), error: (line) => console.error(line) },
  buildEngine,
);
```

### Programmatic Invocation

```ts
import { seedSecurity } from "@mossyblog/flecs-ts/security/cli";

const report = await seedSecurity(
  {
    tenant: "3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21",
    actor: "7bd6208f-4a8c-498a-b906-f6a43b282985",
    name: "Initial Owner",
    recover: false,
    // Optional: target a custom schema/role/GUC prefix (see README.md)
    // db: { schema: "acme", runtimeRole: "acme_runtime", gucPrefix: "acme" },
  },
  {
    adminUrl: process.env.FLECS_ADMIN_URL!,
    runtimeUrl: process.env.FLECS_RUNTIME_URL!,
  },
  buildMyAppEngine,
);
```

Omit `buildEngine` to use `defaultSecurityEngine`, which composes `securitySlice` with `securityVocabulary` alone and forwards `db` to `postgresAdapter`.

## Environment & Flags (`runSeedCli`)

| Requirement / Option | Source | Purpose |
| --- | --- | --- |
| `FLECS_ADMIN_URL` | Environment | Privileged Postgres role able to write `flecs.memberships` / `flecs.features` and execute `flecs.security_superuser_actors()`. Never falls back to runtime. |
| `FLECS_RUNTIME_URL` | Environment | Restricted `flecs_runtime` URL (`NOSUPERUSER`, `NOBYPASSRLS`, validated via `openRuntimePool`). |
| `--tenant <uuid>` | CLI arg (required) | Target tenant UUID. |
| `--actor <uuid>` | CLI arg (required) | External identity actor UUID to appoint as Superuser. |
| `--name <text>` | CLI arg (optional) | Display label for the Subject (1–200 chars, default `"Superuser"`). |
| `--recover` | CLI flag (optional) | Explicitly assert the tenant has zero active Superusers before recreating/restoring a Superuser Subject. |
| `--schema <name>` | CLI arg (optional) | Override the target PostgreSQL schema (`db.schema`, default `"flecs"`). |
| `--runtime-role <name>` | CLI arg (optional) | Override the restricted runtime role (`db.runtimeRole`, default `"flecs_runtime"`). |
| `--guc-prefix <name>` | CLI arg (optional) | Override the GUC prefix (`db.gucPrefix`, defaults to `--schema` or `"flecs"`). |
| Migration `001_flecs_core.sql` | Database | Must be applied (`<schema>.security_superuser_actors()` is required). |

Example CLI invocation:

```sh
export FLECS_ADMIN_URL='postgres://<admin role>:<password>@<host>:5432/<database>'
export FLECS_RUNTIME_URL='postgres://flecs_runtime:<password>@<host>:5432/<database>'
node dist/bin/security-seed.js --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --actor 7bd6208f-4a8c-498a-b906-f6a43b282985 --name "Initial Owner"
```

Expected output on first run:

```text
changed: enabled feature security.enabled
changed: granted membership {security.bootstrap} to 7bd6208f-4a8c-498a-b906-f6a43b282985
changed: created the Superuser Subject of 7bd6208f-4a8c-498a-b906-f6a43b282985 (command security.bootstrap)
changed: replaced membership {security.bootstrap} with {security.managed}: the capability is spent
security:seed seeded (tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21)
```

Supply each flag at most once; repeated flags, `--force`, `--security-only`, or invalid PostgreSQL identifiers on `--schema`/`--runtime-role`/`--guc-prefix` fail immediately with exit code `2`.

### Custom Schema & Role Mapping (`db?: PostgresSchemaConfig`)

If your database deploys FlecsTs under a custom schema or role name (see [README.md](../README.md#custom-postgresql-schema-and-role-mapping)), pass `--schema`, `--runtime-role`, and `--guc-prefix` on the CLI, pass `db?: PostgresSchemaConfig` via `SeedOptions` / `runSeedCli(..., db)`, and forward `db` inside your `SecurityEngineBuilder` to `postgresAdapter({ pool, verifyIdentity, db })`. CLI flags override matching properties on a programmatic `db` object passed to `runSeedCli`.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `seeded`, `resumed` (finished a partially completed run), or `already-seeded` (tenant already has a Superuser). |
| `1` | Refusal or database/engine failure after connecting (no partial bootstrap capability left on refusal unless Superuser status cannot be ruled out). |
| `2` | Invalid arguments or missing/identical database URLs detected before connecting. |

## Three-Step Protocol & Crash Recovery

Under a session-level PostgreSQL advisory lock (`hashtextextended('<gucPrefix>.security.seed:<tenant>', 0)`, default `'flecs.security.seed:<tenant>'`, 60s timeout), the seed executes three separate transactions:

1. **Admin capability grant:** Ensures `security.enabled` exists (`enabled = true` if missing; explicit `false` is never overwritten) and grants `--actor` the temporary membership `{security.bootstrap}`.
2. **Runtime ECS bootstrap:** Authenticates `--actor` via an ephemeral in-process secret and invokes `security.bootstrap.tryGenerateSeed` (`security.bootstrap` command), creating/protecting the 4 `Container` segments (`Security`, `Security::Subject`, `Security::Role`, `Security::Permission`), `Security::Root`, the `Superuser` role, and the active `Subject` linked with `Receives`.
3. **Admin spend:** Atomically compare-and-sets `--actor`'s membership from `{security.bootstrap}` to `{security.managed}` only while `flecs.security_superuser_actors()` confirms `--actor` is active.

Decision table before step 1:

| Active Superusers | `--actor`'s Membership | Action |
| --- | --- | --- |
| None | Absent, `{}`, or `{security.bootstrap}` | Runs steps 1–3 (`seeded`) |
| None | Any other permission array | Refuses (exit `1`, never overwrites existing member rights) |
| Only `--actor` | Exactly `{security.bootstrap}` | Runs step 3 only (`resumed`) |
| One or more (other than resumed) | Any | No-op (`already-seeded`, exit `0`); warns if stale `{security.bootstrap}` or `<4` protected containers |

Re-running is idempotent after any crash point. If step 2 fails before creating the Superuser, the seed restores `--actor`'s previous membership state before exiting `1`.

## Refusals & Troubleshooting

| Diagnostic Message | Cause & Fix |
| --- | --- |
| `FLECS_ADMIN_URL is required` | Set `FLECS_ADMIN_URL` with admin credentials (or pass `adminUrl` programmatically). |
| `same role and database` | `FLECS_ADMIN_URL` and `FLECS_RUNTIME_URL` point to the same role; use distinct admin vs runtime (`flecs_runtime`) roles. |
| `may not write memberships and features` | Admin URL lacks write privileges (`INSERT`/`UPDATE` on `<schema>.memberships` and `<schema>.features`). |
| `must be the restricted <runtimeRole> role` | Runtime URL is a schema owner, superuser, or has `BYPASSRLS`; connect as `flecs_runtime` (or your configured `runtimeRole`). |
| `<schema>.security_superuser_actors() is missing` | Apply core migration `001_flecs_core.sql` first (rendered with `db` if using a custom schema). |
| `already holds other permissions` | `--actor` already holds non-bootstrap permissions; choose another actor or adjust SQL first. |
| `feature security.enabled is disabled` | Enable `security.enabled` explicitly in `<schema>.features` before re-running. |
| `--recover is only for a tenant with no Superuser` | Tenant already has a live Superuser; drop `--recover`. |
| `another seed of tenant ... is running` | Concurrent seed holds the tenant advisory lock beyond 60s. |

## Recovery & Container Protection

- **Lost Superuser (`--recover`):** When every Superuser in a tenant has been archived/lost, passing `--recover` re-tags/restores the four protected container segments (`Security`, `Security::Subject`, `Security::Role`, `Security::Permission`), creates or restores `--actor`'s clean Subject, and links `Superuser` — refusing if another Superuser is already active or if an existing archived container would revive old Superusers automatically.
- **Unprotected legacy containers:** On `already-seeded`, `seedSecurity` inspects container protection count (`countProtectedContainers`). If fewer than 4 segments carry the `Container` tag, it prints a warning directing operators to call `POST /api/security/maintenance/containers` (`security.containers.repair`) or run `npm run security:migrate-managed`.

## SQL Verification

```sql
BEGIN;
SELECT set_config('flecs.tenant_id', '<tenant-uuid>', true);
SELECT actor_id FROM flecs.security_superuser_actors();
COMMIT;

SELECT actor_id, permissions
  FROM flecs.memberships
 WHERE tenant_id = '<tenant-uuid>' AND actor_id = '<actor-uuid>';
```
