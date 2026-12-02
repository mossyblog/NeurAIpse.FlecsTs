# NeurAIpse.FlecsTs (`@mossyblog/flecs-ts`)

Multi-tenant TypeScript Entity Component System (ECS) engine over PostgreSQL Row-Level Security (RLS), paired with pushed-down SQL queries, audit history, Server-Sent Event (SSE) watch streams, idempotency receipts, an optional RBAC security slice, a pure cohort rule evaluator, a Web Fetch HTTP router, testing harnesses, and architectural ESLint rules.

All entity data and durability live in PostgreSQL; application instances stay stateless so multiple processes or serverless invocations can serve any tenant safely.

## Installation

Configure your project's `.npmrc` to resolve the `@mossyblog` scope from GitHub Packages:

```ini
@mossyblog:registry=https://npm.pkg.github.com
```

Authenticate (`//npm.pkg.github.com/:_authToken=...` in user `~/.npmrc`, or `NODE_AUTH_TOKEN` in CI), then install `@mossyblog/flecs-ts` alongside `pg` and `zod`:

```bash
npm install @mossyblog/flecs-ts pg zod
```

## PostgreSQL Setup & Core Migrations

`@mossyblog/flecs-ts` ships a standalone baseline SQL migration `migrations/001_flecs_core.sql` (`@mossyblog/flecs-ts/migrations`) that creates the `flecs` schema (`entities`, `tags`, `components`, `edges`, `pair_values`, `entity_history`, `memberships`, `features`, `resource_grants`, `receipts`, `stream_views`, `stream_events`, `stream_heads`, `stream_cursors`, `durable_events`), sequence `flecs.entity_creation_ordinal`, forced RLS policies, `flecs.bump_stream_visibility()`, `flecs.security_superuser_actors()`, `flecs.security_membership_add(uuid)` / `flecs.security_membership_remove(uuid)` (SQLSTATEs `FS001`–`FS003`), and the `flecs_provisioner` `NOLOGIN` role with `REVOKE ALL ... FROM PUBLIC`.

Before running migrations on a PostgreSQL 16+ database:

1. Create the restricted runtime role:

```sql
CREATE ROLE flecs_runtime LOGIN PASSWORD '<runtime-password>'
  NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
```

2. Apply `migrations/001_flecs_core.sql` in `LC_ALL=C` filename order **before** any application-specific migrations, using a privileged migration role (`applyAllMigrations` executes statements individually so future forward migrations using `CREATE/DROP INDEX CONCURRENTLY` run cleanly outside wrapping `BEGIN`/`COMMIT` transactions):

```ts
import { applyAllMigrations } from "@mossyblog/flecs-ts/migrations";
import { Pool } from "pg";

const adminPool = new Pool({ connectionString: process.env.FLECS_ADMIN_URL });
await applyAllMigrations(adminPool, [appMigrationsDir]);
```

Or apply from shell with `psql -v ON_ERROR_STOP=1 -f "$migration"` in `LC_ALL=C` order.

> **Default physical identifiers:** Out of the box, FlecsTs uses the `flecs` SQL schema, `flecs_runtime` / `flecs_provisioner` database roles, transaction-local `flecs.tenant_id` / `flecs.actor_id` settings (`openRuntimePool` verifies `current_user = 'flecs_runtime'` with `NOSUPERUSER` and `NOBYPASSRLS`, defaulting pool max to `FLECS_POOL_MAX` or `10`), and refusal SQLSTATEs `FS001`–`FS003`. Programmatic APIs accept any `pg.Pool` or connection string directly; the built-in Postgres test engine and security CLIs read `FLECS_ADMIN_URL` and `FLECS_RUNTIME_URL` from the environment by default.

### Custom PostgreSQL Schema and Role Mapping

Host applications integrating FlecsTs into an existing database schema or non-default role naming can pass an optional `db?: PostgresSchemaConfig` object (`{ schema?, runtimeRole?, provisionerRole?, gucPrefix?, refusalSqlStates? }`):

- **`schema`** (default `"flecs"`): target schema for all 15 ECS/security tables, sequence, and PL/pgSQL functions.
- **`runtimeRole`** (default `"flecs_runtime"`): restricted `NOSUPERUSER NOBYPASSRLS` application role enforced by `openRuntimePool`.
- **`provisionerRole`** (default `"flecs_provisioner"`): `NOLOGIN` owner of `security_membership_add` / `security_membership_remove`.
- **`gucPrefix`** (default equals `schema`, `"flecs"` when omitted): prefix for `<gucPrefix>.tenant_id` and `<gucPrefix>.actor_id` transaction settings.
- **`refusalSqlStates`** (default `["FS001", "FS002", "FS003"]`): custom 5-character SQLSTATE codes mapped to `AccessError("forbidden")` by `membershipAdmin`.

Every SQL identifier is validated against `/^[a-z_][a-z0-9_]{0,62}$/` and every SQLSTATE against `/^[A-Z0-9]{5}$/` (`resolvePostgresSchema` throws `InvariantError` on invalid input). Pass the same `db` object across migrations, pool setup, adapter construction, and security CLIs (or pass `--schema`, `--runtime-role`, `--guc-prefix` to `runSeedCli` / `runMigrateCli`):

```ts
import { applyAllMigrations } from "@mossyblog/flecs-ts/migrations";
import {
  openRuntimePool,
  postgresAdapter,
  type PostgresSchemaConfig,
} from "@mossyblog/flecs-ts/postgres";
import { Pool } from "pg";

const db: PostgresSchemaConfig = {
  schema: "acme",
  runtimeRole: "acme_runtime",
  provisionerRole: "acme_provisioner",
  gucPrefix: "acme",
  refusalSqlStates: ["AC001", "AC002", "AC003"],
};

// 1. Render and apply core migration into schema `acme` (before app migrations)
const adminPool = new Pool({ connectionString: process.env.FLECS_ADMIN_URL });
await applyAllMigrations(adminPool, [appMigrationsDir], db);

// 2. Open restricted pool for `acme_runtime` and bind adapter queries to `acme`
const runtimePool = await openRuntimePool(process.env.FLECS_RUNTIME_URL!, { db });
const storage = postgresAdapter({ pool: runtimePool, verifyIdentity, db });
```

Internal ECS SQL statements are automatically rewritten via `rewriteSchemaSql` / `bindSchemaClient` when `!resolved.isDefault`, while host `PostgresAdapterConfig.extensions` callbacks receive the underlying transaction client unchanged so queries against host tables are never modified. For manual SQL rendering (for example, writing rendered DDL to disk), call `renderMigrationSql(sql, db)` from `@mossyblog/flecs-ts/migrations`.

## Quick Start

### 1. Define a Reviewed Component Catalogue

Policy-enforced engines validate every component at registration against a `VocabularyCatalog`. If you also mount `securitySlice`, extend `securityVocabulary` using `extendVocabulary`:

```ts
import { extendVocabulary, type ApprovedComponent } from "@mossyblog/flecs-ts";
import { securityVocabulary } from "@mossyblog/flecs-ts/security";
import { z } from "zod";

export const taskComponents = Object.freeze({
  Title: Object.freeze({
    schema: z.string().trim().min(1).max(200),
    units: "text",
    description: "Short display headline for a work item",
    contexts: Object.freeze(["Task tracker", "Project milestone"]),
  }),
  Priority: Object.freeze({
    schema: z.number().int().min(1).max(5),
    units: "1-5 priority tier",
    description: "Scheduling priority rank",
    contexts: Object.freeze(["Task queue", "Support triage"]),
  }),
} satisfies Record<string, ApprovedComponent>);

export const appVocabulary = extendVocabulary(
  securityVocabulary,
  taskComponents,
);
```

### 2. Define Contracts & a Vertical Slice

Declare HTTP contracts once with `defineRoute` (`@mossyblog/flecs-ts/contracts/core`), and author each vertical slice against `@mossyblog/flecs-ts`:

```ts
import { z } from "zod";
import { defineRoute, commonErrors } from "@mossyblog/flecs-ts/contracts/core";
import { defineSlice, sliceRoute } from "@mossyblog/flecs-ts";
import { taskComponents } from "./vocabulary";

export const taskRoutes = Object.freeze({
  save: defineRoute({
    name: "tasks.save",
    method: "POST",
    path: "/api/tasks",
    permission: "tasks.save",
    idempotent: true,
    body: z.object({ title: z.string().min(1), priority: z.number().int() }).strict(),
    successStatus: 201,
    response: z.object({ id: z.string().uuid() }).strict(),
    errors: { ...commonErrors, idempotency_conflict: 409 },
  }),
});

export const tasksSlice = defineSlice({
  name: "tasks",
  permissions: [
    { action: "tasks.save", label: "Save tasks", feature: "tasks.enabled" },
  ],
  definitions: (registry) => ({
    task: registry.tag("Task"),
    title: registry.component("Title", taskComponents.Title.schema, {
      description: taskComponents.Title.description,
      secondUse: taskComponents.Title.contexts[1],
      units: taskComponents.Title.units,
      contexts: taskComponents.Title.contexts,
    }),
    priority: registry.component("Priority", taskComponents.Priority.schema, {
      description: taskComponents.Priority.description,
      secondUse: taskComponents.Priority.contexts[1],
      units: taskComponents.Priority.units,
      contexts: taskComponents.Priority.contexts,
    }),
  }),
  guards: (defs) => [
    ({ mutation }) =>
      mutation.type === "create" ||
      (mutation.type === "addTag" && mutation.tag === defs.task) ||
      (mutation.type === "setComponent" &&
        (mutation.component === defs.title || mutation.component === defs.priority)),
  ],
  setup(ctx) {
    const trySave = (
      context: Parameters<typeof ctx.command>[0],
      input: { title: string; priority: number },
      key: string,
    ) =>
      ctx.command(
        context,
        {
          permission: "tasks.save",
          feature: "tasks.enabled",
          command: taskRoutes.save.name,
          key,
          input,
          checkInput: async () => true,
          checkResult: async () => true,
        },
        async (session) => {
          const entity = session.create();
          entity.add(ctx.definitions.task);
          entity.set(ctx.definitions.title, input.title);
          entity.set(ctx.definitions.priority, input.priority);
          return { id: entity.id };
        },
      );

    ctx.routes(
      sliceRoute(taskRoutes.save, async (http) =>
        http.respond(await trySave(http.context, http.body, http.idempotencyKey)),
      ),
    );
    return { trySave };
  },
});
```

### 3. Compose the Engine & HTTP Handler

```ts
import { createEcsEngine } from "@mossyblog/flecs-ts";
import { composeHttpRoutes } from "@mossyblog/flecs-ts/http";
import { openRuntimePool, postgresAdapter } from "@mossyblog/flecs-ts/postgres";
import { securitySlice } from "@mossyblog/flecs-ts/security";

const pool = await openRuntimePool(process.env.FLECS_RUNTIME_URL!);

const engine = createEcsEngine({
  storage: postgresAdapter({
    pool,
    verifyIdentity: async (bearerToken) => {
      // Verify the bearer token with your IdP and return the actor UUID (or null).
      return verifyJwtAndReturnActorId(bearerToken);
    },
  }),
  vocabulary: appVocabulary,
  modules: [securitySlice, tasksSlice],
}).seal();

// Standard Web Fetch handler `(request: Request) => Promise<Response>`
export const handleRequest = composeHttpRoutes(engine.routes(), {
  authenticate: engine.authenticate,
});
```

Any Web Fetch runtime (Node `http` bridge, Bun, Deno, Cloudflare/Fastly workers, serverless functions) can serve `handleRequest(request)`.

### 4. Test Without and With Postgres

```ts
import { createTestEngine } from "@mossyblog/flecs-ts/testing";

const world = createTestEngine({
  slices: [tasksSlice],
  vocabulary: appVocabulary,
  actors: { alice: ["tasks.save"], bob: [] },
  features: ["tasks.enabled"],
});

const created = await world.call("alice", "POST", "/api/tasks", {
  key: crypto.randomUUID(),
  body: { title: "Ship release", priority: 1 },
});
```

For real RLS, locking, and receipt verification against PostgreSQL, replace `createTestEngine` with `createPostgresTestEngine` from `@mossyblog/flecs-ts/testing/postgres` (passing `runtimeUrl`/`adminUrl` or setting `FLECS_RUNTIME_URL`/`FLECS_ADMIN_URL`, plus optional `db?: PostgresSchemaConfig`).

## Host Storage Extensions

Applications can expose transaction-scoped non-ECS Postgres storage hooks (for example, append-only telemetry logs in an application schema) without modifying `@mossyblog/flecs-ts`:

```ts
import { createEcsEngine, defineSlice } from "@mossyblog/flecs-ts";
import { postgresAdapter } from "@mossyblog/flecs-ts/postgres";

const mySlice = defineSlice({
  name: "auditConsumer",
  extensions: ["auditLog"],
  definitions: () => ({}),
  setup: (ctx) => ({
    tryRead: (context, options) =>
      ctx.read(context, options, async (session) => {
        const auditLog = ctx.extension<{ query(): Promise<unknown[]> }>(
          session,
          "auditLog",
        );
        return auditLog ? auditLog.query() : [];
      }),
  }),
});

const storage = postgresAdapter({
  pool,
  verifyIdentity,
  extensions: {
    auditLog: (scope) => ({
      query: async () => (await scope.client.query("SELECT 1")).rows,
    }),
  },
});

const engine = createEcsEngine({
  storage,
  modules: [mySlice],
  extensionAccess: { auditLog: ["auditConsumer"] },
}).seal();
```

Access is fail-closed: both `slice.extensions` on the slice definition and `extensionAccess` on `createEcsEngine` must list the extension name and slice, and captured extension handles reject calls after the transaction commits or rolls back.

## Security RBAC Slice & Operator CLIs

Mount `securitySlice` (`@mossyblog/flecs-ts/security`) to replace static permission arrays in `flecs.memberships` with ECS-managed Subjects, Roles, Cohorts, Ordered Access Rules, Opt-in/Opt-out Choices, Direct Holds, Delegation Ceilings, and `/api/security/*` administration endpoints.

To wire operator CLIs in your host repository, pass your composed engine factory (`SecurityEngineBuilder`) to `@mossyblog/flecs-ts/security/cli` so every permission declared by your host slices is present in the catalogue:

```ts
import { runSeedCli } from "@mossyblog/flecs-ts/security/cli";
import { buildMyAppEngine } from "./engine";

process.exitCode = await runSeedCli(
  process.argv.slice(2),
  process.env,
  { log: console.log, error: console.error },
  buildMyAppEngine,
);
```

See [docs/security-seed.md](docs/security-seed.md) and [docs/security-migrate.md](docs/security-migrate.md) for bootstrapping Superusers and migrating legacy permission arrays.

## Architectural Lint Rules

`@mossyblog/flecs-ts/lint` exports configurable ESLint rules (`createEcsBoundaryRule`, `createModuleBoundaryRule`, `ecsVocabulary`) and SQL/test inspectors (`createMigrationInspector`, `createCoreMigrationInventory`, `coreMigrationInventory`, `inspectTestHeaders`, `ticketIdPattern`) so host applications can enforce the same slice isolation and storage boundaries:

```js
import {
  createEcsBoundaryRule,
  createModuleBoundaryRule,
  ecsVocabulary,
  securityFeatureNames,
} from "@mossyblog/flecs-ts/lint";
```

## Subpath Exports

| Import Path | Contents |
| --- | --- |
| `@mossyblog/flecs-ts` | `createEcsEngine`, `defineSlice`, `Registry`, `Session`/`ReadSession`, `Query`, `extendVocabulary`, `versionComponent`, errors |
| `@mossyblog/flecs-ts/contracts` | All core and security Zod contracts, schemas, and `securityRoutes` |
| `@mossyblog/flecs-ts/contracts/core` | Neutral core route/context/watch/telemetry/catalogue schemas (`defineRoute`, `commonErrors`) |
| `@mossyblog/flecs-ts/contracts/security` | Security RBAC schemas, route contracts, and frozen `securityRoutes` table |
| `@mossyblog/flecs-ts/rules` | Pure three-valued cohort rule evaluator (`evaluate`, `ruleOutcome`, `normalizeInstant`) |
| `@mossyblog/flecs-ts/http` | Web Fetch HTTP router (`composeHttpRoutes`), `sliceRoute`, `streamRoute`, `serveStream`, `streamResponse`, `withHttpTrace` |
| `@mossyblog/flecs-ts/security` | Standalone `securitySlice`, `securityVocabulary`, `securityComponents`, and security helpers |
| `@mossyblog/flecs-ts/security/cli` | Programmatic security bootstrap & managed-access migration CLIs (`runSeedCli`, `seedSecurity`, `runMigrateCli`, `migrateTenant`, `rollbackMigration`) |
| `@mossyblog/flecs-ts/postgres` | `postgresAdapter`, `PostgresAdapter`, `openRuntimePool`, `maxChildOfDepth`, `PostgresSchemaConfig`, `ResolvedPostgresSchema`, `defaultPostgresSchema`, `resolvePostgresSchema`, `rewriteSchemaSql`, `bindSchemaClient` |
| `@mossyblog/flecs-ts/migrations` | `migrationsDir`, `listMigrations`, `readMigration`, `applyMigration`, `applyAllMigrations`, `renderMigrationSql`, `splitSqlStatements`, `MigrationSchemaConfig`, `MigrationSqlClient` |
| `@mossyblog/flecs-ts/testing` | In-memory policy test kit (`createTestEngine`, `Double`, `createMemoryPolicyStorage`, `memoryCommand`, `bindTestWorld`, `readEvents`, `superuserActorsOf`) |
| `@mossyblog/flecs-ts/testing/postgres` | Disposable Postgres integration test kit (`createPostgresTestEngine`) |
| `@mossyblog/flecs-ts/lint` | Configurable ESLint rules, SQL migration inspector factory, and test-header inspector |

## Documentation Map

| Guide | Topic |
| --- | --- |
| [ecs.md](ecs.md) | Execution model, vocabulary rules, public API catalogue, queries, caching, HTTP/SSE, telemetry, and Postgres RLS contract |
| [docs/modules.md](docs/modules.md) | Step-by-step guide to building vertical slices on `@mossyblog/flecs-ts` |
| [docs/architecture/ecs-core.md](docs/architecture/ecs-core.md) | Engine internals & architectural decisions (D1–D12) |
| [docs/specs/security-module.md](docs/specs/security-module.md) | Security RBAC slice specification & HTTP routes |
| [docs/security-seed.md](docs/security-seed.md) | Bootstrapping a tenant's first Superuser (`security/cli`) |
| [docs/security-migrate.md](docs/security-migrate.md) | Migrating legacy membership permission arrays to managed security (`security/cli`) |
| [AGENTS.md](AGENTS.md) | Engineering, migration, lint, and verification rules for contributors to this repository |

## Local Development & Verification

```bash
npm run format:check
npm test
FLECS_RUNTIME_URL=... FLECS_ADMIN_URL=... npm run test:postgres
```
