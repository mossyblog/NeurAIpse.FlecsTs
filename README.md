# NeurAIpse.FlecsTs (`@mossyblog/flecs-ts`)

Standalone TypeScript Entity Component System (ECS) runtime, PostgreSQL row-level-security storage adapter, core schema migrations, HTTP/SSE route helpers, pure cohort rules engine, RBAC security vertical slice, testing kits, and architectural ESLint rules.

## Installation (GitHub Packages)

Configure your consumer repository `.npmrc`:

```ini
@mossyblog:registry=https://npm.pkg.github.com
```

Install the package:

```bash
npm install @mossyblog/flecs-ts pg zod
```

## Subpath Exports

| Import Path | Contents |
| --- | --- |
| `@mossyblog/flecs-ts` | ECS engine (`createEcsEngine`), `defineSlice`, `Registry`, `Session`/`ReadSession`, `Query`, `extendVocabulary`, `versionComponent`, errors |
| `@mossyblog/flecs-ts/contracts` | All core & security Zod contracts, schemas, and `securityRoutes` |
| `@mossyblog/flecs-ts/contracts/core` | Neutral core contracts (`context`, `routes`, `watch`, `telemetry`, `security-catalogue`) |
| `@mossyblog/flecs-ts/contracts/security` | Security RBAC contracts & frozen `securityRoutes` map |
| `@mossyblog/flecs-ts/rules` | Pure three-valued cohort rule evaluator (`evaluate`, `ruleOutcome`, `normalizeInstant`) |
| `@mossyblog/flecs-ts/http` | Web Fetch HTTP router (`composeHttpRoutes`), `streamRoute`, `serveStream`, `withHttpTrace` |
| `@mossyblog/flecs-ts/security` | Standalone `securitySlice`, `securityVocabulary`, `securityComponents`, and security helpers |
| `@mossyblog/flecs-ts/security/cli` | Programmatic security seed & managed-access migration runners (`runSeedCli`, `runMigrateCli`, etc.) |
| `@mossyblog/flecs-ts/postgres` | `postgresAdapter`, `PostgresAdapter`, `openRuntimePool` |
| `@mossyblog/flecs-ts/migrations` | `migrationsDir` plus `listMigrations`, `readMigration`, `applyMigration`, `applyAllMigrations` |
| `@mossyblog/flecs-ts/testing` | In-memory policy test kit (`createTestEngine`, `Double`, `createMemoryPolicyStorage`, `memoryCommand`, `bindTestWorld`) |
| `@mossyblog/flecs-ts/testing/postgres` | Disposable Postgres integration test world (`createPostgresTestEngine`) |
| `@mossyblog/flecs-ts/lint` | Configurable ESLint boundary rules, migration inspector factories, and test-header inspector |

## Host Storage Extensions

Applications can attach transaction-scoped non-ECS Postgres storage hooks without adding domain code to FlecsTs:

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

Access is fail-closed: both `slice.extensions` declaration and `createEcsEngine({ extensionAccess })` authorization are required, and captured extension handles expire when their transaction closes.

## Core Migrations

Apply FlecsTs's 18 pinned core migrations in filename order before your application's own forward migrations:

```ts
import { applyAllMigrations } from "@mossyblog/flecs-ts/migrations";

await applyAllMigrations(adminClient, [appMigrationsDir]);
```

## Verification

```bash
npm run format:check
npm test
JARVIS_RUNTIME_URL=... JARVIS_ADMIN_URL=... npm run test:postgres
```
