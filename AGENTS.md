# AGENTS.md — NeurAIpse.FlecsTs Engineering & Workflow Rules

## Boundaries & Packages
- **`@mossyblog/flecs-ts`** owns the neutral TypeScript ECS runtime (`src/ecs/`), PostgreSQL storage adapter (`src/postgres/`), core `flecs.*` SQL migrations (`migrations/`), neutral & security contracts (`src/contracts/`), pure rules engine (`src/rules/`), HTTP/SSE route & trace helpers (`src/http/`), RBAC security vertical slice (`src/security/`), security bootstrap/migration CLIs (`src/cli/`), in-memory & Postgres testing kits (`src/testing/`), and reusable lint governance rules (`lint/`).
- **Zero application/domain logic:** Never add application-specific vertical slices, domain vocabularies, domain HTTP routes, or non-ECS tables inside `src/` or `migrations/`. Host applications define their own slices, vocabularies, and non-ECS Postgres storage via `PostgresAdapterConfig.extensions` and `createEcsEngine({ extensionAccess })`.
- **Never stage `.DS_Store` or auth tokens.**

## Database Migrations
- **Append-only migrations:** `migrations/*.sql` is immutable once applied (`lint/migration-inventory.mjs` pins SHA-256 checksums for every applied migration). Add new forward migrations instead of rewriting historical files.
- **Online DDL:** Keep `CREATE/DROP INDEX CONCURRENTLY` in standalone non-transactional migrations executed statement-by-statement.
- **No domain tables:** `migrations/` owns the neutral `flecs.*` physical tables and security provisioning schema only. Application schemas live in host repositories (or map core tables into an existing schema via `db?: PostgresSchemaConfig`).

## State Store, Slices & Lint
- **Design of record:** `docs/architecture/ecs-core.md` and `docs/modules.md`.
- **One state model:** One `TxStateStore` per attempt, one `StagedView` per `Session`; read gateway flushes dirty staged prefix first.
- **Public surface parity:** `src/index.ts` exports must match `moduleApi` + `platformApi` in `lint/module-boundary.mjs`.
- **Code limits & style:** `eslint.config.mjs` enforces `max-lines: 400` (non-blank/non-comment) and `max-lines-per-function: 80` on `src/**/*.ts`, non-CRUD naming on `src/contracts/**` and `src/security/**`, `noInlineConfig: true`, `@typescript-eslint/no-non-null-assertion`, `curly: all`, and `@intent`/`@guards` JSDoc headers on every `test()`/`it()` in `tests/`.

## Verification
- Unit, typecheck, build, lint & fixture suites: `npm test`
- Formatting check: `npm run format:check`
- Postgres integration (`--test-concurrency=1`, non-owner `flecs_runtime` role): `npm run test:postgres`
