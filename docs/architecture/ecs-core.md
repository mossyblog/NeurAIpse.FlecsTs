# ECS Core Architecture: Decisions D1–D12

This document specifies the internal architecture of `@mossyblog/flecs-ts` (`src/ecs/`, `src/postgres/`, `src/security/`, `src/index.ts`, and `lint/`).

Core architectural invariant: vertical slices never touch storage directly. Slices stage mutations on a transaction-scoped `Session`, read through a `ReadSession`, and every write traverses a single validation -> guard -> state store -> history -> observer pipeline.

---

## Decisions

### D1 — One `TxStateStore` per Transaction Attempt

- One `TxStateStore` (`src/ecs/state-store.ts`, `state-access.ts`, `state-components.ts`, `state-entities.ts`) owns all hydrated entity facts for a single attempt; no module-level `WeakMap` holds transaction state.
- **Applied view + staged overlay:** `TxStateStore` holds the applied state (storage snapshots merged with mutations already processed during the current flush), tracking `fresh` (created in this attempt), `destructed`, completeness markers (`tagsAll`, `componentsAll`, `edgesAll`), pair values, and per-entity readability verdicts (`mayReadSource`). `Session` lays staged pending writes over the store via `StagedView` (`src/ecs/staged-view.ts`).
- **One `absent` sentinel:** Missing values on a `fresh` entity denote empty; on a non-fresh entity they denote "not hydrated" unless that part is marked complete.
- **`invalidateReads()` vs `reset()`:** `lockEntities()` calls `invalidateReads()`, dropping non-fresh hydrated state while preserving `fresh`, `destructed`, and `SessionEntity` object identity so tracked handles re-hydrate in place. `reset()` runs only between retry attempts.
- **Cascade eviction (`markDestructed()`):** Destructing an entity removes its subtree and incoming hydrated edges in place, matching `ON DELETE CASCADE` in Postgres.

### D2 — One Mutation Core (`MutationCore` + `CommandEffects` + `FlushJournal`)

- Every write passes through `MutationCore` (`src/ecs/mutation-core.ts`, `core-context.ts`, `entity-ops.ts`, `destruct-ops.ts`, `effect-ops.ts`) as typed `Mutation` or `Effect` records (`create`, `createNamed`, `setComponent`, `initializeComponent`, `removeComponent`, `setPair`, `removePair`, `addTag`, `removeTag`, `addEdge`, `removeEdge`, `setName`, `archive`, `restore`, `destruct`, `emit`, `publishView`, `enqueue`, `invalidateVisibility`).
- Processing order per staged item: **validate -> no-op check (D6) -> guard (D12) -> apply to `TxStateStore` -> queue `entity_history` op -> queue observer event**.
- Writes coalesce per key into one net `StorageFlushBatch` executed per flush point via `storage.flushBatch`.
- **`FlushJournal`** (`src/ecs/flush-journal.ts`) gates history ops and `OnAdd` events on actual storage insertion (`addedTags`, `initializedComponents`, `addedEdges`, `archived`, `restored`) so lost `INSERT ... ON CONFLICT DO NOTHING` races never record false history or observer events.
- **`CommandEffects`** (`src/ecs/command-effects.ts`) collects guard requirements (`requirePublication(view)`, `requireVisibilityInvalidation()`) for verification when the attempt finishes.

### D3 — Read-Your-Writes Gateway (`StorageReadGateway`)

- Every storage read (`loadEntities`, `query`, `aggregate`, `matchTargets`, `queryPairs`, `pairTargets`, `getPair`, `hasResourceAccess`, `entityExists`, `lookup`, `history`, `childIds`, `typeEntries`, pre-delete snapshots) passes through `StorageReadGateway` (`src/ecs/read-gateway.ts`).
- Before executing a storage query or scan during an open flush, pre-read hooks (`onBeforeRead`) flush any pending already-guarded prefix batch (`writePrefix`) so SQL reads always reflect earlier staged operations.
- Guards, observers, `checkInput`, `checkResult`, and read callbacks all inspect the unified attempt state.

### D3b — Flush Ordering & Observer Bounds

- Staged ops run strictly in issue order. Each op applies to `TxStateStore` only after passing slice guards.
- **`OnRemove`** fires **before** the removal applies to storage/store, observing pre-removal component/edge state.
- **`OnAdd` / `OnSet`** create flush points so prefix writes land before observer callbacks inspect storage.
- Observers receive an open `Session`; any mutations staged by an observer flush before the outer flush resumes. Observer recursion depth is bounded at `32` (`InvariantError` on overflow).
- Term matching for observers (`src/ecs/observer-match.ts`) runs in memory against the attempt store (evaluating own and `IsA`-inherited terms) rather than re-querying SQL.

### D4 — Staging & Deferral

- Imperative Flecs `defer_begin` / `defer_end` is superseded by `Session` staging + `session.flush()`.
- Slice systems (`ctx.system`) and pipelines (`ctx.pipeline` / `ctx.runPipeline`) receive a `Session` and automatically flush staged writes when each system returns.

### D5 — Identity, Creation Ordering & Named Paths

- Entity IDs are client-allocated canonical lowercase UUIDs. Physical ordering relies on database `creation_ordinal`, allocated in staged insertion order (`generate_subscripts` in Postgres; primary-key UTF-16 sorting is reserved for locks and updates).
- `session.create({ path, parent })` / `session.lookup(path)` use race-safe `createNamedEntity` segment upsert (`ON CONFLICT`), re-using existing segments without re-guarding and translating races into `EntityPathConflictError`.

### D6 — Uniform Mutation Semantics

- `add(component)` inserts default schema values only when absent (`initializeComponent`: `OnAdd` only if inserted, never `OnSet`).
- `set(component)` emits `OnAdd` if previously absent, then `OnSet`.
- `ChildOf` replacement atomically evaluates `guard(removeEdge(old))` + `guard(addEdge(new))`, fires pre-write `OnRemove(old)`, and gates history/`OnAdd(new)` on parent transition.
- True no-ops (idempotent tag add, same-name `setName`, archiving already-archived, removing absent entries) short-circuit with zero guard calls, history ops, or observer events.
- `IsA` cycle checks (`src/ecs/inheritance.ts`) execute **after** guards so denied actors learn nothing about graph topology.

### D7 — Filtered Reads & Inheritance Parity

- Authorized reads (`src/ecs/authorize-read.ts`, `row-filter.ts`) filter inaccessible subjects, `IsA` ancestors, and wildcard targets uniformly across `load`, `query`, `aggregate`, `matchTargets`, `queryPairs`, `history`, `lookup`, `targets`, and `children`.
- **Hidden is indistinguishable from missing:** Inaccessible entities answer as absent or throw `AccessError("not_found")` without extra storage lookups beyond existence/grant evaluation.
- **Flecs inheritance order:** Depth-first pre-order across `IsA` bases in creation order, stopping any branch at an unreadable base. PostgreSQL recursive query CTEs and in-memory evaluators (`src/testing/memory-query-eval.ts`) share the exact same traversal order.
- Under `PostgresAdapter` (`capabilities.sqlGrantFiltering: true`), `flecs.resource_grants` checks execute inside SQL (`src/postgres/query-sql.ts`, `query-traversal.ts`) so keyset pages and `count()`/`aggregate()` remain exact.

### D8 — Fail-Closed Storage Contracts & Host Extensions

- `assertStorageAdapter` and `assertStorageContract` (`src/ecs/storage-contract.ts`) verify every required method and capability (`sqlGrantFiltering`, `streamJournal`, `durableEvents`, `featureFlags`, `operationAccess`, `membershipAdmin`, `extensions`) at bind / first transaction time, listing any gaps in a single `InvariantError`.
- Expired transaction handles reject subsequent calls cleanly after transaction exit (`scopedStorage` in `src/postgres/storage.ts`).
- **Host storage extensions:** Non-ECS host tables integrate via `PostgresAdapterConfig.extensions` and are exposed to slices only when doubly allowlisted on `slice.extensions` and `createEcsEngine({ extensionAccess })` (`src/ecs/slice-host.ts`).

### D9 — Single Public Surface

- `src/index.ts` exports only the slice authoring API (`moduleApi` in `lint/module-boundary.mjs`) and host composition-root helpers (`platformApi`).
- Slices never import internal engine modules (`state-store`, `mutation-core`, `transaction`, etc.) or `postgres`; host build scripts enforce this via `@mossyblog/flecs-ts/lint` (`lint/ecs-boundary.mjs`, `lint/module-boundary.mjs`, `fixtures/lint/architecture.mjs`, `module-architecture.mjs`).

### D10 — Typed Error Taxonomy

- `src/ecs/errors.ts`: `AccessError(code)` for policy/visibility errors (concealing hidden entities as `not_found`), `ValidationError` / Zod errors for caller input issues (`400`), `EntityPathConflictError` (`409`), `StorageConflict` (transient `40P01` deadlocks and `entity_history` `23505` races, `409`), `RetryCommand` (lock-wait scope change retry), and `InvariantError` for programmer/contract violations (`500`).

### D11 — Strict Size & Cohesion Limits

- `eslint.config.mjs` enforces `max-lines: 400` (non-blank/non-comment) and `max-lines-per-function: 80` across `src/**/*.ts`, with an empty allowlist.
- Core responsibilities stay decoupled across small single-purpose modules (`state-store.ts`, `store-reads.ts`, `read-gateway.ts`, `mutation-core.ts`, `entity-ops.ts`, `destruct-ops.ts`, `effect-ops.ts`, `flush-journal.ts`, `session.ts`, `engine.ts`, `engine-workspace.ts` in `src/ecs/`; `adapter.ts`, `policy.ts`, `receipts.ts`, `storage-*.ts`, `flush-*.ts`, `query-*.ts` in `src/postgres/`).

### D12 — Ownership-Scoped Guards & Protected Containers

- Mutations are authorized strictly by ownership rather than global OR across slices (`src/ecs/guard-ownership.ts`, `guard-ownership-ledger.ts`):
  - Component/tag/relationship writes consult only the registering slice's guards.
  - Entity-level writes (`destruct`, `archive`, `restore`, `rename`, `emit`, `ChildOf`/`IsA`) require approval from **every** slice owning any tag or component attached to the entity (shared definitions such as `Version` marked via `shareDefinition` defer to the entity's owners).
  - Unowned entity-creation/effect writes (`create`, `enqueue`, `invalidateVisibility`) are decided by the **attributable slice** (the command issuer or the slice that registered the firing system/observer).
  - **Protected parents (`protectChildren`):** Marking a container tag with `protectChildren(tag)` ensures `ChildOf` edge mutations targeting entities carrying that tag can only be staged by and approved by the guardian slice alongside child owners.
  - `extraGuards` passed to `createEcsEngine({ guards })` remain strictly AND-only restrictions after slice grants.

---

## Source Layout

| Directory / Entry | Responsibility |
| --- | --- |
| `src/index.ts` | Curated public module API + engine composition root exports |
| `src/ecs/` | `Registry`, `TxStateStore`, `MutationCore`, `StorageReadGateway`, `Session`/`ReadSession`, `Workspace`, `EcsEngine`, guards, queries, schedules, telemetry, errors |
| `src/postgres/` | `PostgresAdapter`, schema/role binding (`PostgresSchemaConfig`), RLS `SET LOCAL` runner, `FOR NO KEY UPDATE` locks, UTF-16 sorted batched SQL flushes, query compiler, stream journal, `flecs_provisioner` bridge |
| `src/contracts/` | Shared neutral HTTP/SSE/telemetry contracts + RBAC security route contracts |
| `src/rules/` | Pure zero-I/O three-valued cohort rules evaluator |
| `src/http/` | Web Fetch router (`composeHttpRoutes`), SSE stream pump, W3C tracing |
| `src/security/` | Built-in RBAC vertical slice (`securitySlice`) + `managedPolicy` resolver |
| `src/cli/` | Security bootstrap (`seedSecurity`) & legacy permission migration (`migrateTenant`, `rollbackMigration`) engines |
| `src/testing/` | In-memory policy test double & HTTP/SSE harness (`createTestEngine`, `createPostgresTestEngine`) |
| `migrations/` | Core `flecs.*` baseline PostgreSQL migration (`001_flecs_core.sql`) and any append-only forward migrations |
| `lint/` | Configurable AST boundary, vocabulary, SQL migration, and test-header lint rules |

## Known Design Boundaries

- **`extraGuards` surface:** Engine-level `createEcsEngine({ guards })` helpers remain lower-level (`Guard`) restrictions, while slice guards use the structured `GuardContext` surface.
- **`managedPolicy` & `membershipAdmin`:** Reserved for `@mossyblog/flecs-ts/security`'s `securitySlice`; domain slices authorize through guards, `checkInput`, `checkResult`, and `ctx.read`.
- **Authorized read push-down scope:** Public `read.query(...)` handles push filters and SQL grant checks down automatically; custom read logic inspects loaded handles via `read.hasResourceAccess(id, permission)` or slice-owned owner components.
