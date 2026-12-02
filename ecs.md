# FlecsTs Runtime & API Reference

`@mossyblog/flecs-ts` provides a TypeScript, PostgreSQL-backed, multi-tenant Entity Component System (ECS) runtime whose vocabulary (entity, component, tag, relationship, pair, `Wildcard`, `ChildOf`, `IsA`, `OnAdd`, `OnSet`, `OnRemove`) is modelled on the [Flecs API](https://www.flecs.dev/flecs/Quickstart.html). It is a native TypeScript implementation built for stateless multi-instance servers, not a C binding.

For engine internals and decisions D1–D12, see [docs/architecture/ecs-core.md](docs/architecture/ecs-core.md). For step-by-step vertical-slice authoring, see [docs/modules.md](docs/modules.md). For contributor rules, see [AGENTS.md](AGENTS.md).

## Execution Model: Engine, Workspace, and Session

PostgreSQL holds the authoritative entity state for every tenant. Stateless application instances share no cross-request mutable world in memory.

**Design rule:** Never keep a process-global, per-tenant, or cross-request mutable ECS world in memory. Only frozen schema/definition metadata (the `Registry`, slice guards, and slice APIs) is constant across instances; any in-process read cache must be disposable and bounded.

Three nested scopes enforce that rule:

| Scope | Symbol | Lifetime & Responsibility |
| --- | --- | --- |
| Process | `createEcsEngine(options)` -> `EcsEngine` | Owns the frozen `Registry`, approved `VocabularyCatalog`, slice guards, slice APIs, `SnapshotConfig`, and `extensionAccess`. Holds zero entity data. |
| Request | `engine.workspace(credential, tenantId)` or `engine.workspace(context)` -> `Workspace` | Binds one verified `VerifiedTenantContext` (`actorId`, `tenantId`, optional `expiresAt`). `workspace.command(...)`, `read(...)`, `stream(...)`, `transaction(...)`, and `query(...)` open database transactions scoped to that context. |
| Transaction | `Session` (commands) and `ReadSession` (reads) | A transaction-scoped Identity Map and staged dirty buffer discarded when the transaction commits or rolls back. |

### `PolicyStorage` vs Basic `StorageAdapter`

`createEcsEngine({ storage, modules, guards?, vocabulary?, registry?, snapshots?, extensionAccess? })` accepts either:

- **`PolicyStorage`** (such as `postgresAdapter(...)` or `createMemoryPolicyStorage(...)`): enables slice `setup(ctx)` commands, idempotency receipts (`Idempotency-Key`), operation permission checks, feature-flag checks, `workspace.stream`, and `engine.authenticate(...)`. With `PolicyStorage`, `workspace.command` requires `feature` and `idempotencyKey`, `workspace.read` requires `permission` and `feature`, and direct `workspace.transaction` is disabled so every write goes through guarded policy commands.
- **Basic `StorageAdapter`** (implementing `transaction(...)` only): allows direct `workspace.transaction(session => ...)` and basic `workspace.command` / `workspace.read` without receipts, feature flags, or slice `setup`. Registering a slice that declares `setup` on basic storage throws `InvariantError`.

Calling `engine.use(slice)` registers additional slices before sealing; `engine.seal()` (triggered automatically on the first `workspace`, `slice`, `definitions`, `routes`, `authenticate`, or `permissionCatalogue` call) freezes the registry and composes slice ownership.

### Session Lifecycle: Hydrate, Stage, Flush

Inside a command (`ctx.command` or `workspace.command`), a `Session` runs in three phases:

1. **Hydrate.** `session.load(id, { include })`, `tryLoad`, `loadMany`, and `ref` load entities (plus transitive `IsA` ancestors respecting read filters) into the Identity Map via `storage.loadEntities`. Loading an entity twice returns the same `SessionEntity` instance so reads see earlier staged writes in that transaction and inherited values follow depth-first pre-order `IsA` precedence. `session.lockEntities(entities)` acquires ordered row locks (`FOR NO KEY UPDATE` in Postgres) and re-hydrates tracked handles from storage.
2. **Stage.** `entity.add`, `set`, `remove`, `setName`, `archive`, `restore`, and `destruct` update the session's `StagedView` overlay synchronously and record ordered mutations. `session.create({ name?, parent? })` allocates a client UUID synchronously; `session.create({ path, parent?, ... })` flushes staged writes and runs race-safe `createNamedEntity` segment creation per path segment.
3. **Flush.** `session.flush()` (called automatically when the command callback completes and before storage-backed scans via the read gateway's pre-read hook) validates each staged mutation against slice guards, writes net changes in UTF-16 key order through `storage.flushBatch`, records `flecs.entity_history` rows from storage results, and delivers observers/effects. Any guard refusal or error rolls back the entire transaction cleanly.

| Traditional ECS Action | FlecsTs Placement |
| --- | --- |
| Register tags, components, relationships, systems, observers, guards | Inside `defineSlice({ definitions, guards, setup })`, composed once per process in `EcsEngine`. |
| Create/mutate entities or run queries for a request | Inside `Session` (`ctx.command` / `workspace.command`) or `ReadSession` (`ctx.read` / `workspace.read`). |
| Execute cross-entity maintenance during a command | Inside `ctx.system` + `ctx.pipeline` invoked with `ctx.runPipeline` on the command's `Session`. |

## Vocabulary Rules

| Kind | Meaning | Example |
| --- | --- | --- |
| **Entity** | Identity carrying tags, components, and relationships. | A project, task, user subject, or document. |
| **Component** | Schema-validated JSON value attached to an entity. | `Title`, `Priority`, `DueDate`. |
| **Tag** | Presence-only marker queried with `has` / `owns`. | `Task`, `Archived`, `Subject`. |
| **Relationship** | Named directed edge between two entities (`ChildOf` and `IsA` built in). | `task.add(AssignedTo, owner)`. |

All definitions obey these rules at registration and mutation time:

1. **PascalCase names.** Component, tag, and relationship names must match `/^[A-Z][A-Za-z0-9]*$/`. `snake_case` and `camelCase` names fail closed at registration.
2. **Independent semantic meaning.** `registry.component(name, schema, { description, secondUse, units?, contexts? })` requires a non-empty `description` and `secondUse` describing a second concrete context sharing the exact schema and units.
3. **Approved policy catalogue (`VocabularyCatalog`).** Build policy registries with a frozen `VocabularyCatalog` (`{ version, components }`). Any unapproved name or mismatched schema/units/contexts is rejected at registration, and `secondUse` must equal `contexts[1]`. Extend existing catalogues (such as `securityVocabulary`) using `extendVocabulary`.
4. **No entity references inside components.** Relationships connect internal entities; component payloads hold values only. Recursive schema/value validation rejects reference-shaped property names (`id`, `ids`, `ref`, `refs`, `uuid`, `guid`, `fk`, `parent`, `entity`, `owner`, `owners`) and UUID-shaped strings.
5. **External third-party identifiers (`externalId`).** Wrap third-party ID schemas (such as Stripe IDs, OAuth subject IDs, or external actor UUIDs) with `externalId(schema?)`. Wrapping `z.record(keySchema, valueSchema)` requires `externalId()` on `keySchema` to exempt record keys and on `valueSchema` to exempt values.
6. **One representation per fact (`is*` allowlist).** Tags represent boolean classifications; only an allowlisted set of component/object `is*` state booleans (`active`, `primary`, `default`, `enabled`, `disabled`, `required`, `optional`, `visible`, `hidden`, `public`, `private`, `archived`, `deleted`, `current`, `final`, `locked`, `open`, `closed`, `valid`, `verified`, `approved`, `paid`, `billable`, `taxable`, `exempt`, `recurring`) is accepted without raising a hidden-tag error.

## Public API Catalogue

### `@mossyblog/flecs-ts` Root Exports

`src/index.ts` exposes two strictly separated export sets (`moduleApi` for vertical slices and `platformApi` for host composition roots), verified by `@mossyblog/flecs-ts/lint`:

| Area | Exports | Role |
| --- | --- | --- |
| **Composition (platform)** | `createEcsEngine`, `EcsEngine`, `Workspace`, `WorkspaceCommandOptions`, `PolicyStorage`, `SnapshotConfig`, `Guard`, `guard`, `GuardScope`, `TraceRecord`, `TraceSink`, `extendVocabulary`, `shareDefinition` | Engine creation, request workspace resolution, AND-only extra guards, snapshot config, vocabulary composition, and trace sinks. |
| **Slices (module API)** | `defineSlice`, `EcsSlice`, `SliceContext`, `SliceGuard`, `GuardContext`, `CommandEffects`, `SliceDefinitions`, `Mutation`, `PermissionDeclaration`, `PermissionCatalogue`, `PermissionCatalogueEntry` | Declarative slice authoring, ownership guards, permission declarations, and runtime command/read/stream builders. |
| **Vocabulary (module API)** | `Registry`, `Tag`, `Relationship`, `Component`, `EcsModule`, `ApprovedComponent`, `VocabularyCatalog`, `externalId`, `IdentifierName`, `versionComponent`, `protectChildren` | Schema/definition registration, third-party ID exemptions, shared optimistic version component, and protected parent tags. |
| **Sessions (module API)** | `Session`, `ReadSession`, `SessionEntity`, `ReadSessionEntity`, `CommandOptions`, `CommandReturn`, `ReadOptions`, `StreamOptions`, `StreamPage`, `SessionCreateOptions`, `SessionCreatePathOptions`, `SessionLoadOptions`, `SessionLookupRequest`, `SessionEndpoint`, `EntityTypeEntry`, `EntityHistoryReadOptions`, `EntityHistoryEntry`, `EntityHistoryOp` | Transaction-scoped reads, staged mutations, locks, lookups, and audit history inspection. |
| **Systems & Observers** | `SessionSystem`, `SessionSystemSpec`, `SessionPipeline`, `SessionRow`, `SessionRunOptions`, `SessionObserver`, `SessionObservation`, `EcsEvent`, `OnAdd`, `OnSet`, `OnRemove` | Slice-scoped systems, pipelines, and synchronous in-flush event observers. |
| **Queries** | `pair`, `Wildcard`, `Pair`, `Query`, `QueryAggregateResult`, `QueryAggregateSpec`, `QueryField`, `QueryGroup`, `QueryId`, `QueryPage`, `QueryRow`, `ValuePredicate` | SQL pushed-down & in-memory structured queries, aggregates, and keyset cursors. |
| **Routes & Cache** | `sliceRoute`, `streamRoute`, `StreamPageRequest`, `HttpSliceRoute`, `HttpSliceContext`, `Authenticate`, `projectionCache` | Typed HTTP/SSE slice route builders and revision-keyed disposable read cache. |
| **Errors** | `AccessError`, `EntityPathConflictError`, `InvariantError`, `RetryCommand`, `StorageConflict`, `ValidationError` | Typed domain policy errors, path conflict errors, transient storage retries, and invariant failures. |

Engine internals (`Transaction`, `Entity`, `TxStateStore`, `MutationCore`, `StorageReadGateway`) are not exported.

### Additional Subpaths

- **`@mossyblog/flecs-ts/postgres`:** `postgresAdapter(config)`, `PostgresAdapter`, `openRuntimePool(url, options?)`, `maxChildOfDepth`, `PostgresAdapterConfig`, `RuntimePoolOptions`, `PostgresSchemaConfig`, `ResolvedPostgresSchema`, `defaultPostgresSchema`, `resolvePostgresSchema`, `rewriteSchemaSql`, `bindSchemaClient`, `VerifyIdentity`, `RetryTiming`, `PostgresExtensionFactory`, `PostgresTransactionScope`.
- **`@mossyblog/flecs-ts/http`:** `composeHttpRoutes(routes, options)`, `sliceRoute`, `streamRoute`, `serveStream`, `streamResponse`, `withHttpTrace`, `accessErrorStatuses`, `defaultIdentityRecheckMs`, `privateHeaders`.
- **`@mossyblog/flecs-ts/contracts` / `/core` / `/security`:** Zod schemas and `defineRoute`, `commonErrors`, `findRoute`, `buildRoutePath`, `securityRoutes`, `verifiedTenantContextSchema`, `watchCursorSchema`, `traceIdentity`.
- **`@mossyblog/flecs-ts/rules`:** `evaluate`, `ruleOutcome`, `normalizeInstant`, `Rule`, `Criterion`, `Operator`, `OperandKind`.
- **`@mossyblog/flecs-ts/security` & `/cli`:** `securitySlice`, `securityVocabulary`, `securityComponents`, `runSeedCli`, `seedSecurity`, `runMigrateCli`, `migrateTenant`, `rollbackMigration`, `SecurityEngineBuilder`.
- **`@mossyblog/flecs-ts/migrations`:** `migrationsDir`, `listMigrations`, `readMigration`, `applyMigration`, `applyAllMigrations`, `renderMigrationSql`, `splitSqlStatements`, `MigrationSchemaConfig`, `MigrationSqlClient`.

## Pushed-Down Queries

`session.query(terms)` and `readSession.query(terms)` compile filters, ordering, aggregations, and keyset pagination directly into parameterized tenant-scoped PostgreSQL SQL (`ReadSession` queries push grant filtering down in SQL too):

| Method | Behaviour |
| --- | --- |
| `term(id, source?)`, `not(id?)`, `optional(id?)`, `up(relationship?, { self })` | Add required, excluded, optional, or ancestor terms; `up` follows a relationship (`ChildOf` by default) to the nearest matching ancestor. |
| `where(component, predicate)` | Push-down filter on a required or optional component (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, optional JSON `path`). |
| `orderBy(component, "asc" \| "desc", path?)` | Order by component value or JSON path (`NULLS LAST`), tie-broken deterministically by `creation_ordinal`, `id`, and wildcard target (`ASC NULLS LAST`). |
| `limit(count)`, `after(cursor)` | Bound page size (default 50, max 10,000) and resume with an opaque keyset cursor (`wildcardTargets` aware). Invalid cursors throw `AccessError("validation_failed")`. |
| `includeArchived(include?)` | Include archived entities excluded by default. |
| `page()` | Return `{ rows, hasMore, nextCursor? }`. |
| `count()`, `aggregate({ count, sum, min, max, sumProduct })` | Compute counts or numeric aggregates inside SQL (`count: 0` and `null` fields when empty). |
| `each(visit)`, `iter(visit)` | Stream query rows (`each({ fieldsOnly: true }, visit)` skips hydration for fixed-source field reads). |

Example using `@mossyblog/flecs-ts` and `@mossyblog/flecs-ts/postgres`:

```ts
import { createEcsEngine, pair, Wildcard } from "@mossyblog/flecs-ts";
import { postgresAdapter } from "@mossyblog/flecs-ts/postgres";

const engine = createEcsEngine({
  storage: postgresAdapter({ pool, verifyIdentity }),
  vocabulary: appVocabulary,
  modules: [tasksSlice],
}).seal();

const workspace = await engine.workspace(credential, tenantId);
const defs = engine.definitions<TaskDefs>("tasks");

const { id } = await workspace.command(
  {
    name: "tasks.save",
    permission: "tasks.save",
    feature: "tasks.enabled",
    idempotencyKey,
  },
  async (session) => {
    const task = session.create();
    task.add(defs.task).set(defs.title, "Index tables").set(defs.priority, 2);
    return { id: task.id };
  },
);

const page = await workspace.read(
  { permission: "tasks.read", feature: "tasks.enabled" },
  (read) =>
    read
      .query([defs.task, defs.title, defs.priority])
      .where(defs.priority, { lte: 2 })
      .orderBy(defs.priority, "asc")
      .limit(20)
      .page(),
);
```

## Soft Delete & Audit History

- **`entity.archive()` / `entity.restore()`** toggle `archived_at` in `flecs.entities`. Default queries exclude archived rows unless `.includeArchived()` is called; `entity.destruct()` permanently deletes the entity subtree and cascades edges.
- **`flecs.entity_history`** records one immutable audit row per modified entity on flush (`tx_id`, `actor_id`, `command`, monotonic per-entity `sequence`, `ops`, and optional full-state `snapshot`).
- **Concurrency & retry:** Sequence allocation locks entity rows via `SELECT ... FROM flecs.entities ... ORDER BY id FOR NO KEY UPDATE`. PostgreSQL `40P01` deadlocks and sequence `23505` races map to transient `StorageConflict` and retry automatically up to 4 times (`maxCommandAttempts = 5`).
- **`SnapshotConfig`:** Configure on `createEcsEngine({ snapshots })` (`"diff-and-checkpoint"` every 10 sequences by default, `"diff-only"`, or `"off"`).
- **`entity.history(options?)` / `session.history(target, options?)`:** Enforces `mayReadSource` and applies `EntityHistoryReadOptions` (`limit` 1–1000, `beforeSequence`, `permission`, `allowedComponents`, `redactComponents` with exclusion winning). Destructed entities without an active resource grant return `[]`.

## Host Storage Extensions

Slices never import database drivers directly. When a host application needs non-ECS Postgres tables alongside ECS state inside the same RLS transaction:

1. Register extension factories on `postgresAdapter({ pool, verifyIdentity, extensions: { myLog: factory } })`. Each factory receives `{ client, tenantId, actorId }`.
2. Declare `extensions: ["myLog"]` on the consuming slice in `defineSlice(...)`.
3. Authorize access explicitly on `createEcsEngine({ extensionAccess: { myLog: ["mySlice"] } })`.
4. Read the handle inside a command or read via `ctx.extension(session, "myLog")`. Returned methods throw if invoked after the transaction closes.

## Projection Caching & Feature Flags

`projectionCache({ ttlMs = 60_000, perTenant = 32, max = 256, now })` provides a bounded, disposable in-process read cache:

- Cache keys combine `[tenantId, actorId, view, revision.visibility, revision.position, access]`.
- `load(session, view, access, compute)` checks `session.projectionRevision()` (`undefined` when no durable stream revision exists, which bypasses the cache).
- Any security policy mutation triggers `requireVisibilityInvalidation()`, atomically bumping the tenant visibility revision in the same transaction as the grant/role/subject change.
- Slices can independently gate availability on feature flags (`flecs.features` rows checked via `CommandOptions.feature` / `ReadOptions.feature`) and cache eligibility on separate cache flags, keeping visibility invalidations active even when caching is off.

## HTTP Composition, Idempotency & SSE Streaming

### `composeHttpRoutes` & Idempotent Retries

Declare each route once using `defineRoute` (`@mossyblog/flecs-ts/contracts/core`) and bind handlers in slice `setup` with `sliceRoute` or `streamRoute`. Mounting `composeHttpRoutes(engine.routes(), { authenticate, trace?, errorStatuses?, identityRecheckMs?, recheckInterval?, maxStreamIntervalMs?, maxStreamDurationMs? })` provides:

1. **Bearer & Tenant Enforcement:** Extracts `Authorization: Bearer <token>` and `X-Tenant-Id` (canonical UUID), then calls `authenticate(credential, tenantId)` before matching or validating body/params.
2. **Header & Schema Validation:** Enforces `Idempotency-Key` (1–255 visible ASCII characters, no whitespace) on `idempotent: true` routes and parses params, query, JSON body, and outgoing responses against Zod schemas (`InvariantError` on malformed server response -> 500).
3. **Contract Error Mapping:** Maps `AccessError` codes using platform defaults (`accessErrorStatuses`: `unauthenticated` 401, `validation_failed` 400, `forbidden` / `membership_revoked` / `feature_disabled` 403, `not_found` 404, `idempotency_conflict` / `stale_version` / `storage_conflict` / `entity_path_conflict` 409, `identity_bad_response` 502, `identity_unavailable` 503) merged with per-route error maps declared in `contract.errors` (`composeHttpRoutes` fails startup if a route redefines a platform code or declares conflicting statuses for the same custom code).
4. **Transactional Receipts (`flecs.receipts`):** Commands with `idempotencyKey` compute the SHA-256 hash of `canonical(input)` (UTF-16 sorted keys) and claim `(tenant_id, actor_id, command, key)` inside the write transaction. Replaying the same input re-checks current permission, feature flag, and `checkInput`/`checkResult` before returning the stored response; changing `input` under an existing key returns `409` `idempotency_conflict`. Rollback releases the claim.
5. **Private Caching:** Every response includes `Cache-Control: private, no-store`.

### SSE Watch Streams (`streamRoute` / `serveStream` / `streamResponse`)

- **Authorization Before Bytes:** The initial snapshot (`ctx.stream`) runs before opening the SSE body, returning standard `401`/`403`/`404` JSON on failure.
- **Cursor Resumption:** Reads `Last-Event-ID`. Valid cursors resume ordered deltas followed by a `caughtUp` frame; expired, foreign-actor, or visibility-mismatched cursors emit a fresh replacement `snapshot` redacted to the caller's current visibility.
- **Identity Recheck & Revocation:** Open streams periodically call `authenticate(credential, tenantId, { bypassCache: true })` (shared and bounded across open streams via `identityRecheckMs`, default `2_000 ms`, capped at `30_000 ms`, and firing at session `expiresAt` if earlier). Lost authentication (`unauthenticated` or `membership_revoked`) emits `{ type: "revoked" }` and closes; lost slice permission emits `{ type: "closed", code: "forbidden" }`; transient identity provider outages close silently so the client can reconnect safely.

## Telemetry & Observability

- Wrap handlers with `withHttpTrace(handler, sink, contracts)` (or pass `trace: sink` to `composeHttpRoutes`).
- Propagates incoming W3C `traceparent` headers or generates new trace/span IDs, returning `x-request-id` on responses and emitting structured `TraceRecord` spans (`"request"`, `"stream"`, `"read"`, `"command"`, `"guard"`, `"cache"`, `"transaction"`, `"sql"`) over `AsyncLocalStorage`.
- `TraceRecord` allowlists metadata fields (`traceId`, `spanId`, `parentSpanId`, `kind`, `operation` templated route label, `outcome`, `durationMs`, `status`, allowlisted `reason`) and omits tokens, cookies, SQL parameters, and domain payloads. Sink errors are swallowed so observability never disrupts request handling.

## Database Isolation & RLS Contract

- Production queries and writes execute under the non-owner `flecs_runtime` role (`NOSUPERUSER`, `NOBYPASSRLS`, verified at startup by `openRuntimePool`).
- Every `PostgresAdapter.run` transaction opens with `SET LOCAL flecs.tenant_id = $1, flecs.actor_id = $2` so transaction-local GUC settings reset cleanly on commit/rollback across pooled connections.
- Entity primary keys, edge foreign keys, components, tags, pairs, grants, receipts, and history tables are composite-keyed by `tenant_id`, making cross-tenant edges structurally impossible in Postgres.
- Read-only queries run with `sqlGrantFiltering: true` (`PostgresAdapter`), evaluating `flecs.resource_grants` checks directly in pushed-down SQL so unreadable rows behave identically to missing rows.
- Pass `db?: PostgresSchemaConfig` to `openRuntimePool`, `postgresAdapter`, `applyAllMigrations`, and the security CLIs to override the default `flecs` schema, `flecs_runtime` / `flecs_provisioner` roles, `flecs` GUC prefix, and `["FS001", "FS002", "FS003"]` refusal SQLSTATEs (validated against `/^[a-z_][a-z0-9_]{0,62}$/` and `/^[A-Z0-9]{5}$/`).

## Pure Cohort Rules (`@mossyblog/flecs-ts/rules`)

Zero-I/O deterministic rule evaluation shared across client previews and server authorization:

- `evaluate(facts, rules)` returns `{ included, includedBy, excludedBy }`.
- Evaluates `"text"`, `"number"`, `"boolean"`, and `"instant"` (`normalizeInstant` normalizes ISO-8601 UTC timestamps to fixed-width `YYYY-MM-DDTHH:mm:ss.ffffffZ`) across `"equals"`, `"differs"`, `"less"`, `"lessOrEqual"`, `"greater"`, `"greaterOrEqual"`.
- Exclusion wins across matched rules regardless of rule order; three-valued `ruleOutcome` distinguishes `"matches"`, `"misses"`, and `"unresolved"` when required facts are missing.
