# ECS functions

The ECS surface shipped by `packages/server/src/index.ts` (`jarvis-invoice-contract/server`). Its vocabulary (entity, component, tag, relationship, pair, `Wildcard`, `ChildOf`, `IsA`, `OnAdd`/`OnSet`/`OnRemove`) is modelled on the [Flecs API](https://www.flecs.dev/flecs/Quickstart.html), but this is a TypeScript, Postgres-backed, multi-tenant implementation, not a Flecs binding. Sections marked **proposed** describe behaviour that is not shipped. Repository engineering and workflow rules live in [AGENTS.md](AGENTS.md).

This page is the product-level guide: the execution model, the function catalogue, the cache, streaming, telemetry and acceptance rules a feature is built against. Two pages own the details it points to, and where they disagree with this one they win: [docs/architecture/ecs-core.md](docs/architecture/ecs-core.md) is the design of record for the engine (one state store, one mutation core, guard ownership), and [docs/modules.md](docs/modules.md) is how to write a feature module.

## Execution model: Engine, Workspace, and Session

Supabase Postgres owns the authoritative entity state for each tenant. Two requests for the same tenant can run on different Vercel instances. If each instance kept its own authoritative world in memory, a payment request on one instance could miss an invoice just created on another.

**Implementation rule:** Never hold a process-global, per-tenant or cross-request mutable world in memory, even under another name. Only definitions (the frozen registry, slice guards and slice APIs) can be assumed identical across instances. Any cached entity data is disposable.

The shipped architecture keeps that rule by layering three scopes:

| Scope | Symbol | Lifetime and responsibility |
| --- | --- | --- |
| Process | `createEcsEngine(options)` returns an `EcsEngine` | Owns the `Registry`, the approved vocabulary, the composed slice guards, the slice APIs and the `SnapshotConfig`. Immutable after `seal()`. It holds no entity data. |
| Request | `engine.workspace(credential, tenantId)` or `engine.workspace(context)` returns a `Workspace` | Binds one `VerifiedTenantContext` (actor and tenant). `workspace.command(...)`, `read(...)`, `stream(...)`, `transaction(...)` and `query(...)` open one database transaction each. |
| Transaction | `Session` (commands) and `ReadSession` (reads) | A transaction-scoped mini-world: an Identity Map of loaded entities plus a dirty buffer of staged writes. It is discarded when the transaction ends. |

`createEcsEngine({ storage, modules, guards?, vocabulary?, registry?, snapshots? })` takes either a `StorageAdapter` or `PolicyStorage` (such as `postgresAdapter(...)`). `engine.use(slice)` adds a slice before sealing; `engine.seal()` (or the first `workspace`, `slice` or `definitions` call) composes the slices, freezes the registry and binds guards. `engine.slice(name)` returns a slice's API and `engine.definitions(name)` returns its registered definitions. With `PolicyStorage`, `workspace.command` requires `feature` and `idempotencyKey`, and `workspace.read` requires `permission` and `feature`. With a plain `StorageAdapter`, `workspace.command` and `workspace.read` run on the engine's basic transactions (no receipts, permissions or feature flags) and `workspace.transaction` is available; `workspace.stream` and credential authentication require `PolicyStorage`.

A `Session` hydrates and flushes in batches:

* **Hydrate.** `session.load(id, { include })`, `tryLoad`, `loadMany` and `ref` fetch entities (plus transitive `IsA` ancestors respecting `mayReadSource`) through `storage.loadEntities` into the Identity Map. Loading the same ID again returns the same `SessionEntity`, so reads inside one command see its own staged writes and inherited values follow the engine's depth-first `IsA` precedence. `session.lockEntities(...)` re-hydrates tracked handles and evicts deleted rows.
* **Stage.** `entity.add`, `set`, `remove`, `setName`, `archive`, `restore` and `destruct` are synchronous: they mutate the Identity Map and append to the dirty buffer. `session.create({ name?, parent? })` creates a staged entity (preserving full-hydration flags across `flush()`). `destruct` cascade-evicts removed subtrees and incoming cached edges.
* **Flush.** `session.flush()` (called automatically when the command callback returns, and automatically before any `Query` execution, through the read gateway's before-read hook) validates every staged mutation against the slice guards and writes deterministically UTF-16 sorted arrays with one `storage.flushBatch` call when the adapter provides it. A rejected mutation or a callback error rolls back the whole transaction, including `jarvis.entity_history` rows.

Database access still enforces the security boundary. Slice guards run on every proposed mutation, and the adapter applies tenant row-level security independently.

When translating a Flecs example, follow the responsibility of the call:

| What the example does | Where it belongs here |
| --- | --- |
| Registers components, tags, systems or guards | A slice's `definitions`, `guards` and `setup` (`ctx.system`, `ctx.pipeline`, `ctx.observer`), composed once per process by the `EcsEngine`. |
| Creates an entity, changes a component or queries state | A `Session` inside `workspace.command`, or a `ReadSession` inside `workspace.read`. Entity handles expire when the transaction ends. Committed IDs and data persist in Postgres. |
| Reads an invoice for display | The feature's authorised read, expressed as a pushed-down `ReadQuery` inside `workspace.read`. |

## Vocabulary rules

| Kind | Meaning | Example |
| --- | --- | --- |
| Entity | An identity that can carry components and tags and participate in relationships. | A particular invoice, invoice line or customer. |
| Component | A reusable value with a schema. Reading it answers “what value does this entity have?” | `Quantity` holds a count on an invoice line or a stock reservation. |
| Tag | A classification expressed entirely by presence. Membership is queried with `has`. | `Invoice` identifies entities that participate in invoice queries. |
| Relationship | A named, directed connection from one domain entity to another. | `invoice.add(BilledTo, customer)` connects two entities. |

1. **Name every definition in PascalCase.** Component, tag and relationship names must match `/^[A-Z][A-Za-z0-9]*$/`. Compound PascalCase nouns such as `CreditLimit`, `InvoiceTotal`, `DueDate` and `QrPayload` are accepted. `snake_case` and `camelCase` (`invoice_total`, `invoiceTotal`) are rejected at registration. Choose a noun that names the value itself.
2. **Require independent meaning.** `registry.component(name, schema, { description, secondUse, units?, contexts? })` requires a non-empty `description` and a `secondUse` that names a second concrete use with the same meaning, schema and units. For example, `Amount` can express a monetary value and its currency on either an invoice or a reimbursement. Registration metadata is review evidence; the runtime cannot prove two uses are semantically identical.
3. **Use the approved catalogue in policy registries.** A `VocabularyCatalog` (`{ version, components }`) fixes each approved component's canonical schema, `description`, `units` and two distinct `contexts`. The application catalogue is `applicationVocabularyV1` in `packages/server/src/vocabulary/v1.ts`. A registry built with a catalogue rejects any name, schema, description, units or contexts that differ from the catalogue entry, and `secondUse` must equal `contexts[1]`. Without a catalogue, `units` and `contexts` are neither validated nor stored.
4. **Reserve relationships for entities.** Only domain entities may be sources or targets. Components and tags cannot participate as endpoints or act as relationship kinds. Component payloads contain values only. Reject entity or component references hidden in fields, arrays, nested objects, foreign keys or intermediary link tables. Keys whose final word is a reference name (`id`, `ids`, `ref`, `uuid`, `fk`, `parent`, `entity`, `owner`) and UUID-shaped strings are rejected recursively.
5. **Mark third-party identifiers with `externalId(schema?)`.** `externalId()` is an explicit escape hatch from the "references are not values" rule: it marks a string schema (default `z.string().min(1)`) as an identifier from an external system, such as a Stripe invoice ID. Marked object property slots are exempt from the reference-key and UUID checks. For `z.record(keySchema, valueSchema)` schemas, `externalId()` on `valueSchema` only exempts the values; record keys are exempted from the reference-key and UUID checks only when `keySchema` itself is wrapped with `externalId()`. Internal entity references still use relationships.
6. **Give each fact one representation.** Tags and components can coexist on the same entity and appear together in a query. An `Invoice` tag and an `Amount` component express two independent facts. Reject an `Invoice` tag alongside an `isInvoice` boolean or a tag that merely repeats a component value. Boolean state flags are permitted for a fixed set of `is…` names (`active`, `primary`, `default`, `enabled`, `disabled`, `required`, `optional`, `visible`, `hidden`, `public`, `private`, `archived`, `deleted`, `current`, `final`, `locked`, `open`, `closed`, `valid`, `verified`, `approved`, `paid`, `billable`, `taxable`, `exempt`, `recurring`). Any other `is…` boolean is rejected as a hidden classification.
7. **Enforce the vocabulary at registration and mutation.** Register component, tag and relationship kinds separately. At runtime validate component payloads, accept values only for components, and check both endpoints of every edge, including writes from systems.

## Function catalogue

Every symbol below is exported from `packages/server/src/index.ts` unless a path says otherwise. The names a slice may import are `moduleApi` in `lint/module-boundary.mjs`; the composition-root names (`createEcsEngine`, `EcsEngine`, `Workspace`, `PolicyStorage`, `Guard`, `guard`, `TraceSink`) are `platformApi`. Lint fails when the index and those lists disagree. The engine's internals (`Transaction`, `Entity`, `createEcs`, `createPolicyEcs`, `composeSlices`, `authorizeRead`, the read capabilities) are not exported.

| Area | Function or type | Purpose |
| --- | --- | --- |
| Engine | `createEcsEngine(options)` → `EcsEngine` | Compose a registry, slices, guards and storage into a sealed engine. `engine.use`, `seal`, `slice(name)`, `definitions(name)`, `workspace(...)`. |
| Engine | `Workspace` | Request-scoped handle for one verified actor and tenant: `command(options, execute)`, `read(options?, work)`, `stream(options)`, `transaction(work, options?)`, `query(terms?)`, `context`. `WorkspaceCommandOptions` carries `name`, `permission`, `feature`, `idempotencyKey` (rejected on non-policy storage), `input`, `isolation`, `allowDestructedResult` (gates missing result entities to those destructed in the same transaction via `$jarvisDestructedResult`), `checkInput` and `checkResult`. |
| Session | `Session` / `ReadSession` | Transaction-scoped Identity Map and dirty buffer: `load`, `tryLoad`, `loadMany`, `ref`, `query`, `pair`, `history`, `entityExists`, `hasResourceAccess`, `hasOperationAccess`, `projectionRevision`. A `Session` adds `create`, `flush`, `lockEntities`, `enqueue`, `publishView` and `invalidateVisibility`. |
| Session | `SessionEntity` / `ReadSessionEntity` | `id`, `name`, `isArchived`, `get`, `has`, `targets`, `fetch`, `history`. A `SessionEntity` adds `add`, `set`, `remove`, `setName`, `archive`, `restore` and `destruct`. Also `SessionCreateOptions`, `SessionLoadOptions`, `SessionEndpoint`. |
| Slices | `defineSlice(slice)` / `EcsSlice` | Freeze a vertical slice: `name`, `requires?`, `definitions(registry, required)`, `views?`, `permissions?`, `guards?`, `managedPolicy?` (platform only), `setup?(ctx)` (see [docs/modules.md](docs/modules.md)). Security evaluation (`packages/server/src/modules/security/decision.ts`) resolves grants via PK `loadMany` lookups and fails closed on archived subjects, roles and permissions. |
| Slices | `GuardContext`, `SliceGuard`, `CommandEffects` | What a slice's guard receives (`context`, `mutation`, a read-only `ReadSession`, `created(entity)`, `effects`) and returns. A mutation is authorized by ownership (ecs-core.md D12): only the slice(s) that own the definitions, view or entity it touches are asked, and every one of them must grant it (zero slice guards, a slice without guards, or an unowned definition deny); then `extraGuards` run strictly as AND-only restrictions (never approvals); otherwise `AccessError("forbidden")`. Composition (`composeSlices`, `composeSliceGuards`) is the engine's own and is not exported. |
| Setup | `Registry` | Register `tag`, `relationship` and `component` definitions, `import(module)` modules, `onDestroy` hooks, `setInheritance`, and `freeze()`. `ChildOf` and `IsA` are built in. `Registry` also exports the `Tag`, `Relationship`, `Component` and `EcsModule` types. |
| Setup | `externalId(schema?)`, `IdentifierName` | Exempt a third-party identifier schema from reference checks; `IdentifierName` is the symbol that `entity.type()` reports for an entity that has a name (`packages/server/src/ecs/definition.ts`). |
| Storage | `postgresAdapter(config)` | Exported by `jarvis-invoice-contract/server/postgres` (`packages/postgres/src/index.ts`). Accepts `{ pool, verifyIdentity }` or `(pool, verifyIdentity)` and returns the `PostgresAdapter`. `AuthenticateOptions` (`{ bypassCache?: boolean }`) controls cached identity bypass. |
| Guards | `guard(name, scope, check)` | Wrap an injected rule for proposed writes, including system-generated writes. `GuardScope`, `Guard` and `Mutation` are the related types. |
| Errors | `AccessError`, `EntityPathConflictError` | `AccessError` carries a stable `code` such as `unauthenticated`, `forbidden`, `feature_disabled`, `not_found` or `validation_failed`. `EntityPathConflictError` reports a path that already belongs to another entity. |
| Query | `pair(definition, target)`, `Wildcard` | Build a `Pair` term. `pair(relationship, Wildcard)` matches each pair with that relationship; multiple results may match. |
| Events | `OnAdd`, `OnSet`, `OnRemove` | Built-in observer events. `EcsEvent`, `SessionObservation`, `SessionObserver` are the related types; a slice declares observers with `ctx.observer`. |
| Scheduling | `SessionSystem`, `SessionSystemSpec`, `SessionPipeline`, `SessionRow`, `SessionRunOptions` | Types for the systems and pipelines a slice declares with `ctx.system`, `ctx.pipeline` and runs with `ctx.runPipeline` on a command's `Session`; each system's writes are flushed when it returns (ecs-core.md D4). |
| History | `EntityHistoryEntry`, `EntityHistoryOp`, `EntityHistoryReadOptions`, `SnapshotConfig` | Audit log types; see [Soft delete and audit history](#soft-delete-and-audit-history). |
| Reads | `ReadSession`, `ReadSessionEntity`, `Query`, `QueryRow` | Read-only views passed to slice guards (`GuardContext.read`), managed policy and `checkInput`/`checkResult`. A guard raises requirements through `GuardContext.effects` (`requirePublication`, `requireVisibilityInvalidation`). |
| Types | `PolicyStorage`, `ValuePredicate`, `SessionCreatePathOptions`, `SessionLookupRequest`, `EntityTypeEntry` | Supporting types. |

### Pushed-down queries

`session.query(terms)` (a `Query`) and `readSession.query(terms)` (its read-only counterpart; the type is not exported, use the `Query` methods below) compile filters, ordering and paging into SQL when the storage adapter supports it. Rows beyond the page are never materialised in the process.

| Method | Behaviour |
| --- | --- |
| `term(id, source?)`, `not(id?)`, `optional(id?)`, `up(relationship?, { self })` | Add required, excluded or optional terms; `up` follows a relationship (default `ChildOf`) to the nearest ancestor value. |
| `where(component, predicate)` | Filter on a component value. `ValuePredicate` accepts `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains` and an optional JSON `path`. The component must be a required or optional query term. |
| `orderBy(component, "asc" \| "desc", path?)` | Order by a component value or path (`NULLS LAST`), followed by `creation_ordinal`, `id`, and any wildcard targets (`ASC NULLS LAST`) so cursors resume deterministically without skipping split entity rows. |
| `limit(count)`, `after(cursor)` | Bound the page (default 50, maximum 10,000) and resume from an opaque cursor carrying `wildcardTargets` when wildcard terms are present. An invalid or mismatched cursor fails closed with `validation_failed`. |
| `includeArchived(include?)` | Archived entities are excluded unless requested. |
| `page()` | Returns `{ rows, hasMore, nextCursor? }`. |
| `count()`, `aggregate({ count, sum, min, max, sumProduct })` | Return a count or aggregates in SQL; an empty match yields `count: 0` and `null` for the others. |
| `each(visit)`, `iter(visit)` | Visit each row or each grouped batch. `each({ fieldsOnly: true }, visit)` is for queries made entirely of fixed sources. |

Each `QueryRow` exposes `entity`, `fields`, `get(component)`, `has(id)` and `target(relationship)`, so a read can use values already fetched by the query instead of issuing one load per row. Query definitions can be shared across requests; they are bound to a transaction when run.

```ts
import {
  createEcsEngine,
  defineSlice,
} from "jarvis-invoice-contract/server";
import { postgresAdapter } from "jarvis-invoice-contract/server/postgres";

const engine = createEcsEngine({
  storage: postgresAdapter(pool, verifyIdentity), // PolicyStorage
  vocabulary: applicationVocabularyV1,
  modules: [invoicingSlice, invoiceLinesSlice], // defined with defineSlice(...)
});

const workspace = await engine.workspace(credential, tenantId); // authenticates the caller
const lines = engine.definitions<LineDefinitions>("invoiceLines");

// One transaction: load into the Identity Map, stage writes, flush once.
const { entityId } = await workspace.command(
  {
    name: "invoice.line.add",
    permission: "invoice.create",
    feature: "invoicing.enabled",
    idempotencyKey,
  },
  async (session) => {
    const line = session.create();
    line.add(lines.line).set(lines.quantity, 2).set(lines.price, 1500);
    line.add(lines.childOf, invoiceId);
    return { entityId: line.id };
  },
);

// Filtering, ordering and paging run in SQL; rows return with their values.
const page = await workspace.read(
  { permission: "invoice.read", feature: "invoicing.enabled" },
  (session) =>
    session
      .query([lines.line, lines.quantity, lines.price])
      .where(lines.quantity, { gte: 2 })
      .orderBy(lines.price, "desc")
      .limit(20)
      .page(),
);
```

`defineSlice` and `createEcsEngine` are the same functions `apps/api/src/modules.ts` uses to compose its invoicing, invoice line, HRMS and security slices.

### Soft delete and audit history

`entity.archive()` and `entity.restore()` are idempotent staged mutations on a `SessionEntity`; `entity.isArchived` reports the state, and `entity.destruct()` still removes an entity permanently. Archived entities are excluded from queries until `includeArchived()` is set. Storage records `archived_at` in `jarvis.entities` (migration `20261121020000_saas_primitives.sql`).

Every flushed command appends one `jarvis.entity_history` row per changed entity (serialized by `SELECT ... FROM jarvis.entities ... ORDER BY id FOR NO KEY UPDATE`; `40P01` deadlocks and `entity_history_tenant_id_entity_id_sequence_key` `23505` races map to retryable `StorageConflict`), with `tx_id`, `actor_id`, the command name, a per-entity `sequence` and the list of `ops`. `SnapshotConfig` controls full-state checkpoints: `{ mode: "diff-and-checkpoint", checkpointEvery }` (`createEcsEngine` defaults `snapshots` to `"diff-and-checkpoint"` with `checkpointEvery: 10`), `"diff-only"` or `"off"`. `entity.history(options?)` or `session.history(target, options?)` (`EntityHistoryReadOptions`: `limit` 1–1000, `beforeSequence`, `permission`, `allowedComponents`, `redactComponents` with exclusion winning, plus the transaction's history component restriction) enforces `mayReadSource` and redacts ops and snapshots newest first (`permission` requires an active grant on the entity; destructed entities without an active grant return `[]`). History rows roll back with their transaction.

### Application extensions and what is not shipped

| Extension | Status |
| --- | --- |
| `guard`, slice guards | Shipped. `guard` wraps an injected AND-only rule. Slice guards are composed by the engine by ownership (ecs-core.md D12). Guards reject by throwing; a slice guard returns `false` to refuse a mutation its slice owns (it is never asked about another slice's). Guards must not perform external effects, because retries can invoke them again. |
| `workspace.read`, `ctx.read` | Shipped. Reads check feature and permission before returning results. |
| `postgresAdapter`, `workspace.command` | Shipped. Commands are idempotent per (tenant, actor, command, key). |
| `session.enqueue(event)` | Shipped on `Session`; records durable follow-up work in the same transaction. |
| `tag(name)` / `relationship(name)` helpers on `ecs` | Not shipped as `ecs` functions; register them with `registry.tag` and `registry.relationship` inside a slice's `definitions`. |

Observers respond to events only when the complete observer query matches. Systems run when explicitly invoked or selected by a pipeline; they are not triggered by every matching write. The slice guards, transactional persistence and durable jobs are application extensions, not Flecs features. Postgres defaults to `read_committed`; commands that depend on a decision lock affected entities in stable ID order (`session.lockEntities`, which re-reads the locked handles; see [docs/modules.md](docs/modules.md) section 7), and the adapter restarts a command up to four times after a `RetryCommand` or `StorageConflict`. Pass `isolation: "serializable"` to a command to require stricter isolation.

## Vertical slice directory structure

Each business feature spans several layers. Invoicing owns its public contract, server rules and client operations; HRMS, invoice lines and security follow the same pattern. The API app composes the slices with `defineSlice` and `createEcsEngine`. The package exposes three public entry points in `package.json`:

| Export | Entry file | Contents |
| --- | --- | --- |
| `./server` | `packages/server/src/index.ts` | The ECS engine, sessions, queries, slices, registry, guards and errors. |
| `./client` | `packages/client/src/index.ts` | `createClient`, the typed SDK for invoices, employees and security. |
| `./server/postgres` | `packages/postgres/src/index.ts` | `postgresAdapter`, the server-only Postgres adapter. |

Each path starts at the repository root. The tree lists directories, not files, because the files change often; look in the directory.

```text
[ Shared contracts ]
packages/contracts/        one file per feature (invoicing, invoice-lines, hrms, notes,
                           security*), plus routes.ts (defineRoute), api-routes.ts (the
                           one route table), context.ts, watch.ts, telemetry.ts
packages/rules/            the pure rule evaluator security uses

[ ECS runtime ]
packages/server/src/
  index.ts                 the one public surface (ecs-core.md D9)
  ecs/                     engine, Session/ReadSession, mutation core, state store,
                           registry, queries, guards, slice host (internal)
  http/                    composeHttpRoutes, streamRoute, tracing
  vocabulary/              the reviewed component catalogue (v1.ts)
  testing/                 the in-memory test kit (tests only)

[ Business slices (server side), one module each ]
packages/server/src/modules/
  invoicing/  invoice-lines/  hrms/  security/   composed by apps/api/src/modules.ts
  notes/                                          the reference module, tests only

[ Persistence ]
packages/postgres/src/     the Postgres adapter, storage, receipts, stream journal
supabase/migrations/       forward-only, applied in LC_ALL=C sorted order

[ HTTP application ]
apps/api/src/              index.ts, modules.ts, http.ts, identity.ts, bounded.ts, node.ts
api/[...route].ts          Vercel function entry point
vercel.json

[ Client SDK and UI ]
packages/client/src/       createClient and the typed route callers
apps/web/                  the invoice and employee screens

[ Verification and operations ]
tests/                     *.test.ts (unit), *.integration.ts (Postgres)
examples/                  postgres-smoke, security-seed, security-migrate-managed, ...
lint/  fixtures/lint/      custom ESLint rules and the architecture checks
.github/workflows/ci.yml
```

Features are modules, not a framework layer of their own: a module's vocabulary, guard, commands, reads and routes live in one directory ([docs/modules.md](docs/modules.md)). There is no per-feature `flags.ts` or `systems.ts` file and no `apps/web/src/features/` tree. Feature flags are rows in `jarvis.features`, checked through the storage adapter by the `feature` a command, read or stream names; systems and observers are declared in a slice's `setup`; and routes are `{ contract, handle }` objects a slice declares with `sliceRoute` and `ctx.routes`.

### Build order

This is the order the first slice was built in, kept as a guide for the next feature. Start with one round trip: create a draft invoice, then read it by ID. Add capabilities as that slice needs them.

| Step | Build | Ready when |
| --- | --- | --- |
| 1 | **Define the first contract.** Specify create and get, the invoice summary, error outcomes and idempotency key. Agree on entity identity, tenant scope and the invoice-to-customer relationship. | Client and server can type-check against the same request and response examples. Client transport work can begin here. |
| 2 | **Define the ECS and storage boundary.** Implement the registry and specify tenant-bound entity handles, guarded mutation and transaction operations needed by the draft. | The slice can express its tag and customer edge through the runtime interface. The adapter has a concrete contract to implement. |
| 3 | **Build persistence and isolation together.** Apply migrations for the first slice, implement the Postgres adapter, then wire identity, permissions and feature availability. | Tests using the runtime database role demonstrate commit, rollback, duplicate command replay and denial of cross-tenant access. |
| 4 | **Implement and mount the invoice slice.** Register its vocabulary, guards, command and authorised ECS read. Compose them in the API app with request context and tracing. | An authenticated POST followed by a GET through a second API instance returns the same invoice. Retrying the POST creates one invoice. |
| 5 | **Connect the SDK and first screen.** Run the typed client against those endpoints. Wire cancellation, tenant switching and error handling into the UI. | A user can create and open the draft. A late response from the previous tenant cannot populate the new screen. |
| 6 | **Extend by use case.** Add line totals and their query/system when implementing invoice lines. For HRMS, implement profile versions, edit permissions and conflict handling before exposing edits. Establish visibility revisions before enabling protected caches, and a durable replay log before exposing streams. | Run the acceptance scenarios for each capability as it ships. Measure p91 under representative load before setting a release budget. |

Set the Vercel project root to the repository root. The [Vercel configuration](vercel.json) builds the invoice screen to `dist/web` and serves API routes through one [Node.js function](api/%5B...route%5D.ts). Set `JARVIS_RUNTIME_URL` to the restricted Postgres role and `JARVIS_IDENTITY_URL` to the HTTPS identity endpoint that verifies bearer credentials and returns an actor UUID (`id`) and session expiration (`expiresAt`, Unix milliseconds). Alternatively set `JARVIS_SUPABASE_SIGNIN_ENABLED=true` and `JARVIS_SUPABASE_URL` to verify Supabase Google and GitHub sign-in tokens locally, plus `JARVIS_SUPABASE_API_KEY` (and optional `JARVIS_APP_URL`) to enable the server-side `/api/auth/*` OAuth endpoints ([conventions](docs/api/conventions.md#sign-in-with-google-or-github)); the identity endpoint is then not used. Each request gets its own actor, tenant, feature decision and transaction. API instances share Postgres state. [Vercel Node.js functions](https://vercel.com/docs/functions/runtimes/node-js)

**Feature registration and activation.** At startup, `apps/api/src/modules.ts` composes the installed vertical slices (`invoicingSlice`, `invoiceLinesSlice`, `hrmsSlice`, `securitySlice`, each a `defineSlice` module under `packages/server/src/modules/`) into an `EcsEngine` with `createApplicationEngine`; `createEngineHttpHandler` serves the routes they declare, and `createPostgresInvoiceCommands` hands out their APIs. Each slice registers its vocabulary against the shared `Registry` and contributes its guard. For each request, the API verifies the actor and tenant before evaluating flags. A disabled invoicing flag makes invoice operations unavailable for that tenant. The same decision applies when another module or a background job invokes those operations. Disabling a feature preserves its stored components. Security guards remain active for every tenant.

**Example request.** For `POST /api/invoices`, the route declared in `packages/server/src/modules/invoicing/routes.ts` is served by `createEngineHttpHandler`, which validates the headers and body against the contract and calls the invoicing slice's `create(context, input, key)`. That runs `ctx.command` with the verified context: the callback receives a `Session`, creates an entity, adds the `Invoice` and `Draft` tags and links the customer through `BilledTo`. The `Session` stages the writes in its Identity Map and one `flushBatch()` writes them. Each line is an entity tagged `Line`, with `Quantity` and `Price` components and a `ChildOf` edge to the invoice. Every line mutation first identifies its invoice from the old and proposed edges. Lock all affected invoice rows in stable ID order before changing lines or reading totals. At Postgres READ COMMITTED, re-read the line membership after acquiring the locks. If its source invoice changed while waiting, roll back and retry the whole command. Recalculate each affected invoice from its current lines within the transaction. Inserts, deletes, transfers and system-generated edits follow this protocol. The invoice pipeline runs its totals system against matching entities affected by the transaction. The mutation layer checks the actor’s permissions, tenant ownership of the customer, and invoice rules for both direct writes and writes proposed by systems. The adapter commits the accepted changes together. A rejected write rolls back the transaction.

**Module dependencies.** Assets can reference an employee ID through an `AssignedTo` pair while HRMS owns employee data. Behaviour that requires both slices, such as requesting equipment return when employment ends, belongs in an integration registered with both modules and enabled when both features are active. Security supplies the permissions for each resulting write.

## Memory and cache rules

| Scope | What belongs here | Rule |
| --- | --- | --- |
| Function instance | Registered schemas, tag and relationship definitions, system and guard functions | Freeze the registry after startup. Each instance can rebuild it from the installed modules. Keep actor identity, tenant selection and evaluated permissions request-local. |
| Database transaction | The `Session` Identity Map, its dirty buffer of staged writes and query results needed by this operation | Bind the session to the tenant and transaction. Loading an ID again returns the same entity, so reads see earlier writes in that transaction. `flushBatch()` writes the buffer once. Discard the session and its entities on commit or rollback. |
| Supabase Postgres | Entity identities, components, tags and relationships | This is the authoritative tenant state. Evaluate state-dependent guards and system writes against transactional reads. Use locking or version checks wherever concurrent writes could invalidate a decision. |
| Shared runtime cache | Derived read results with an explicit tolerance for staleness (`projectionCache` in `packages/server/src/ecs/projection-cache.ts`) | Opt in per query. Authorise the caller before serving a hit. Key by tenant, query inputs and visibility scope. Specify an expiry and invalidate after a successful commit when earlier refresh is needed. A miss must be recoverable from Postgres. |
| HTTP cache | Responses explicitly designated public by the endpoint | Use `Cache-Control: private, no-store` for private invoice and employee responses. A shared HTTP cache can serve a hit before endpoint authorisation runs. |

`projectionCache({ ttlMs, perTenant, max })` is the disposable in-process cache: it defaults to a 60-second lifetime, 32 entries per tenant and 256 entries overall, and its `load` keys entries by tenant, view, durable position and visibility revisions and the caller's current access. A miss always recomputes from Postgres.

For example, a dashboard may display an outstanding total cached for 60 seconds. When recording a payment, read the balance inside the transaction and guard the update against a concurrent payment. After commit, invalidate the affected tenant’s dashboard entry. If invalidation fails, the expiry bounds how long the old total can be served. The payment decision never depends on that cached total.

**Visibility revision.** Maintain a monotonic revision per tenant. In the same transaction as any change affecting row or field access, increment the revision. This includes role, membership, ownership and policy changes. Invalidate sessions separately on authentication revocation. Verify current membership and permission and read the authoritative revision before each protected cache lookup. Include the revision alongside tenant, caller, query and inputs in the key. Fill cache entries only from a snapshot authorised under that same revision. If any access dependency cannot participate in revision tracking, bypass shared caching for that view.

### Flags per module or feature

Each vertical slice may use a feature flag (the `feature` key on the permissions it declares, for example `invoicing.enabled`), a cache flag (for example `hrms.cache.enabled` in `packages/server/src/modules/hrms/definitions.ts`), both, or neither. Evaluate flags for the verified tenant. A feature flag controls whether an operation is available. A cache flag controls whether eligible reads may use a shared cache.

| Feature setting | Cache setting | Behaviour |
| --- | --- | --- |
| Disabled | Either | Reject the gated operation before cache lookup. |
| Enabled or ungated | Disabled or undeclared | Execute the authorised read against Postgres. Skip shared cache reads and fills. |
| Enabled or ungated | Enabled | Authorise the read, then apply its declared cache policy. Queries without a policy still read Postgres. |

For example, `invoicing.enabled` can enable invoicing for a tenant, while a cache flag such as `hrms.cache.enabled` independently enables caching of employee profiles. The query policy defines the key, visibility scope, expiry and invalidation. Payment guards always read transactional state. Keep invalidation active while caching is disabled so re-enabling it cannot revive entries invalidated by intervening writes.


## Frontend contract

Each feature publishes typed HTTP contracts for reads and commands. A contract defines the method, path, input and response schemas. The client package uses these contracts for transport and types. The server binds the contracts to the feature’s handlers. Features express reads and permission checks through ECS terms. Only the framework persistence adapter opens Postgres connections and constructs SQL. Component and relationship identifiers are inputs to generic storage operations.

| Caller | Operation | Execution |
| --- | --- | --- |
| Browser | `client.invoices.get(id)` | `GET /api/invoices/:id` returns an authorised invoice summary. |
| Server | `engine.slice<InvoicingApi>("invoicing").read(context, id)` | Reuse the same read function directly. It checks feature availability and permissions and evaluates a tenant-scoped ECS query through the framework. |
| Browser | `client.invoices.create(input)` | `POST /api/invoices` invokes the guarded ECS transaction. |
| Server system | `session.query(terms)` | Query transactional state when a guard or mutation depends on the result. |

Keep feature read functions in each slice's `read.ts` or reader module (for example `packages/server/src/modules/invoicing/read.ts`, `packages/server/src/modules/invoice-lines/read.ts`, and `packages/server/src/modules/hrms/api.ts`). The feature selects fields and relationships and bounds list pagination. Each uncached HTTP read uses Vercel and Postgres compute. Measure latency and cost per operation. Browser roles must lack direct access to protected tables, projections and database functions so the API can enforce these limits.

### Streaming selected reads

A feature may also expose `client.invoices.watch(id, { signal })` as an async iterable. Its HTTP route uses Server-Sent Events over authenticated fetch. Ordinary reads keep their existing single-response contract.

| Event | Client behaviour |
| --- | --- |
| `snapshot` | Replace local state with the complete authorised read model and its cursor. Deliver this as the first data event on a fresh subscription. |
| `revoked` | Clear the local projection, cancel reconnects and terminate the subscription. |
| `delta` | Apply the feature-defined change, including removals, in cursor order. Advance the local cursor after applying it. Ignore duplicate cursors. |

Open the stream with the same feature and read permissions as the ordinary GET. Read the initial snapshot and its high-water cursor from one consistent database snapshot. Replay subsequent committed changes from a durable log scoped to the subscription. Record changes in the same transaction as their writes and assign cursors in committed order within that scope. Follow the log after replay so a write between snapshot and subscription cannot be missed. Emit only changes to the authorised read model.

The client reconnects with its last applied cursor after a disconnect or function timeout. Resume with deltas when the cursor is valid for this tenant, view and caller. Send a fresh snapshot if history has expired. Recheck access on reconnect and before delivering updates. Close the stream if access is revoked. Send private, no-store responses and release subscription resources on cancellation. Avoid holding a database transaction open for the lifetime of the stream.

The SDK remembers the last 1,025 data cursors per subscription, covering the server's 1,024-event retention window plus a snapshot. It retries transient disconnects after 300 ms and doubles the delay up to 5 seconds on consecutive failures. Receiving a valid event resets the delay. Aborting the subscription or receiving a terminal denial stops retries.

Bind each protected stream cursor to the visibility revision of its snapshot. On resume and before releasing each live batch, verify the current revision and authorisation. The API identity verifier caches tokens for `2_000 ms` by default (configurable via `JARVIS_IDENTITY_CACHE_TTL_MS`), and idle stream rechecks pass `{ bypassCache: true }` end-to-end (including `commands.authenticate`), evicting any failed/revoked entry immediately. `streamResponse` defaults `maxInterval` to `5_000 ms`, revalidating idle streams well within the 30-second proposed bound (and at session expiry if sooner). On every revision mismatch where access remains permitted, replace the entire projection and cursor, including fields on rows that remain visible. On session expiry, feature disablement or permission loss, emit terminal `revoked` and close. A reconnect returning 401, 403 or a scoped 404 also clears local results and stops retries. For views with untracked access dependencies, disable delta streaming until those dependencies can trigger a reset.


### Implemented scoped traversal and pushed-down reads

Reads go through `ReadQuery` (inside `workspace.read`, guards and `checkInput`/`checkResult`) or `Query` (inside a `Session`). Both push `where`, `orderBy`, `limit`, `after`, `count` and `aggregate` into parameterized, tenant-scoped SQL in the same transaction, so a read does not load every candidate entity and filter in JavaScript. `QueryRow.get`, `has` and `target` return values the query already fetched. Component, tag and edge identifiers remain inputs to generic storage operations; only the Postgres adapter constructs SQL.

Grant filtering is pushed down as well. The engine's authorized read (`authorize-read.ts`, an engine internal with no public entry point yet) calls `restrictGrantPermission(permission, fallbackFilter)` on the transaction. When the storage adapter reports `sqlGrantFiltering` (the Postgres adapter does), the actor's `jarvis.resource_grants` check is applied inside the query's SQL, so rows the actor cannot see are never parsed and cannot fail the read or reveal their existence. Adapters without it fall back to a per-entity `hasResourceAccess` check. The earlier gap in which feature-authored code had to hand-write grant SQL (counterexample C8) no longer applies to queries built this way.

`session.matchTargets(sourceId, tag, relationship)` (on `Session` and `ReadSession`) remains as a low-level helper for one known source: it returns session handles for the readable targets of a registry-owned relationship, and missing or unmatched sources return an empty list. It hides targets the caller may not read but does not apply a resource policy, so callers must apply their own, as the invoice `checkResult` does with `hasResourceAccess`.

### The same command on each side

The shared `createInvoice` descriptor in `packages/contracts/invoicing.ts` declares `POST /api/invoices`, an input containing `customerId`, and a result containing `id`. This example creates a draft.

```ts
// Browser
import { createClient } from "jarvis-invoice-contract/client";

const client = createClient({ apiUrl, tenantId, getAccessToken });
const key = crypto.randomUUID(); // Retain with this submission across retries.
const { id } = await client.invoices.create({ customerId }, { idempotencyKey: key });
const draft = await client.invoices.get(id); // HTTP GET
```

`createClient` accepts `apiUrl`, `tenantId`, `getAccessToken`, an optional `fetch` and an optional `timing` callback. The server derives the actor from the verified bearer token, so the client never sends an actor ID.

```ts
// Server: a slice declares its vocabulary, its guard and its HTTP route; the engine serves them
// (abridged from packages/server/src/modules/invoicing/)
import { defineSlice, sliceRoute } from "jarvis-invoice-contract/server";
import { createInvoice } from "../../../../contracts/invoicing";

export const invoicingSlice = defineSlice({
  name: "invoicing",
  permissions: invoicingPermissions,
  definitions: (registry) => ({
    invoice: registry.tag("Invoice"),
    draft: registry.tag("Draft"),
    billedTo: registry.relationship("BilledTo"),
  }),
  guards: (defs) => [
    async ({ mutation, read }) =>
      mutation.type === "create" ||
      (mutation.type === "addTag" &&
        (mutation.tag === defs.invoice || mutation.tag === defs.draft)) ||
      (mutation.type === "addEdge" &&
        mutation.relationship === defs.billedTo &&
        (await read.hasResourceAccess(mutation.target, "invoice.create"))),
  ],
  setup(ctx) {
    const api = createInvoicingApi(ctx); // ctx.command(...) stages writes on a Session
    ctx.routes(
      sliceRoute(createInvoice, async (http) =>
        http.respond(await api.create(http.context, http.body, http.idempotencyKey)),
      ),
    );
    return api;
  },
});

const handler = createEngineHttpHandler(engine); // every slice's routes, authenticated by the engine
```

`composeHttpRoutes` (`packages/server/src/http/compose.ts`) matches the route against the one route table, requires a bearer token, validates `x-tenant-id` (and `idempotency-key` when the contract is `idempotent`), calls `authenticate`, validates params, query, body and the response against the route's contract, translates `AccessError` and Zod failures into the contracted error responses, and optionally traces the request. A route's handler receives the validated input and a verified context. The slice's command applies the slice guards when its `Session` flushes, commits, then returns the result. A rejection rolls back the transaction and becomes an HTTP error. The browser receives the result or error through its typed client. Production declares its routes in the slices (`packages/server/src/modules/*/routes.ts`) and serves them with `createEngineHttpHandler(engine)` (`apps/api/src/http.ts`); [docs/modules.md](docs/modules.md) walks through writing one.

### Command retries

Require an idempotency key for invoice creation and employee updates. For updates, include the target ID, expected version and patch in the input hash. Resolve a committed replay before checking the expected version again. Return a minimal receipt (entity ID and committed version) after current authorisation. The client sends the same key on every attempt for one intended submission. After authorisation, claim a unique (tenant, actor, command, key) record in the write transaction. Store a canonical input hash and the successful response with the mutation. Concurrent duplicates wait for the winning transaction. On a committed match, check current access to the result and return the recorded response. Reject reuse with different input as HTTP 409. Rollback releases the claim. Retain the record throughout the supported retry window and document the expiry for clients.

### Acceptance scenarios

| Scenario | Required outcome |
| --- | --- |
| Drop the response after invoice creation commits, then retry with the same key. Also race two identical submissions. | One invoice exists and authorised retries receive its original ID. Changed input with the same key receives 409. |
| Insert two lines concurrently into one invoice, then transfer a line while another writer edits it. | Each committed invoice total equals the sum of its current lines, including both parents after a transfer. |
| Warm an invoice list cache, revoke access to one invoice, then read again with the same account and role. | The next authorised lookup uses the new revision and excludes the invoice. |
| Change row visibility during a disconnect and while a stream is idle, without modifying the invoice itself. | Old cursors trigger a replacement snapshot under current permissions. A caller who loses the operation permission has the view cleared. |

## Authentication and API permissions

Authentication middleware verifies the session or bearer token and establishes who is calling. Resolve the selected tenant against current membership on the server. Treat tenant IDs, roles and permissions supplied in request bodies as untrusted input.

Use roles to group permissions within a tenant. For example, a billing viewer receives `invoice.read` and a billing clerk receives both `invoice.read` and `invoice.create`. Declare the required permission on each protected route. Deny access by default. The same person can have different roles in different tenants.

| Route | Permission | Resource check |
| --- | --- | --- |
| `GET /api/invoices/:id` | `invoice.read` | The shared read function scopes its SQL to the verified tenant and the invoices visible to this actor. |
| Invoice stream | `invoice.read` | Apply the same visibility rules to the snapshot, replay and live deltas. End delivery if access is revoked. |
| `POST /api/invoices` | `invoice.create` | The transaction verifies access to the customer and enforces guards on each proposed write. |

The HTTP adapter authenticates the caller and can reject missing permissions early. The shared read or command handler enforces the permission for direct server calls too. Feature flags control availability and never grant a permission. Return HTTP 401 for a missing or invalid session and 403 for an authenticated caller missing the action permission. A scoped lookup may return 404 to conceal the existence of an inaccessible invoice.

## Telemetry and observability

Tracing and structured JSON logging are implemented by the shipped `AsyncLocalStorage`-backed tracer in `packages/server/src/ecs/telemetry.ts` (`requestSpan`, `span`, `TraceRecord`, `TraceSink`) and the HTTP trace wrapper in `packages/server/src/http/trace.ts` (`withHttpTrace`; `jsonTrace` lives in `apps/api/src/index.ts`), using W3C `traceparent` helpers in `packages/contracts/telemetry.ts`. `apps/api/src/index.ts` wires `withHttpTrace(..., jsonTrace)` at the server entry points (and `composeHttpRoutes` accepts `options.trace`) before authentication so rejected requests are observable with an `x-request-id` correlation header (`traceId`) and nested spans share `traceId` across HTTP, stream, read, command, transaction and SQL operations.

| Instrument here | Record |
| --- | --- |
| HTTP trace wrapper (`withHttpTrace`) | One `"request"` `TraceRecord` completion log with stable route label (`operation`), `status`, `durationMs`, `outcome` (`"success"`, `"failure"`, or `"aborted"`), `traceId` and `spanId`. |
| Shared reads and commands (`span`) | Nested `"read"`, `"command"` and `"sql"` spans under the active `AsyncLocalStorage` trace scope, propagating `traceId` and `parentSpanId`. |
| ECS transaction | Transaction spans (`"transaction"`) and allowlisted failure `reason` codes (`"unauthenticated"`, `"forbidden"`, `"feature_disabled"`, `"conflict"`). |
| Streaming reads | `"stream"` span wrapping SSE body pulls and cancellations, recording stream lifetime and `"success"`, `"failure"` or `"aborted"` outcome separately from the initial HTTP response. |

Use stable route and operation names (`operation(request)` in `packages/server/src/http/trace.ts`). Keep `traceId` (`x-request-id`) in logs and traces. `TraceRecord` allowlists metadata fields and omits tokens, cookies, SQL parameters and invoice or employee payloads; `jsonTrace` writes each record via `console.info(JSON.stringify(record))` and catches sink export failures so telemetry never alters application outcomes. If a feature requires an audit record of a mutation, persist it in `jarvis.entity_history` within the same transaction so sampling or log loss cannot lose it.

## Database isolation acceptance criteria

Use a dedicated non-owner runtime role with no BYPASSRLS privilege and tenant row policies on protected tables. Use a separate role for migrations. Bind verified actor and tenant transaction-locally on the checked-out connection before accessing protected data, including SQL reads. Missing context denies access. Scope relationship keys by tenant and enforce composite foreign keys from both source and target to (tenant, entity ID). Run integration checks using the actual runtime role: switch tenants on the same pooled connection after commit and rollback, attempt a cross-tenant edge, and verify that neither stale context nor forged request IDs grant access.

Test a field-only downgrade while watching an employee and while disconnected. Both paths must remove salary even if the employee stays visible. Revoke an idle session, drop the terminal event and verify the reconnect denial clears client state. Repeat with a disabled feature.

## Client-observed p91 acceptance criteria

Record separate histograms for SDK GET and POST start to usable result, watch start to applied snapshot, reconnect to caught-up state, and commit to applied live delta. End replay with a `caughtUp` control event carrying the replay high-water cursor so the client can measure completion. Use correlated timestamps with known clock uncertainty for cross-host delta latency. Aggregate histogram counts across instances before calculating p91. Report the observation window, sample count, errors and timeouts alongside successful latency.

Benchmark representative tenant sizes and concurrency, reporting cache hits and misses, warm and cold starts, retries and lock waits. Include concurrent writes to one invoice and simultaneous stream resets and cache misses after a tenant visibility change. Establish a reviewed numerical budget for each operation from baseline measurements and product requirements before release. Treat each budget as pending until measured.


## React client contract for HRMS

This section is partly shipped and partly proposed. `apps/web/src/` uses plain TypeScript controllers (`controller.ts`, `employee-controller.ts`), not React. `packages/client/src/index.ts` ships `client.employees.get`, `update`, `beginEdit` and `watch`. `client.employees.list` and the React provider bindings below are **proposed extensions**.

Create one SDK client per authenticated actor and selected tenant. Send the selected tenant on every request. The server derives actor identity from the verified session and checks current membership. In React, key the authenticated provider by session and tenant. Give each mounted provider its own query cache and cancellation scope. On switch or logout, clear the old cache and drafts, abort outstanding work and dispose of streams. Discard completions from a disposed scope even if cancellation races with a response. During server rendering, create the provider state per request.

### Directory, profile and edit

The SDK calls below are used by directory, profile and submit handlers respectively; `client.employees.list` is proposed and not yet in `packages/client/src/index.ts`. A query hook supplies its cancellation signal and deduplicates equivalent reads.

```ts
const page = await client.employees.list(
  { search, departmentId, sort: "name", after: cursor, limit: 50 },
  { signal }
);

const employee = await client.employees.get(id, { signal });

// Open once when the user enters edit mode.
const edit = client.employees.beginEdit(employee);
edit.set("preferredName", "Alex");

// Save freezes the patch, base version and idempotency key for this submission.
await edit.save();
```

The directory returns `{ items, nextCursor }`. Sort by name and then employee ID to break ties. Bind the opaque cursor to the tenant, visibility scope, filters and ordering. Reset pagination when search, filter or scope changes. Cache keys include actor, tenant, operation and normalised arguments. Open a profile by ID directly, including when landing on a deep link.

Return only permitted fields. Omit salary when the caller lacks permission to read it. Reserve an explicit null for a visible field with no recorded value. Include an `editableFields` list calculated for this actor and record in each authorised profile. Display readable fields and enable editing only for fields on the list. Recheck field permissions on the server. If a field becomes read-only, remove its pending change. If read access is lost, purge its value from the store, original values and draft.

The SDK edit session captures the original permitted values and base version when editing starts. Live refreshes update the profile store while the edit session retains that base. Advance the base only after a confirmed save or explicit reconciliation. Retry an uncertain save with its frozen request and original key. A reconciled or otherwise changed submission gets a new key.

Compare the submitted version atomically during the guarded update and advance it on success. On HTTP 409 with code `stale_version`, preserve permitted draft fields, refetch the authorised profile and let the user reconcile before submitting against the new version. On validation failure return `validation_failed` with field errors. On `feature_disabled` or access denial, clear the affected protected state and stop automatic retries. On success refresh the profile and affected directory pages.

### Profile store and subscription lifecycle

The SDK profile store is the sole writer of client profile state. GETs, refetches, watch events and command completions pass through it. Tag each pending operation with the current session, tenant and local access generation. On revocation or visibility reset, advance the generation before evicting or replacing data and invalidating related directory entries. Discard pending completions from earlier generations even when abort races with delivery. Within a generation, compare server-issued projection revisions across GET and watch results and discard older results. The revision must advance when any projected field or edit permission changes. An update receipt triggers an authorised refresh and cannot recreate an evicted record. After terminal denial, only a newly authorised load may reopen the view.

Share one subscription per scoped query key. On last unsubscribe or effect cleanup, abort its signal. Aborting completes the iterator and disables reconnect. A transient disconnect initiates SDK resume. A terminal denial, including one received on reconnect, yields one typed `{ type: "revoked" }` event and completes the iterator. The cache adapter evicts the profile and invalidates affected directory projections before rendering again. A replacement snapshot overwrites the complete profile and drops withdrawn fields from drafts. A late delta from a disposed subscription cannot overwrite a newer snapshot.

| Acceptance scenario | Expected client behaviour |
| --- | --- |
| Switch tenants while an employee search, profile GET and watch are in flight. | Late results cannot reach the new provider. Old profile data and drafts disappear on switch. |
| Two HR staff submit changes from the same employee version. | One update commits. The other receives a typed conflict and retains its permitted draft for reconciliation. |
| Remove salary access, then revoke profile access during a reconnect. | The replacement snapshot clears salary. The terminal denial evicts the profile and ends retries. |
| Change directory filters, navigate away and remount. | Pagination resets, abandoned requests are cancelled and the active screen receives results only for its current query key. |
| A watch updates the profile after typing begins. | Save uses the captured base version and receives a conflict if another writer committed. |
| A delayed GET completes after revocation or after a newer watch snapshot. | The store rejects the obsolete generation or projection revision. Revoked data stays evicted. |
| Salary remains visible but loses edit permission while a draft is open. | Salary remains readable, its pending change disappears, and Save excludes it. |
| An employee update commits but its response is lost. | Retrying the frozen submission returns its authorised receipt and advances the employee version only once. |

## Rules and cohorts

Each feature supplies a subject's facts and a target. The shared evaluator in `packages/rules/` applies the rules for that target and returns membership plus the IDs of matching include and exclude rules. It accepts scalar facts and equality comparisons. A rule matches all or any of its criteria. Evaluate each target independently: a person may belong to several cohorts. An exclusion wins within its target. With no inclusion match, the subject stays outside.

For the user-management UI, label a rule **Include people when** or **Exclude people when**, followed by **all conditions match** or **any condition matches**. For a Sales role, include when department equals Sales and employment is active. Exclude when access is suspended. A person matching both appears outside this cohort with the suspension rule as the reason. Distinguish “Excluded by rule” from “No inclusion matched” when explaining the result.

The security module owns the mapping from a cohort to a role or permission-matrix entry. The UI previews membership and explains it. The server evaluates authoritative tenant-scoped facts for access decisions. Before accepting admin-authored rules, validate their fields, operators, value types and target against the feature's allowed vocabulary. Require complete security facts before granting access, since a missing fact cannot match an exclusion.

## Application vocabulary catalogue

The deployed policy registry uses `applicationVocabularyV1` ([application vocabulary version 1](packages/server/src/vocabulary/v1.ts)). Each approved entry keeps a canonical value schema, units, and two named use contexts under a stable PascalCase storage name. Independently installed slices use the same qualified IDs. Registering an approved name with a different schema or unit is rejected. A `Registry` built with a catalogue, as `createEcsEngine({ vocabulary })` builds, rejects framework components, so the engine's own built-in components cannot supply a policy registry's vocabulary.

The employee editor uses the authorized live projection and captures the edit's starting version. It carries the same patch, version and idempotency key across a lost response. A visibility reset clears withdrawn values from the browser inputs and local draft. The optional `hrms.cache.enabled` flag permits disposable profile cache entries keyed by the current durable journal and visibility revisions.

The `EcsEngine` also supports soft delete through `entity.archive()` and `entity.restore()`, and an append-only audit trail in `jarvis.entity_history` (see [Soft delete and audit history](#soft-delete-and-audit-history)).
