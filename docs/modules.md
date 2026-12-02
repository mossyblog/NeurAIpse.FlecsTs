# Building a Vertical Slice on `@mossyblog/flecs-ts`

A vertical slice owns one domain capability end-to-end: its reviewed vocabulary entries, tags/components/relationships, deny-by-default mutation guards, commands and reads, SSE stream views, and HTTP route bindings.

Slices are written exclusively against the **public module API** (`@mossyblog/flecs-ts` and neutral contracts in `@mossyblog/flecs-ts/contracts/core` plus your host application's contract files). They never import database drivers (`pg`), `postgresAdapter`, or `@mossyblog/flecs-ts` internal modules. Use `@mossyblog/flecs-ts/lint`'s `createModuleBoundaryRule` and `createEcsBoundaryRule` to enforce that separation automatically.

Recommended directory layout for a slice in a host project:

```text
contracts/tasks.ts            Zod schemas & defineRoute() HTTP contracts
modules/tasks/
  vocabulary.ts               Reviewed ApprovedComponent definitions
  definitions.ts              Registry tag, relationship & component registrations
  permissions.ts              PermissionDeclaration list & feature flag name
  view.ts                     Stream view-prefix & key builder
  guard.ts                    Deny-by-default SliceGuard(s)
  api.ts                      Commands, reads & stream readers
  routes.ts                   sliceRoute() / streamRoute() bindings
  slice.ts                    defineSlice({ ... }) export
```

---

## 1. Vocabulary & Definitions

Every ECS entity holds **tags** (presence-only classification), **components** (schema-validated JSON values), and **relationships** (directed links from one entity to another, such as built-in `ChildOf` and `IsA`). Never store internal entity IDs inside a component payload; model internal entity links as relationships.

Policy-enforced engines validate registered components against a frozen `VocabularyCatalog`. Each component entry carries a Zod schema, `units`, `description`, and two independent `contexts`:

```ts
// modules/tasks/vocabulary.ts
import { externalId, type ApprovedComponent } from "@mossyblog/flecs-ts";
import { z } from "zod";

export const tasksComponents = Object.freeze({
  Title: Object.freeze({
    schema: z.string().trim().min(1).max(200),
    units: "text",
    description: "Display headline for a record",
    contexts: Object.freeze(["Task queue", "Checklist item"]),
  }),
  ExternalOwner: Object.freeze({
    schema: z.object({ actorId: externalId(z.string().uuid()) }).strict(),
    units: "external actor UUID",
    description: "Identity provider actor that owns the record",
    contexts: Object.freeze(["Task ownership", "Audit attribution"]),
  }),
} satisfies Record<string, ApprovedComponent>);
```

Notes on special helpers:
- **`externalId(schema?)`** exempts a third-party identifier (such as an OAuth subject UUID or external CRM ID) from the recursive reference-key and UUID rejection checks on components.
- **`versionComponent(registry)`** registers the shared optimistic revision component `Version` across slices (marked shared via `shareDefinition` so modifying an entity's version obeys the entity's own slice owners).
- **`extendVocabulary(baseCatalog, extraComponents)`** merges your slice catalogues onto a base catalog (such as `securityVocabulary` from `@mossyblog/flecs-ts/security`) and throws `InvariantError` on duplicate component names.

Register definitions once inside your slice's `definitions(registry, required)` hook:

```ts
// modules/tasks/definitions.ts
import {
  protectChildren,
  versionComponent,
  type Registry,
} from "@mossyblog/flecs-ts";
import { tasksComponents } from "./vocabulary";

export function registerTaskDefinitions(registry: Registry) {
  const titleMeta = tasksComponents.Title;
  const ownerMeta = tasksComponents.ExternalOwner;

  return {
    task: registry.tag("Task"),
    folder: protectChildren(registry.tag("TaskFolder")),
    title: registry.component("Title", titleMeta.schema, {
      description: titleMeta.description,
      secondUse: titleMeta.contexts[1],
      units: titleMeta.units,
      contexts: titleMeta.contexts,
    }),
    owner: registry.component("ExternalOwner", ownerMeta.schema, {
      description: ownerMeta.description,
      secondUse: ownerMeta.contexts[1],
      units: ownerMeta.units,
      contexts: ownerMeta.contexts,
    }),
    version: versionComponent(registry),
  };
}

export type TaskDefinitions = ReturnType<typeof registerTaskDefinitions>;
```

---

## 2. Defining the Slice

`defineSlice` declares slice metadata, dependencies, owned stream view prefixes, permissions, optional host storage extensions, guards, and runtime setup:

```ts
// modules/tasks/slice.ts
import { defineSlice } from "@mossyblog/flecs-ts";
import { buildTasksApi } from "./api";
import { registerTaskDefinitions } from "./definitions";
import { taskGuard } from "./guard";
import { tasksPermissions } from "./permissions";
import { buildTaskRoutes } from "./routes";

export const tasksSlice = defineSlice({
  name: "tasks",
  // requires: ["projects"],   // Must register first; definitions exposed on `required.projects`
  // uses: ["notifications"],  // Optional slices visible in `setup(ctx)` if mounted
  views: ["task:"],            // Stream view-name prefixes owned by this slice
  permissions: tasksPermissions,
  // extensions: ["auditLog"], // Host PostgresAdapter extensions read via `ctx.extension`
  definitions: (registry) => registerTaskDefinitions(registry),
  guards: (defs) => [taskGuard(defs)],
  setup(ctx) {
    const api = buildTasksApi(ctx);
    ctx.routes(...buildTaskRoutes(api));
    return api; // Accessible via `engine.slice<TasksApi>("tasks")`
  },
});
```

### Permission Catalogue Declarations

Every action referenced by a route or `ctx.command` / `ctx.read` / `ctx.stream` call must be declared once across the engine's slices:

```ts
// modules/tasks/permissions.ts
import type { PermissionDeclaration } from "@mossyblog/flecs-ts";

export const tasksFeature = "tasks.enabled";

export const tasksPermissions: readonly PermissionDeclaration[] = [
  { action: "tasks.save", label: "Save tasks", feature: tasksFeature },
  { action: "tasks.read", label: "Read tasks", feature: tasksFeature },
];
```

When `engine.seal()` runs, the engine aggregates all slices' declarations into `engine.permissionCatalogue()` (also exposed as `ctx.catalogue` and the final argument of `guards`). Sealing fails closed if two slices declare conflicting labels for the same action or if a mounted route names an undeclared permission.

`setup(ctx)` requires **policy storage** (such as `postgresAdapter(...)` or `createTestEngine(...)`). Sealing an engine with basic non-policy `StorageAdapter` when any slice declares `setup` throws `InvariantError`.

---

## 3. Commands, Systems, Pipelines, and Observers

### Authorized Idempotent Commands (`ctx.command`)

```ts
// Inside buildTasksApi(ctx)
ctx.command(
  context,
  {
    permission: "tasks.save",
    feature: tasksFeature,
    command: "tasks.save",
    key: idempotencyKey, // Required non-empty Idempotency-Key
    input: parsedBody,   // Fingerprinted via SHA-256 of canonical JSON
    checkInput: async () => true,
    checkResult: async (read, id) => (await loadOwnedTask(read, context, id)) !== undefined,
  },
  async (session) => {
    const task = session.create();
    task.add(ctx.definitions.task);
    task.set(ctx.definitions.title, parsedBody.title);
    task.set(ctx.definitions.owner, { actorId: context.actorId });
    task.set(ctx.definitions.version, 0);
    await session.publishView(taskView(task.id), {
      id: task.id,
      title: parsedBody.title,
      version: 0,
    });
    return { id: task.id, version: 0 };
  },
);
```

- `checkInput` and `checkResult` run over a `ReadSession` before and after execution; returning `false` throws `AccessError("forbidden")`, or throw `AccessError("not_found")` to conceal existence.
- Keep `execute` free of external side effects because transient storage conflicts (`40P01` or `23505` history sequence races) automatically retry the command.
- On idempotent replay (matching `(tenant, actor, command, key)` and canonical input hash), `checkInput`, `checkResult`, permission, and feature availability are re-checked before returning the stored response. Different input under an existing key yields `409` `idempotency_conflict`.

### Systems, Pipelines, and Observers

Use `ctx.system`, `ctx.pipeline`, and `ctx.runPipeline` inside a dependent slice (`requires: ["tasks"]`) to maintain derived state in the same transaction:

```ts
// Dependent checklist slice: requires: ["tasks"]
setup(ctx) {
  const tasks = ctx.required.tasks as TaskDefinitions;
  const { itemTag, completedTag, remainingCount, recalculateTag, childOf } = ctx.definitions;

  const recalculate = ctx.system("ChecklistRemaining", {
    query: [tasks.task],
    tags: [recalculateTag],
    async run(session, rows) {
      for (const { entity: task } of rows) {
        const remaining = await session
          .query([itemTag, session.pair(childOf, task)])
          .not(completedTag)
          .count();
        task.set(remainingCount, remaining);
      }
    },
  });

  const pipeline = ctx.pipeline("RecalculateTaskCounts").select(recalculateTag);
  // Inside a command execute callback:
  // await ctx.runPipeline(pipeline, session, { subjects: [taskId] });
}
```

- A system's staged writes flush when `run` returns, and every mutation it stages is attributed to **the slice that registered the system** (`ecs-core.md` D12), not the caller's issuer slice.
- Declare observers via `ctx.observer(name, terms?).event(OnAdd | OnSet | OnRemove | customEvent).each(({ event, id, payload, entity, session }) => ...)`. `OnRemove` fires before the removal is applied; `OnAdd` and `OnSet` fire right after their prefix batch writes; observer nesting is capped at depth 32.

---

## 4. Authorized Reads (`ctx.read`)

```ts
const task = await ctx.read(
  context,
  { permission: "tasks.read", feature: tasksFeature },
  async (read) => {
    const entity = await read.tryLoad(id, { include: [title, owner, version] });

    if (!entity?.has(taskTag) || entity.get(owner)?.actorId !== context.actorId) {
      throw new AccessError("not_found");
    }

    return {
      id: entity.id,
      title: entity.get(title) ?? "",
      version: entity.get(version) ?? 0,
    };
  },
);
```

Hidden or unauthorized resources should be indistinguishable from missing resources (`AccessError("not_found")`).

---

## 5. Guards & Ownership

A slice guard is a fail-closed, deny-by-default check invoked during flush for every mutation touching definitions or views that the slice owns (`ecs-core.md` D12):

```ts
// modules/tasks/guard.ts
import type { SliceGuard } from "@mossyblog/flecs-ts";
import type { TaskDefinitions } from "./definitions";

export function taskGuard(defs: TaskDefinitions): SliceGuard {
  return async ({ context, mutation, read, created }) => {
    if (mutation.type === "create") {
      return true;
    }

    if (mutation.type === "addTag") {
      return mutation.tag === defs.task || mutation.tag === defs.folder;
    }

    if (
      mutation.type === "setComponent" &&
      (mutation.component === defs.title || mutation.component === defs.owner)
    ) {
      if (created(mutation.entity)) {
        return true;
      }

      const existing = await read.tryLoad(mutation.entity, { include: [defs.owner] });
      return existing?.get(defs.owner)?.actorId === context.actorId;
    }

    if (mutation.type === "publishView") {
      return mutation.view.startsWith("task:");
    }

    return false;
  };
}
```

### Ownership Rules

| Mutation | Owning Slice(s) Required to Grant |
| --- | --- |
| `addTag`, `removeTag`, `setComponent`, `removeComponent`, `removePair` | The slice whose `definitions` registered that tag or component |
| `addEdge`, `removeEdge` of a slice-registered relationship | The slice that registered that relationship |
| `publishView` | The slice whose `views` prefix matches (or the issuing slice when undeclared) |
| `destruct`, `archive`, `restore`, `rename`, `emit`, `ChildOf`/`IsA` edges | **Every** slice owning a tag or component present on the entity (or the issuer when none are owned) |
| `ChildOf` edge onto/off an entity carrying a `protectChildren(...)` tag | The guardian slice(s) owning the protected tag **and** the child's owning slice(s); write must be attributed to a guardian |
| `create`, `enqueue`, `invalidateVisibility` | The issuing slice (or registering slice for a system/observer) |

- A slice with omitted or empty `guards` denies all writes to its definitions by default.
- Composition-root `extraGuards` (`createEcsEngine({ guards })`) are **AND-only** restrictions evaluated after slice grants; they can refuse writes, never grant them.
- `effects` lets a guard enforce post-conditions on a command, such as `effects.requirePublication(view)` or `effects.requireVisibilityInvalidation()`.
- Inside a guard, `read` sees the command's earlier staged ops already applied to the store; use `created(mutation.entity)` rather than checking storage existence to tell newly created entities from existing ones.

---

## 6. HTTP Contracts, Errors, and Watch Streams

Declare routes once using `defineRoute` from `@mossyblog/flecs-ts/contracts/core`:

```ts
// contracts/tasks.ts
import { z } from "zod";
import { commonErrors, defineRoute, watchEventSchema } from "@mossyblog/flecs-ts/contracts/core";

export const taskSummarySchema = z
  .object({ id: z.string().uuid(), title: z.string(), version: z.number().int() })
  .strict();

export const taskRoutes = Object.freeze({
  save: defineRoute({
    name: "tasks.save",
    method: "POST",
    path: "/api/tasks",
    permission: "tasks.save",
    idempotent: true,
    body: z.object({ title: z.string().min(1) }).strict(),
    successStatus: 201,
    response: z.object({ id: z.string().uuid(), version: z.number().int() }).strict(),
    errors: { ...commonErrors, idempotency_conflict: 409 },
  }),
  rename: defineRoute({
    name: "tasks.rename",
    method: "PATCH",
    path: "/api/tasks/:id",
    permission: "tasks.save",
    idempotent: true,
    params: z.object({ id: z.string().uuid() }).strict(),
    body: z.object({ title: z.string().min(1), expectedVersion: z.number().int() }).strict(),
    successStatus: 200,
    response: taskSummarySchema,
    errors: {
      ...commonErrors,
      idempotency_conflict: 409,
      stale_version: 409,
      title_unchanged: 422,
    },
  }),
  watch: defineRoute({
    name: "tasks.watch",
    method: "GET",
    path: "/api/tasks/:id/watch",
    permission: "tasks.read",
    params: z.object({ id: z.string().uuid() }).strict(),
    stream: true,
    successStatus: 200,
    response: watchEventSchema(taskSummarySchema),
    errors: commonErrors,
  }),
});
```

Bind HTTP and SSE routes in `routes.ts`:

```ts
// modules/tasks/routes.ts
import { sliceRoute, streamRoute } from "@mossyblog/flecs-ts";
import { taskRoutes } from "../../contracts/tasks";
import type { TasksApi } from "./api";

export function buildTaskRoutes(api: TasksApi) {
  return [
    sliceRoute(taskRoutes.save, async (http) =>
      http.respond(await api.trySave(http.context, http.body, http.idempotencyKey)),
    ),
    sliceRoute(taskRoutes.rename, async (http) =>
      http.respond(await api.tryRename(http.context, http.params.id, http.body, http.idempotencyKey)),
    ),
    streamRoute(taskRoutes.watch, (stream) =>
      api.tryWatch(stream.context, stream.params.id, stream.cursor, stream.caughtUp),
    ),
  ];
}
```

And implement `tryWatch` using `ctx.stream`:

```ts
ctx.stream(context, {
  permission: "tasks.read",
  feature: tasksFeature,
  view: taskView(id),
  cursor,
  caughtUp,
  snapshot: async (read) => loadTaskView(read, context, id),
  project: async (read, published) =>
    (await canReadTask(read, context, id)) ? taskSummarySchema.parse(published) : undefined,
});
```

`composeHttpRoutes` validates error status consistency at composition time: redefining a platform code (`commonErrors`, `idempotency_conflict`, `stale_version`, etc.) or assigning two different statuses to the same custom code across routes throws `InvariantError` at startup.

---

## 7. Concurrency & Explicit Row Locks (`lockEntities`)

Commands run at PostgreSQL `READ COMMITTED` by default. Any command that reads current state to make a conditional or optimistic-version write **must** acquire ordered entity row locks first and inspect values from the locked handle:

```ts
const task = await session.load(id, { include: [title, owner, version] });
await session.lockEntities([task]); // Acquires FOR NO KEY UPDATE locks in ID order & refreshes handles

const current = task.get(version) ?? 0;

if (current !== input.expectedVersion) {
  throw new AccessError("stale_version");
}

task.set(title, input.title);
task.set(version, current + 1);
```

Because `lockEntities` invalidates non-fresh cached state and re-hydrates tracked handles in place, reading after `lockEntities` sees the latest committed values.

---

## 8. Host Storage Extensions

If a slice needs to query or append to a host-specific non-ECS SQL table inside the same Postgres transaction:

1. Declare `extensions: ["auditLog"]` on `defineSlice(...)`.
2. Pass `extensions: { auditLog: myFactory }` to `postgresAdapter(...)` (and an in-memory equivalent in `createTestEngine({ extensions })`).
3. Authorize access on `createEcsEngine({ extensionAccess: { auditLog: ["mySlice"] } })`.
4. Obtain the scoped helper inside `ctx.command` / `ctx.read` with `ctx.extension<MyExt>(session, "auditLog")`.

---

## 9. Composition & Boundary Linting

In your host application's composition root:

```ts
import { createEcsEngine, extendVocabulary } from "@mossyblog/flecs-ts";
import { composeHttpRoutes } from "@mossyblog/flecs-ts/http";
import { openRuntimePool, postgresAdapter } from "@mossyblog/flecs-ts/postgres";
import { securitySlice, securityVocabulary } from "@mossyblog/flecs-ts/security";
import { tasksSlice } from "./modules/tasks/slice";
import { tasksComponents } from "./modules/tasks/vocabulary";

export const appVocabulary = extendVocabulary(securityVocabulary, tasksComponents);

export async function createAppHandler(databaseUrl: string, verifyIdentity: VerifyIdentity) {
  const pool = await openRuntimePool(databaseUrl);
  const engine = createEcsEngine({
    storage: postgresAdapter({ pool, verifyIdentity }),
    vocabulary: appVocabulary,
    modules: [securitySlice, tasksSlice],
  }).seal();

  return composeHttpRoutes(engine.routes(), { authenticate: engine.authenticate });
}
```

Configure ESLint in your host repository using `@mossyblog/flecs-ts/lint`:

- `createEcsBoundaryRule({ root, vocabularyFile, vocabularyExport, groupedSliceDirs, adapterDirs, apiDirs, compositionFiles, seedFeatureNames: securityFeatureNames })`
- `createModuleBoundaryRule({ root, groupedSliceDirs, appDirs, publicIndexes, extraModuleApi })`
- `ecsVocabulary`

---

## 10. Testing Vertical Slices

### In-Memory Unit Tests (`@mossyblog/flecs-ts/testing`)

```ts
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createTestEngine, readEvents } from "@mossyblog/flecs-ts/testing";
import { tasksSlice } from "../modules/tasks/slice";
import { appVocabulary } from "../vocabulary";

test("unauthorized actor cannot save or watch a task", async () => {
  const world = createTestEngine({
    slices: [tasksSlice],
    vocabulary: appVocabulary,
    actors: { alice: ["tasks.save", "tasks.read"], bob: [] },
    features: ["tasks.enabled"],
    http: { recheckInterval: 5 },
  });

  const denied = await world.call("bob", "POST", "/api/tasks", {
    key: randomUUID(),
    body: { title: "Denied" },
  });
  assert.equal(denied.status, 403);

  const created = await world.call("alice", "POST", "/api/tasks", {
    key: randomUUID(),
    body: { title: "Shipped" },
  });
  assert.equal(created.status, 201);
  const { id } = created.body as { id: string };

  const stream = await world.http("alice", "GET", `/api/tasks/${id}/watch`);
  const events = await readEvents(stream, 1);
  assert.equal(events[0]?.type, "snapshot");
});
```

### Real Postgres Integration Tests (`@mossyblog/flecs-ts/testing/postgres`)

Use `createPostgresTestEngine` (same `TestWorld` API plus `admin`, `setFeature`, and `end()`) for locking races, RLS isolation, receipt replay, and stream journal behavior under the non-owner `flecs_runtime` role:

```ts
const world = await createPostgresTestEngine({
  slices: [tasksSlice],
  vocabulary: appVocabulary,
  actors: { alice: ["tasks.save", "tasks.read"], bob: ["tasks.read"] },
  features: ["tasks.enabled"],
});
// Uses options.runtimeUrl / options.adminUrl, or FLECS_RUNTIME_URL / FLECS_ADMIN_URL
```

Each `createPostgresTestEngine` call provisions a fresh tenant UUID and fresh memberships/features so integration tests remain isolated and re-runnable.

---

## 11. Platform Boundaries & Design Constraints

- **No cross-slice direct imports:** Slices share schemas via contract files and ECS definitions explicitly via `requires: ["otherSlice"]` (`ctx.required`).
- **Authorized query push-down:** Public `session.query(...)` and `read.query(...)` push filters and SQL grant checks down automatically; lower-level `QueryRow.entity` handles exist for read field inspection and IDs. Always inspect resource ownership explicitly (`read.hasResourceAccess(id, permission)` or component owner checks) inside commands and reads.
- **`managedPolicy` and `provisionsMembership`:** Reserved strictly for `@mossyblog/flecs-ts/security`'s `securitySlice`; domain slices authorize resources and operations inside `guards`, `checkInput`, `checkResult`, and `ctx.read`.
- **`enqueue` durable events:** Event names are chosen by the issuing slice; only the issuing slice's guard decides `enqueue` writes (`ecs-core.md` D12).
