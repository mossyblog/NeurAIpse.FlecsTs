# Building a module

A module is one vertical slice of the product: its vocabulary, its guards, its commands and reads, and
its HTTP routes. You write it against the **public API only** (`packages/server/src/index.ts` and
`packages/contracts`), so the engine can be refactored underneath without touching you. Lint enforces
it: a file under `packages/server/src/modules/**` that imports a transaction, the runtime, storage or
the Postgres package fails `npm run lint` ([`lint/module-boundary.mjs`](../lint/module-boundary.mjs)
holds the list of names a module may take from the index). The index exports exactly that list plus the
composition-root names (`createEcsEngine` and friends, which a module never imports), and a lint fixture fails
when the index and the two lists drift apart: there is no other public surface.

The reference module is **notes** (`packages/server/src/modules/notes/`, contracts in
`packages/contracts/notes.ts`). Every snippet below is from it, except the systems, pipelines and
observers in section 3, which come from **invoice-lines** (`packages/server/src/modules/invoice-lines/`),
the first production slice written on this API. Notes is registered only in tests, never in
`defaultApplicationSlices`; invoice-lines is registered there.

```
packages/contracts/notes.ts            routes + schemas, shared with the client
packages/server/src/modules/notes/
  vocabulary.ts   reviewed components      guard.ts   who may write
  definitions.ts  tags and components      api.ts     commands and reads
  routes.ts       contract -> API call     slice.ts   defineSlice(...)
  view.ts         the stream view's name   permissions.ts   action declarations
```

## 1. Vocabulary and definitions

State is entities carrying **tags** (a marker), **components** (a value) and **relationships**
(entity to entity). Never store an entity id in a component: use a relationship.

Components are reviewed. A policy engine is built with a catalogue (`VocabularyCatalog`) and rejects a
component that is not in it, with the exact schema instance and meaning, plus two distinct contexts
that reuse it. A module ships its entries and the composition root merges them:

```ts
// vocabulary.ts
export const notesComponents = Object.freeze({
  Title: reviewed(
    z.string().trim().min(1).max(200),
    "text",
    "Headline a person gave a record",
    ["Note title", "Document title"],
  ),
  Author: reviewed(
    z.object({ actorId: externalId(z.string().uuid()) }).strict(), // an actor is not an entity
    "actor identity",
    "The actor that wrote a record",
    ["Note author", "Document author"],
  ),
});
// composition root: createEcsEngine({ vocabulary: withNotesVocabulary(applicationVocabularyV1), ... })
```

```ts
// definitions.ts: names are global across slices, so pick distinctive ones
export function registerNoteDefinitions(registry: Registry) {
  return {
    note: registry.tag("Note"),
    title: registerNoteComponent(registry, "Title"),
    author: registerNoteComponent(registry, "Author"),
  };
}
```

A production module's components are entries of the application catalogue (`vocabulary/v1.ts`), not a
catalogue of its own: register them with `registerApplicationComponent(registry, "State")`, and take the
optimistic-version component shared across slices with `versionComponent(registry)`. Both are on the
module API. `modules/security` is the example (`modules/security/data.ts`). A module may also import the
pure `packages/rules` evaluator.

## 2. The slice

```ts
export const notesSlice = defineSlice({
  name: "notes",
  // requires: ["other"],            slices that must be registered first; only their definitions are on `required` (frozen; any other slice's throws)
  // uses: ["later"],                 slices `setup` alone may also read: they may register after this one or be absent (undefined)
  definitions: (registry) => registerNoteDefinitions(registry),   // what this registers is owned by this slice
  // views: ["notes:"],               view-name prefixes this slice owns (ending in a colon), see section 5
  permissions: notesPermissions,      // every action this slice uses, declared once (below)
  guards: (defs) => [noteGuard(defs)],
  setup(ctx) {
    const feature = buildNotesFeature(ctx); // commands and reads
    ctx.routes(...buildNoteRoutes(feature)); // HTTP, see section 6
    return feature; // engine.slice<NotesFeature>("notes")
  },
});
```

`setup(ctx: SliceContext)` runs once when the engine seals. `ctx` offers `definitions`, `required`, `catalogue`,
`command`, `read`, `stream`, `routes`, and, for derived data and reactions, `system`, `pipeline`,
`runPipeline` and `observer` (end of section 3).

**Permissions are declared once.** `permissions` lists every action the slice uses as
`{ action, label, description?, feature? }` (`PermissionDeclaration`; `action` is dotted lowercase such as
`notes.read`, never the managed marker). When the engine seals it collects every slice's declarations into one
catalogue, `engine.permissionCatalogue()` (also `ctx.catalogue`, and the last argument of `guards` and
`managedPolicy`). Sealing fails when a route's contract names a permission nobody declared, when one action is
declared under two labels, or when a declaration is malformed; and `ctx.command`, `ctx.read` and `ctx.stream`
throw `InvariantError("undeclared permission: ...")` for a permission outside the catalogue, so the catalogue
cannot drift from the code. A command run through `engine.workspace(...)` is not checked.

`setup` needs **policy storage** (receipts, permissions, feature flags), which is what every production
engine and the test kit use. Sealing an engine over _basic_ storage with a slice that declares `setup`
throws `InvariantError("slice notes declares setup, which needs policy storage ...")`. The alternative
(running `setup` on basic storage with commands that carry no idempotency key and no permission check)
would be a second write path with different rules, and the previous behaviour (skipping `setup`
silently) left the slice without its API and routes. Slices with only `definitions` and `guards` still
register on basic storage.

## 3. Commands

A command is authorized, idempotent and atomic. `ctx.command(context, options, execute)` takes the
verified `context` (who), the one `CommandOptions` shape, and an `execute` that stages writes on a
`Session`. Writes are flushed when `execute` returns.

```ts
ctx.command(
  context,
  {
    permission: noteRoutes.save.permission, // the membership must hold it
    feature: notesFeature, // the tenant feature flag must be on
    command: noteRoutes.save.name, // stored on the receipt
    key, // the Idempotency-Key: required, a blank key is an InvariantError
    input: parsed, // fingerprinted: the same key with other input is idempotency_conflict
    checkInput: async () => true, // before execute, over a ReadSession
    checkResult: async (read, id) =>
      (await mine(read, context, id)) !== undefined, // after execute
  },
  async (session) => {
    const entity = session.create();
    entity.add(note);
    entity.set(author, { actorId: context.actorId });
    entity.set(title, parsed.title);
    return { id: entity.id }; // the result entity; replays return this receipt without executing
  },
);
```

- `checkInput` and `checkResult` are required: say explicitly who may do this and what must be true
  afterwards. Returning `false` is `forbidden`; throw `AccessError("not_found")` to hide that a thing exists.
- `execute` may run more than once (a retry after a lost race), so keep it free of side effects other than
  `session` writes.
- The result is an entity id or an object with `id` or `entityId`. A bare id string is stored on the receipt as
  is; an object is stored as `{ id, payload }`, so keep an existing command's result shape when you port it.

### Systems, pipelines and observers

A **system** is a named query and the work to do on its rows; a **pipeline** runs the systems that carry the
tags it selects. A command runs a pipeline on its own `Session`, so a derived value (a total, a counter) is
kept in step in the same transaction as the write that changed it:

```ts
// in setup(ctx), abridged from invoice-lines/totals.ts
ctx.system("InvoiceTotals", {
  query: [drafts.invoice, drafts.draft], // required terms; `optional: [...]` terms are bound when present
  tags: [lines.totals], // what a pipeline selects by
  async run(session, invoices) {
    for (const { entity: invoice } of invoices) {
      let sum = 0n;
      await session
        .query([lines.line, session.pair(lines.childOf, invoice)])
        .optional(lines.quantity)
        .optional(lines.price)
        .each((row) => {
          sum +=
            BigInt(row.get(lines.quantity) ?? 0) *
            BigInt(row.get(lines.price) ?? 0);
        });
      invoice.set(lines.total, Number(sum));
    }
  },
});
const totals = ctx.pipeline("RecalculateInvoiceTotals").select(lines.totals);
// in a command's execute:
await ctx.runPipeline(totals, session, { subjects: [invoice] }); // only these entities' rows
```

- `run(session, rows)` receives every matched row at once. A row has `entity` (a `SessionEntity`),
  `get(component)`, `has(term)` and `target(relationship)`.
- The writes `run` stages are flushed when it returns (ecs-core.md D4), so the next system's query, and the
  command's later reads, see them. Each goes through the guards like any other write, attributed to the slice
  whose command is running (ecs-core.md D12), so a `create` a system or observer stages is decided by that slice's guards.
- A system whose non-empty `query` matches nothing does not run. An empty `query` is a task system: `run` is
  called once, with no rows. `subjects` restricts every system to those entities. `pipeline.after(a, b)` runs
  `b` before `a`; a cycle is an `InvariantError`.
- A system cannot start itself, or a pipeline that is already running, on the same `Session`.
- Names are unique across the whole engine, not per slice (systems and pipelines share one namespace, observers
  another); a clash fails when the engine seals.

An **observer** reacts to changes a command stages: `ctx.observer(name, terms?)` then
`.event(OnAdd | OnSet | OnRemove | yourEvent)` and `.each(({ event, id, payload, entity, session }) => ...)`.
`terms` narrow which entities it sees (matched in memory against the command's own state). It is delivered
right after the op that raised the event, in staged order, and gets the `Session` that staged the change, so
what it stages is guarded, processed before the next staged op and observed in turn (recursion is bounded at
depth 32). `OnRemove` is delivered before the removal is applied and sees the state before it; a destruct
announces each entity of the subtree, parent first, before its rows go.

## 4. Reads

`ctx.read(context, { permission, feature }, work)` hands `work` a `ReadSession`: `tryLoad(id, { include })`,
`query([...terms]).where(...).limit(n).page()`, `history`, `hasResourceAccess`. A thing the caller may not
see should look missing:

```ts
const entity = await read.tryLoad(id, { include: [title, author] });
return entity?.has(note) && entity.get(author)?.actorId === context.actorId
  ? entity
  : undefined;
```

## 5. Guards

A guard is the last line: it runs for every write, whoever staged it. It receives a `GuardContext`:

| field      | meaning                                                                  |
| ---------- | ------------------------------------------------------------------------ |
| `context`  | the verified tenant and actor                                            |
| `mutation` | the write being checked (`create`, `setComponent`, `addTag`, `addEdge`…) |
| `read`     | a read-only `ReadSession` that sees the command's own earlier writes     |
| `created`  | `created(entity)`: did this command create the entity?                   |
| `effects`  | `requirePublication(view)`, `requireVisibilityInvalidation()`            |

```ts
export function noteGuard(defs: NoteDefinitions): SliceGuard {
  return async ({ context, mutation, read, created }) => {
    if (mutation.type === "create") return true;
    if (mutation.type === "addTag") return mutation.tag === defs.note;
    if (mutation.type === "setComponent" && mutation.component === defs.title) {
      if (created(mutation.entity)) return true;
      const stored = await read.tryLoad(mutation.entity, {
        include: [defs.author],
      });
      return stored?.get(defs.author)?.actorId === context.actorId;
    }
    return false;
  };
}
```

**A guard decides what its slice owns, and only that** ([ecs-core.md D12](architecture/ecs-core.md)). Your guard is
consulted for a write to a tag, component or relationship your `definitions` registered, for a view under a prefix you
declared in `views`, and for the mutations your own commands issue that name nothing owned (`create`, `enqueue`,
`invalidateVisibility`). It is never consulted for another module's definitions, so a guard that returns `true` for
everything still cannot approve a write to someone else's data, and nobody else's guard can approve yours. Return `true`
to grant, `false` to refuse; throw `AccessError` to refuse with a code.

| the mutation                                                                | who must grant it                                                      |
| --------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| a tag, component, pair or relationship                                      | the module that registered it                                          |
| `publishView`                                                               | the module that declared the view's prefix (undeclared: the issuer)    |
| `destruct`, `archive`, `restore`, `rename`, `emit`, `ChildOf`/`IsA` edges   | **every** module owning a tag or component the entity carries          |
| `create`, `enqueue`, `invalidateVisibility`                                 | the module whose command issued it                                     |

A write touching definitions of two modules needs both to grant it. A module with no `guards` grants nothing, so nothing
of it can be written, not by its own commands and not by anyone else's. `extraGuards` are unchanged (AND-only, they can
refuse but never grant).

That makes your guard the place to say who may write your data, and the place to grant your own `create`: a command
issued from your slice that creates an entity needs _your_ guard to return `true` for `create`, and every write after it
needs its owner. In a command that is not issued from a slice (`engine.workspace(...)`), a `create` needs every module
that has guards to grant it, so give each guard a deliberate answer for `create`.

Adding your tag to another module's entity is your call, but from then on your guard must also grant that entity's
`destruct`, `archive`, `rename` and reparent: a veto over data you did not create, never a grant.

**Protect a container's children.** A path segment or folder your module creates (`Security::Subject`) is protected from
archive, rename and reparent by tagging it with a tag you own, but a ChildOf edge is decided by the _child's_ owners, so
another module's command could still put a bare entity under it. Mark the tag inside your `definitions`:
`container: protectChildren(registry.tag("Container"))`. An entity carrying it then takes children (a path create under it, an
entity moved in, a child detached) only from commands issued by your slice, and your guard must grant each edge. Create and
tag the container in your seed or setup command, before anything is put under it; nothing can guard a path that does not exist
yet. Marking is opt-in (ecs-core.md D12, "Protected parents"); leave it off for a parent whose children other modules attach
(an invoice's lines).

Two things you cannot do, on purpose: write a definition no module registered (it is forbidden), and take over another
module's definition (a definition belongs to the slice whose `definitions` registered it, however you obtain a reference
to it). Sharing a definition between modules is platform-only (`Version`).

**What `read` sees.** The command's own earlier writes (ecs-core D3). Ops are guarded in staged order and
applied after their guard passes, so by the time the guard of a later op runs, an entity the command
created is loadable (carrying only what the command has set on it so far), and its earlier `setComponent`s
are visible. "Not stored" therefore never means "new": ask `created(entity)`, which is true only for an entity
this command created, and fall back to reading the stored author for everything else, as above.

`effects` is how a guard makes the command prove something happened: a guard that allows a write to a
protected view calls `effects.requirePublication(view)`, and the command fails at the end unless it
published that view.

## 6. Routes and contracts

Declare each operation once in `packages/contracts/`, then bind it to an API call:

```ts
// contracts/notes.ts
export const noteRoutes = Object.freeze({
  save: defineRoute({
    name: "notes.save", method: "POST", path: "/api/notes", idempotent: true,
    body: noteSaveInputSchema, successStatus: 201, response: noteReceiptSchema,
      errors: { ...commonErrors, idempotency_conflict: 409 }, permission: "notes.save",
  }),
  // Other note routes are declared alongside save.
});
// routes.ts
sliceRoute(noteRoutes.save, async (http) =>
  http.respond(await feature.trySave(http.context, http.body, http.idempotencyKey)),
);
```

The composer, not your handler, authenticates the bearer token, requires `X-Tenant-Id`, requires
`Idempotency-Key` when `idempotent: true` (a 400 otherwise), validates params, query and body with the
contract, validates your response with `http.respond`, and maps errors to status codes
(`not_found` 404, `forbidden` 403, `stale_version` and `idempotency_conflict` 409, …). Contract names and
`METHOD path` pairs must be unique across slices; a clash fails when the engine seals.

### Error codes

A contract's `errors` is a map of every code the route can answer with to its HTTP status. Start from
`commonErrors`, the platform-wide codes every route can return (`unauthenticated` 401,
`validation_failed` 400, `forbidden` 403, `membership_revoked` 403, `feature_disabled` 403, `not_found` 404,
`storage_conflict` 409, `identity_bad_response` 502, `identity_unavailable` 503), and add the route's own.
A code the platform owns (`idempotency_conflict`, `stale_version`, ...) is declared with the platform's
status. A code of your own gets any 4xx or 5xx status you choose:

```ts
// contracts/notes.ts: renaming a note to the title it already has
errors: { ...commonErrors, idempotency_conflict: 409, stale_version: 409, title_unchanged: 422 },
// api.ts
if (entity.get(title) === parsed.title) throw new AccessError("title_unchanged");   // -> 422 { status: 422, code: "title_unchanged" }
```

`composeHttpRoutes` checks this when the routes are mounted, not when a request fails:

- a contract that gives a platform code a different status (`forbidden: 418`) throws `InvariantError`, so a
  module cannot change what `forbidden` or `not_found` mean;
- two routes that give one module code different statuses throw, naming both;
- a module code renders with its status only on the routes that declare it. The same `AccessError` thrown
  from a route that does not list it is an opaque 500 `internal_error`.

### Streaming (watch) routes

Declare the contract with `stream: true` and a `watchEventSchema(...)` response, serve it with
`streamRoute(contract, page)`, and let `ctx.stream` do the authorization:

```ts
// contracts/notes.ts
watch: defineRoute({
  name: "notes.watch", method: "GET", path: "/api/notes/:id/watch", permission: "notes.read",
  params: noteParamsSchema, stream: true, successStatus: 200,
  response: noteWatchEventSchema, errors: commonErrors,
}),
// routes.ts
streamRoute(noteRoutes.watch, (stream) =>
  feature.tryWatch(stream.context, stream.params.id, stream.cursor, stream.caughtUp));
// api.ts: the same permission and feature a read states; a snapshot, then deltas projected per caller
ctx.stream(context, {
  permission: noteRoutes.watch.permission, feature: notesFeature, view: noteView(id), cursor, caughtUp,
  snapshot: async (read) => {                       // the first page, and a fresh one when the cursor is lost
    const entity = await mine(read, context, id);
    if (!entity) throw new AccessError("not_found"); // someone else's note looks missing
    return view(entity);
  },
  project: async (read, published) =>               // each replayed delta, projected for this caller
    (await mine(read, context, id)) ? noteSchema.parse(published) : undefined,
});
```

A command makes a change reach watchers with `await session.publishView(noteView(id), value)`, and the
guard decides who may publish (only the note's author may publish to `note:<id>`). What the platform does
for you: the first page is read before any byte is sent, so a caller who may not watch gets a 403 or 404
JSON error, never a stream; each later poll re-verifies the caller's identity (one bounded check shared
across streams) and ends the stream with `revoked` when the session or the actor changed. A transient identity failure closes the stream without a terminal frame; `Last-Event-ID`
becomes `cursor` and `caughtUp`; and every event the page returns is validated against the contract's
`response`, so a malformed event is a 500, not bytes on the wire.

### Calling it from the client

The typed client builds a call from any contract, a module's included, without editing `apiRoutes`:

```ts
const client = openClient({ apiUrl, tenantId, accessToken });
const { id } = await client.route(noteRoutes.save)({}, { title: "plan" }, { idempotencyKey });
const page = await client.route(noteRoutes.query)({}, { query: { limit: 20 } });
await client.route(noteRoutes.rename)({ id }, { title: "b", expectedTitle: "plan" }, { idempotencyKey });
for await (const event of client.route(noteRoutes.watch)({ id }, { signal })) { /* snapshot, delta, caughtUp, revoked, closed */ }
```

A non-2xx answer is a `RouteRequestError` with the `status` and `code` the server sent, so a module's own
code (`title_unchanged`) is readable by its callers.

## 7. Read-modify-write needs `lockEntities`

Postgres runs commands at `read_committed`. Two commands can read the same value, decide, and both
write. Lock the rows you are about to decide on, then read again:

```ts
const entity = await session.load(id, { include: [title, author] });
await session.lockEntities([entity]); // serialises; the handle is re-read under the lock
if (entity.get(title) !== parsed.expectedTitle)
  throw new AccessError("stale_version");
entity.set(title, parsed.title);
```

`tests/notes-module.integration.ts` fires two renames at once and expects `[200, 409]`; delete the lock
line and it fails.

## 8. Registering and serving

```ts
const engine = buildApplicationEngine(pool, verify, {
  extraModules: [notesSlice],
  vocabulary: withNotesVocabulary(applicationVocabularyV1),
});
const handler = buildEngineHttpHandler(engine); // every slice's routes, authenticated by the engine
```

Production composes exactly this (`buildApplicationEngine` in `apps/api/src/modules.ts`, served by `apps/api/src/index.ts`) with the four built-in slices (each is a module under `packages/server/src/modules/`). To ship a
module, add it to `defaultApplicationSlices()` and list its component entries in `vocabulary/v1.ts` under
their names (`Price: invoiceLinesComponents.Price`): the module owns the reviewed entry, and the catalogue
keeps the literal key because the adapter's vocabulary lint reads the names there.
`tests/application-engine.test.ts` pins that notes is in neither: the production engine has no notes
slice or route, and the production catalogue rejects the notes components.

## 9. Tests

Start with security negatives. Keep the contract and guard cases in memory and use Postgres integration for behavior that depends on SQL, RLS, locks, query plans or migrations.

- **Unit, in memory** (`tests/notes-module.test.ts`): `createTestEngine` from the test kit
  (`packages/server/src/testing`). Fast, no database. Covers guards, command checks, reads, paging, the
  routes, watch streams, permissions and feature flags.
- **Integration, Postgres, through HTTP** (`tests/notes-module.integration.ts`): `createPostgresTestEngine`
  (`tests/postgres-test-engine.ts`), the same world over `postgresAdapter` as the non-owner `jarvis_runtime`
  role: `npm run test:postgres`. Covers what only the database proves: the real permission and feature
  check, receipts replaying, the lock, the stream journal.

### The test kit

```ts
const world = createTestEngine({
  slices: [notesSlice],
  vocabulary: withNotesVocabulary(applicationVocabularyV1),
  actors: { alice: "all", bob: "all", carol: ["notes.read"] },   // name -> permissions; the name is the bearer credential
  features: "all",                                               // or ["notes.enabled"]
  http: { recheckInterval: 5 },                                  // stream polling, for watch tests
});
const api = world.api<NotesFeature>("notes");                        // the slice's API, as setup returned it
const asAlice = await world.as("alice");                         // a VerifiedTenantContext
await world.workspace("bob");                                    // engine.workspace(context)
await world.call("alice", "POST", "/api/notes", { key, body });  // { status, body } over the engine's own routes
const response = await world.http("alice", "GET", `/api/notes/${id}/watch`);
const events = await readEvents(response, 2);                    // first two SSE events, then closes
openClient({ apiUrl, tenantId: world.tenant, accessToken: () => "alice", fetch: world.fetch });
world.grant("carol", "notes.save"); world.revoke("bob"); world.setFeature("notes.enabled", false); world.signOut("alice");
```

The in-memory storage enforces permission (`forbidden`) then feature (`feature_disabled`) in the adapter's
order, replays idempotency keys as receipts, and fails an unknown credential as `unauthenticated`.
`createPostgresTestEngine({ slices, vocabulary, actors: { alice: ["notes.read", ...] }, features: ["notes.enabled"] })`
returns the same world plus `admin` (an owner pool), `setFeature` and `end()`. It seeds a fresh tenant,
memberships and features on every call (new ids), so a test is re-runnable on a used database. Pass
`[...defaultApplicationSlices(), notesSlice]` when the test needs the production slices too.

Every `test()` has a JSDoc block directly above it:

```ts
/**
 * @intent  the behaviour pinned (what you would still check if the code changed shape)
 * @guards  the regression, contract or security property it protects
 */
void test("another actor cannot read a note", async () => { ... });
```

A test that cannot fail on the code it guards is deleted: break the guard (or the lock) once and watch
the test go red.

## 10. Not available to modules yet

These are the gaps a module author hits today; each is scheduled in ecs-core.md.

- Event names for `enqueue` are not owned: the issuing module decides. Sharing a definition between modules is platform-only.
- A query's rows still carry `Entity` handles and `each`/`page` still name `CommandTransaction` in their
  overloads (the lint cannot see through a method's return type). Use only `row.entity.id`, `row.get(...)`,
  `row.has(...)` and `row.target(relationship)?.id`, and `page()` / `each(visit)` without a transaction argument.
- `extraGuards` (`createEcsEngine({ guards })`, an AND-only restriction the composition root adds) are still written
  against a raw `GuardTransaction`, not a `GuardContext`. A module's own guards use `GuardContext` only.
- There is no grant-filtered read for a module: `authorizeRead` and registered read queries need the policy ECS, which is
  an engine internal. Check `read.hasResourceAccess(id, permission)` per entity instead.
- A user is an entity: the security module owns the Subject at `Security::Subject::<actor>`
  (`securitySubjectPath`), creates it with its tenant membership (`POST /api/security/subjects`, Superuser only)
  and a module finds it with `Session.lookup`. Authorship is still stored as an `externalId` value, not a
  relationship (spec D-15): linking existing authorship to the Subject is a separate change.
- A contract's `permission` must exist in the sealed catalogue contributed by all slices (sealing checks it); the command, read
  or stream states the same permission and feature, and the storage adapter enforces that.
- `managedPolicy` (who holds a permission under managed access) is platform-only: the security slice owns it
  (`modules/security/resolve.ts`, `buildSecurityResolver`). It needs nothing beyond this API: it receives a
  `ReadSession` and the sealed catalogue (a Superuser holds every declared action) and reads with `lookup`,
  `loadMany` and `query([...]).optional(pair(relationship, Wildcard))`.
- `SliceContext.membershipAdmin(session)` (add or remove a tenant membership inside a command) is platform-only:
  only the slice named `security` may declare `provisionsMembership`, the database function refuses a caller that
  is not a Superuser, and `modules/security/subjects.ts` is its one caller.
- The kit's in-memory store is the engine's own test double in `tests/ecs-tx-double.ts` (the lint lets
  `packages/server/src/testing` import exactly that file), and `createPostgresTestEngine` lives in
  `tests/` because only the Postgres adapter may import the driver. Both run inside this repository; neither
  is shipped in the package. Moving the double under `packages/` means splitting it to the size lint first.
