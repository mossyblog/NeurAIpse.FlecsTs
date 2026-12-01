# ECS core: one state store, one mutation core, Session on top

Status: accepted (2026-11-22). Supersedes the dual `Transaction` / `Session` write models.

## Why

Before this design, two write models existed. `createPolicyEcs` + `Transaction` applied every write immediately and
was what production and all 4 slices (`invoicing`, `invoiceLines`, `hrms`, `security`) ran. `createEcsEngine` →
`Workspace` → `Session` staged writes in an Identity Map and batch-flushed, and was used only by tests. They diverged on
guard visibility, observer timing, default-component semantics, ID allocation, deferral, ChildOf history and named create,
and they shared one `TxCache` through module-level WeakMaps with two different `absent` sentinels. Entity state was held
three times. All of that is gone: the migration order below is complete (steps 1-8).

Goal: a vertical slice never sees storage. It writes through a `Session`, reads through a `ReadSession`, and every write
passes the same guard → state → history → observer pipeline.

## Decisions

### D1 — One `TxStateStore` per transaction attempt

- Replaces `TxCache`, Session `#states/#baselines` (and the `stores/caches/beforeQueryHooks` WeakMaps). Handles stay
  Session-owned because a handle is bound to its Session.
- Three views, one copy of the facts. The store holds the **applied view** per entity: what storage holds plus every
  write the attempt already applied (flags `fresh` = created this attempt, `destructed`, and which parts are hydrated:
  `tagsAll`, `componentsAll`, `edgesAll`, named parts). A Session lays its **staged ops** over it in a `StagedView`
  (`staged-view.ts`: deltas only, "baseline + staged-op overlay"); guards, observers, `checkResult` and read-only
  Sessions read the store and never see an op the flush has not processed. The flush captures each key's **pre-flush
  value** at first touch, for the batch diff only.
- One `absent` sentinel. Missing key on a `fresh` entity means empty; on a non-fresh entity means "not hydrated" unless
  that whole part was hydrated (`tagsAll` / `componentsAll` / `edgesAll`, never for ChildOf), then it means empty.
- `invalidateReads()` (after `lockEntities`) drops non-fresh hydrated state but keeps `fresh`, `destructed` and
  handles; handles re-hydrate in place (same object identity). `reset()` is only for a new attempt.
- Explicit methods, no exported internals. The store is owned by the attempt; nothing else holds it.
- Implemented in step 3a (`ecs/state-store.ts`). Reads are `known*` (`undefined` = "not hydrated", the freshness rule
  applied inside), writes are `set*` / `forget*` / `markCreated` / `markDestructed` / `addEdgeTarget` /
  `removeEdgeTarget`; the pairing rule of `invalidateReads()` and the edge rule of `markDestructed()` live in the store,
  not in callers. `Transaction` holds the store (guard readers share their parent's); the runtime creates one per
  attempt, shares it between `execute` and `checkResult`, and resets it before the next attempt. The runtime reports
  what the attempt destructed to `checkResult` as a fourth `CommandAttempt` argument, so the engine never reads a store.
  `Session` reaches the store, storage and (from step 3c) the read gateway only through `internalStateOf` /
  `internalStorageOf` / `internalReadsOf` in `transaction-internals.ts`. The `Entity`-facing storage
  operations (`txHasTag`, `txAddEdge`, ...) are file-private functions in `transaction.ts`; only `txEntityExists` and
  `txTargets` stay as `@internal` `Transaction` methods, because `Session` reads through them. The tag, component and
  pair writes moved into the mutation core in step 4a, creates, names, archival and edges in step 4b, and the destruct
  cascade, `clear()` and the effects in step 4c. The mutation core also owns `ensure()` and `modified()` writes.
- Implemented in step 3b. `Session` keeps its handles, its ordered op log and its `StagedView`; every hydrated fact is
  in the store (`hydrate(snapshot)` is first-wins, so a read never undoes an applied write). The flush
  (`session-flush.ts`) applies each op to the store after its guard, exactly as before, and drops the `StagedView`
  when the batch is written. Consequences worth knowing:
  - `invalidateReads()` (a lock) drops every non-fresh fact, so `Session.lockEntities` re-hydrates every entity it
    holds a handle for, plus the locked ids, to the profile each had, grouped into as few reads as possible
    (IsA ancestors included). Handles keep their identity; unlocked handles are refreshed instead of left stale. A
    handle of another Session on the same attempt, or a `Transaction.lockEntities` made while a Session holds handles,
    is not re-hydrated: lock through the Session.
  - Row-filter verdicts (`mayReadSource`) are recorded in the store for both outcomes, in the one hydrate routine, and
    cleared by `invalidateReads()`, `reset()` and installing a row filter. No verdict is never "readable": the
    synchronous IsA walk throws "requires loading IsA ancestor" for a base nobody decided. With no row filter on the
    transaction every source is readable and no verdict is recorded; with one, every walked base needs a verdict,
    entities the attempt created and staged creates included (`Transaction.hasRowFilter()`).
  - `markDestructed()` removes the deleted subtree and every edge to it from the hydrated lists in place (for fresh
    and loaded sources alike), so a surviving handle keeps its relationship hydrated. Storage deletes the edge rows
    too (`ON DELETE CASCADE`), so a re-read would agree.
  - History is built from the applied view, so a rename after a create in one flush records `before` = the created
    name and a ChildOf replace of an entity created in the same flush records the old parent's `removeEdge`.

### D2 — One mutation core

- Every write is a typed `Mutation` (create, createNamed, setComponent, initializeComponent, removeComponent,
  setPair, removePair, addTag, removeTag, addEdge, removeEdge, setName, archive, restore, destruct, emit) or a
  typed `Effect` (publishView, enqueue durable event, invalidateVisibility). Effects are ordered with mutations.
- Commands carry one `CommandEffects` collector: guard-raised requirements (`requirePublication(view)`,
  `requireVisibilityInvalidation()`) are recorded there and checked when the attempt finishes ("required view was
  published", "visibility was invalidated"). No closure over an outer transaction.
- `Session` stages mutations; `flush()` hands the ordered log to the core. The core processes ops **in order**:
  validate → guard → apply to `TxStateStore` → queue history op → queue observer event.
- Storage write is one `flushBatch` per flush. History is recorded from the batch result (so `inserted` / `changed`
  come from storage, not guesses), then observers fire.
- There is no second write path. Code that needs "apply now" calls `session.flush()`.
- Implemented in step 4a for tags, components and pairs (`ecs/mutation-core.ts`, types in `mutation.ts`):
  - **`MutationCore`** processes one `CoreMutation` (`addTag`, `removeTag`, `setComponent`, `initializeComponent`,
    `removeComponent`, `setPair`, `removePair`) per call, in the order the ops arrive: validate (definition
    registered; a pair's target exists) → **no-op check** (D6: no guard, history or event) → guard → apply to the
    `TxStateStore` → queue history → queue the observer event. Its writes are kept as a per-key net (each key's last
    write against its first-touch value) and handed over as batch fields by `batch()`. Whoever owns the flush writes
    that batch with one `flushBatch` and passes the result to `settle()`.
  - **Guards see the shapes they always saw**: `initializeComponent` and `setPair` reach a guard as `setComponent`
    (the pair with its `target`), `removePair` as `removePair`; `guardMutationOf` is the one mapping. A guard that
    scopes on `mutation.type` therefore keeps gating `add(component)` and pair writes.
  - **History and events come from storage's answer.** `FlushJournal` (`flush-journal.ts`) holds both queues in
    processing order. An entry that only makes sense if a row was inserted (the `addTag` history and OnAdd of an added
    tag, the `setComponent` history and OnAdd of an initialize) carries a gate; `settle()` drops it when the batch asked
    storage for the insert and `StorageFlushResult` (`addedTags`, `initializedComponents`) did not report it. A key
    added and removed inside one batch never reaches storage and is not "lost": its entries are kept, so the record is
    the same as before. A lost initialize also makes the store **forget** the default it had applied (the fact becomes
    "not hydrated", so the next read gets the winner's value). Remove writes are decided by the store, as before.
  - **Pairs are batch fields**: `setPairs` / `removePairs` in `StorageFlushBatch` (Postgres `flush-batch.ts`: one
    `DELETE ... USING` then one upsert, each sorted by primary key in UTF-16 order; in-memory double the same). A pair
    is upserted when it was touched and ends set, deleted when storage held a value at first touch and it ends absent,
    and not written at all when it was set and removed inside one batch. The flush tracks first-touch values for its
    batch diff. Applied pair values and per-component hydration markers live in the shared `TxStateStore`.
  - **Both front-ends call it.** `SessionFlush` delegates these op families to a `MutationCore` it shares with its
    own create/name/archive/edge handling through one `FlushJournal`, so history and events keep their processing
    order. `Entity.add` / `remove` / `set` for tags, components and pairs call `commitMutation`, which processes one
    mutation, writes its batch, records history and delivers events: stage-and-flush-now on the same core. Observer
    timing was a front-end choice until step 4c (the `Transaction` delivered OnRemove before the removal, the `Session`
    everything after its batch); it is one order now, see step 4c below.
  - **`CommandEffects`**: `CommandEffectsCollector` (`command-effects.ts`) is the one place guard requirements live
    (`requirePublication`, `requireVisibilityInvalidation`). Guard readers share the attempt's collector through the
    existing `requirePublication` / `requireVisibilityInvalidation` methods (`GuardContext.effects` is unchanged), a
    publish or a visibility bump settles its requirement, and `finish` fails the attempt with the same messages as before
    when one is still open. The auto-bump after a guard that required it is unchanged (making it a finish-time failure
    is step 4c).
  - **Still on the per-row helpers after 4a** (moved later): `Entity.clear()`'s removals and the destruct cascade went
    into the core in step 4c; `ensure()` / `modified()` (their writes carry no OnSet, and a pair initialize has no batch
    field) were the last per-row writes before the Wave 1 consolidation.
- Implemented in step 4b for creates, names, archival and edges (`ecs/entity-ops.ts`; the shared context, gate keys and
  observer plumbing moved to `ecs/core-context.ts` so `mutation-core.ts` stays under the size limit):
  - **`EntityOps`** holds `create`, `createNamed`, `setName`, `archive`/`restore`, `addEdge` and `removeEdge` behind the
    same pipeline. `CoreMutation` gained `create`, `setName`, `archive`, `restore`, `addEdge`, `removeEdge`;
    `guardMutationOf` shows guards `create`, `rename` (with the new name), `archive`, `restore`, `addEdge`,
    `removeEdge`, as before. Both front-ends call it: `Entity.setName/addPath/archive/restore/add/remove` and
    `Transaction.entity()` through `commitMutation`, `commitNamed` (find-or-create of one path segment), and the
    `Session` flush for its ops.
  - **No-ops read before they decide.** `setName` to the current name, archiving an archived entity, restoring an
    active one, adding a present edge and removing an absent one are decided from the store and, when the store does not
    know the name, archived flag or edge, from storage (a core-bookkeeping read, so it does not force the flush's
    pending prefix). A handle that never hydrated the entity therefore cannot drop a restore or a removal by assuming
    "absent". What the flush itself already wrote for an edge key wins over a store that had to forget its list.
  - **ChildOf replace is one unit.** The old parent is the store's, or read from storage when the handle is cold. The
    core runs `guard(removeEdge(old))` then `guard(addEdge(new))`, then (Transaction front-end) delivers OnRemove(old),
    applies, and queues `removeEdge(old)` history, `addEdge(new)` history, OnRemove(old) (Session) and OnAdd(new) behind
    **one gate**: the new parent's `addedEdges` entry. A replace that lost its race to the same parent records and
    emits nothing from the loser except the OnRemove(old), which is delivered before the write on both front-ends
    since step 4c and cannot be taken back (D6). The Session stager no longer stages a separate `removeEdge` for a replace.
  - **The store update follows the front-end.** A `Session` (`foldEdges`) folds an added generic edge into a list the store
    already knows, because it answers `targets()` from memory and must keep an entity created in the flush "fresh"; the
    write-through `Transaction` drops a known non-empty list (`addEdgeTarget`), so its next read re-fetches storage's
    creation-ordinal order. An unknown list stays unknown in both.
  - **Gates by storage's report.** Edge adds (`addedEdges`) and archive/restore (`archived`, `restored`) gate their
    history and events like added tags and initialized components. A key that nets to nothing inside one batch (an edge
    added then removed, archive then restore) is never asked of storage and keeps its entries. Removals stay decided
    by the store.
  - **Create** takes a client-allocated id (the Transaction allocates one like the Session). The entity is marked
    fresh before the create guard, then a parent is checked for existence and guarded (`addEdge` ChildOf). A create's
    history, parent edge and OnAdd are **not** gated: the parent rides on the `createEntities` row, which neither store
    reports in `addedEdges`. A scoped `Transaction.entity()` is therefore one write (create with its parent), not a
    create followed by a deferrable add, and it no longer passes through Postgres `reparent`, so the ancestor-chain
    depth bound (`maxChildOfDepth`) that only `reparent` enforces does not apply to a create (it never did to a
    Session create); a later reparent beneath a chain that deep still fails closed.
  - **Named create** (`createNamed`) writes the row first (storage decides find-or-create, race-safe), then guards only
    a created segment (`create`, then its ChildOf `addEdge`), records it, and sets its name in the store; an existing
    segment is returned untouched. A guard denial rolls the attempt back (the row is not part of a batch), and the
    path-create entry points of both front-ends call the one routine.
  - **Creation order follows staged order** (D5): the flush no longer sorts `createEntities` by id and the Postgres
    insert numbers rows in array order (`generate_subscripts` position); the parent and name updates that follow stay
    in id order, since lock ordering applies to updates. The in-memory store already created in the order it was given.
  - **IsA cycle check** is one `closesIsACycle` call in the core, after the guards (the Session used to check before the
    `addEdge` guard, the Transaction after it): a denied caller learns nothing about the graph. Its reads are not
    "bookkeeping" reads, so an IsA list the store forgot (`addEdgeTarget` drops a list it cannot extend) sees the flush's
    pending edges through the prefix write.

- Implemented in step 4c for destruct, effects and observer delivery (`ecs/destruct-ops.ts`, `ecs/effect-ops.ts`,
  `ecs/observer-match.ts`; the flush points are in `MutationCore`):
  - **One destruct.** `CoreMutation` gained `destruct` (with `children` for `deleteChildren`), `publishView`, `enqueue`,
    `invalidateVisibility` and `emit`. `DestructOps` is the only cascade: it writes the pending batch, walks the subtree
    breadth-first and **guards every entity of every subtree before anything changes** (D12: the guards see `destruct`
    per entity), announces each removal (bulk OnRemove, pre-delete), runs component and pair destructors, queues a
    `destruct` history op per entity with a forced pre-delete snapshot, deletes the rows (`deleteEntity`) and marks the
    entities destructed in the store. A guard denial therefore deletes nothing. It is ordered where it was staged: the
    `Session` no longer hoists destructs to the end of the flush, a `Session` drops the handles and pair facts of the
    removed entities at that point (`CoreObservers.removed`), and the core refuses any later write to an entity an
    earlier destruct of the attempt removed (`not_found`), which covers descendants the Session never loaded. A destruct
    of an entity that is already gone is still a no-op. `Entity.destruct`/`deleteChildren` call the core through
    `commitMutation`; `Entity.clear()` through `commitClear`, which guards every removal first, announces one bulk
    OnRemove and applies the removals as ordinary core ops without a second guard or OnRemove (`CoreContext.bulk`).
  - **Effects are core ops.** `EffectOps` guards and performs `publishView`, `enqueue` and `invalidateVisibility` in the
    order they were staged (the pending batch is written first), and `emit` queues its event. A publish settles the
    attempt's `CommandEffects` publication requirement and an invalidation the visibility one; `finish` still fails the
    attempt with the same messages for what is left open. `Session.publishView` / `enqueue` / `invalidateVisibility`
    stage the op and flush, so they stay awaitable at the call and are ordered with the writes staged before them.
    **Not done:** the auto-bump after a guard that required visibility invalidation is unchanged. The security slice's
    writers rely on it (`security-grants.test.ts` pins "advances the tenant visibility revision by itself ... although
    the writer never calls invalidateVisibility"), so turning it into a finish-time failure needs the security
    commands changed; that is outside this step.
  - **Flush points (D3b).** `MutationCore.flush()` writes the batch, settles the gates, records the journal's history
    and delivers its events, and every flush point takes the journal (`FlushJournal.recordHistory`/`takeEvents` clear
    what they hand out), so history and events are recorded and delivered once each, in processing order. An op that
    raised an event is a flush point right after it (the `Session` flush and `commitMutation` both). An OnRemove with an
    observer is delivered **before the removal is applied**, after the prefix before it was written
    (`CoreContext.removing`), on both front-ends: the ChildOf replace's OnRemove(old) is therefore no longer dropped when
    the replace loses its race to the same parent on a `Session` (it could never be taken back on a `Transaction`).
    A destruct writes the pending batch before it walks the subtree. The `Session` flush registers `core.writePending` as the gateway's before-read
    hook, so a guard or observer read writes the prefix first.
  - **Observer order and bound.** Transaction observers are notified from the core (`tx.notify`), session observers
    through `CoreObservers.deliver`; both inside `Transaction.delivering`, the attempt's one nesting counter
    (`observerDepthLimit` = 32, `InvariantError("observer recursion limit exceeded")`, so a chain that mixes both kinds,
    or nested `commitMutation` cores, is bounded together; it replaced the per-registry `WeakMap` and the limit of 64).
    A session observer runs with the Session open for staging; what it staged is flushed (a nested flush) before its
    delivery returns, so it lands immediately after the op that raised the event and later ops see it. The flush no
    longer holds the Session's staged overlay: the attempt's store is the one view, so an observer reads exactly what
    the core has processed (an OnRemove observer reads the pre-removal state). Pair facts are the exception until they
    move into the store: a Session observer reads pairs as the Session knows them after the whole batch. A failed
    delivery fails the attempt like any failed op, so a swallowed observer error cannot be hidden.
  - **Term matching is in memory.** `matchSubject` (`observer-match.ts`) evaluates an observer's terms against one entity
    from the attempt's store (a miss is a point read through the gateway): own tags, components and pairs, inherited
    tags and components through IsA (depth-first, the field's `source` names the base), one row per wildcard target.
    Like a query pinned to one subject it matches an archived entity. No query runs, so an OnRemove term observer
    still matches the entity it is about to lose something from, and an OnAdd term observer cannot lose its match to a
    later op of the same flush. Both observer registries use it (`SessionInternals.match` for the session one).
  - **Mutable writes:** `Entity.ensure()` and `modified()` use the mutation core. `ensure()` opens a mutable value
    and `modified()` announces the change. Cache-first reads live in `store-reads.ts`.

### D3 — Read-your-writes everywhere: one storage-read gateway

- Guards, observers, `checkResult` and slice reads all read through the same store overlay, so they see every
  earlier staged op of the command.
- Every storage read goes through one `StorageReadGateway` (load, query, aggregate, matchTargets, queryPairs,
  hasResourceAccess, entityExists miss, lookup, history, uncached edges/pairs). Before it touches storage it writes
  the already-applied prefix of the current flush (prefix flush). There is no read that bypasses it.
- Implemented in step 3c (`ecs/read-gateway.ts`). One `StorageReadGateway` per attempt, created with the
  `Transaction` and shared with its guard readers exactly like the state store (which is why a guard's query used
  to miss a Session's earlier ops). It fronts query, aggregate, matchTargets, queryPairs, pairTargets/getPair,
  hasResourceAccess, the `entityExists` miss, `lookup`, history, uncached edges, and the entity-state misses
  (component, tag, name, archived), childIds, typeEntries and the pre-delete snapshot load. Writes and locks do not
  pass through it.
  - `onBeforeRead(hook)` replaces the `beforeQueryHooks` WeakMap. A hook receives the read's scope (`scan`: a search
    or enumeration, i.e. query, aggregate, matchTargets, queryPairs, lookup by name, children, type; `point`: a
    read of one named entity or row), runs once per read in registration order, and registering the same function
    twice registers it once. Hooks are dropped when the owning transaction closes.
    A hook that itself reads (a flush running a guard) re-enters the gateway and gets the hooks again; there is no
    "already running" flag. The aggregate fallback no longer runs hooks twice because it makes one read.
  - A `Session` registers one hook: before a `scan` it writes what it staged. A Session's own `point` reads
    (`ref`, `entityExists`, `hasResourceAccess`) are answered by the store overlay and never force a write, so they
    keep their batching. This is narrower than "hook every read": an `Entity` read on the Transaction path sees the
    applied state only, and does not see ops a Session has staged but not flushed; mix the two only through
    `session.flush()`.
  - **Prefix flush.** For the duration of a flush `SessionFlush` registers a hook that writes the batch accumulated so
    far (`writePrefix`) before any read a guard makes, then forgets what it wrote so later ops diff against the
    store (the applied view), which is what storage now holds. Nothing is written when nothing is pending; history
    and observer delivery stay at the end of the flush (step 4c).
  - One read still bypasses the gateway: Session hydration's `loadEntities` (a load is answered by the overlay and
    must not force a write); see Open items.
- Consequence, stated plainly: most production guards read storage, so a command whose guards read storage writes
  roughly once per guarded op. Batching wins only for runs of ops whose guards and observers are answered by the
  store (bulk creates, hydrated updates). Batching is an optimisation, never a semantic difference.

### D3b — Flush ordering

- Ops are processed strictly in staged order. An op is applied to the store only after its guard passes.
- OnRemove: delivered before the op is applied, against the pre-removal store state.
- OnAdd/OnSet: an op that has a matching OnAdd/OnSet observer is a flush point. The core writes the prefix ending at
  that op, delivers the event, then continues. Observers therefore see storage and store agree.
- Guards are read-only (a `ReadSession` plus `CommandEffects` requirements); staging a write from a guard throws.
- Handles: `SessionEntity` handles have stable identity per entity per attempt (`load` twice returns the same
  object). Observers receive a `Session`. Writes an observer stages are inserted immediately after the triggering op and
  processed next, so later ops see them (same visibility as today's immediate writes). Observer recursion is
  bounded (depth 32; exceeding it is an `InvariantError`).
- History rows are recorded per written prefix from the storage result.
- Implemented in step 4c (see D2): flush points, OnRemove before apply, observer writes right after their trigger,
  depth bound 32 per attempt, in-memory term matching.

### D4 — Deferral is staging

- Flecs `defer_begin/defer_end` maps to Session staging; merge = `flush`. `deferBegin/deferEnd/withDeferredMutations`
  leave the public API.
- Systems and pipelines receive a `Session`; a system's writes are flushed at the system boundary.
- Reads inside a staging scope see the scope's own staged writes (D3 applies inside deferral too).
- Implemented in step 7b. `deferBegin` / `deferEnd` are gone from `CommandTransaction`, the command capability, `createEcs`
  and the schedule's `bind`; no explicit deferral scope exists any more. `Transaction.withDeferredMutations` stays inside
  the engine for the Transaction schedule (`schedule.ts`): a system stage queues its writes and merges them in issue order
  under the same merge cap (`maxDeferredMerges`). The `deferred-scope-merges-in-staged-order` characterization case runs on
  the Session front only (`only: ["session"]`); its Transaction variants were deleted, not left as todos.

### D5 — Identity and naming

- IDs are client-allocated UUIDs (`createEntity(id)`); ordering comes from the DB `creation_ordinal`, which follows
  **staged order** even within one flush (batched creates are written in staged order, not primary-key order; lock
  ordering for deadlock avoidance applies to locks and updates, not to inserts of new rows).
- IDs are canonical lowercase at every boundary (`canonicalEntityId`).
- Named create keeps find-or-create: `session.create({ path })` / `session.lookup(path)` use the race-safe
  `createNamedEntity`; an existing segment is reused and not re-guarded. Duplicate-name races surface as
  `EntityPathConflictError`, never a raw unique violation.

### D6 — Mutation semantics (one rule each)

- `add(component)` with a default = initialize (insert-if-absent); OnAdd only if storage inserted; no OnSet.
- `add(tag)` / `addEdge`: history and OnAdd only if storage reports the row inserted.
- `set(component)`: OnAdd if previously absent, then OnSet.
- OnRemove fires **before** the removal is applied, with the pre-removal value, matched against the store
  (single-subject term matching is evaluated in memory, never via a post-write SQL query). OnAdd/OnSet fire after
  the batch is written.
- ChildOf replace records `removeEdge(old)` + `addEdge(new)` history and fires OnRemove(old) + OnAdd(new).
- No-op writes are no-ops: `setName` to the same name, archiving an archived entity, restoring an active one, removing
  an absent tag/component/edge, adding a present tag/edge — no guard, no history, no observer.
- Destruct cascades through the core; it is ordered where it was staged (ops after a destruct on that entity throw
  at stage time).

### D7 — One filtered read path

- A row filter / grant restriction applies to every read: direct `load`/`get`/`has`, IsA bases, wildcard targets,
  `targets()`, queries and history. An entity the actor cannot read is indistinguishable from a missing one.
- Row filters are installed only by authorized reads (`authorize-read.ts`); command paths never run under a row
  filter, so filtering the subject itself cannot hide a command's own entity.
- One inheritance module, Flecs parity: depth-first pre-order over IsA targets (targets in creation order), first
  match wins. The SQL and in-memory query traversals are changed to the same order (today they pick the nearest
  ancestor by hop count, which is not Flecs order). An unreadable base contributes nothing and ends that branch.
  One IsA cycle check.
- Implemented in step 3c. The one verdict is `Transaction.mayReadSource` (a grant restriction installs the same
  predicate), applied at the public read surface only: internal walks (`txTargets` for paths, ChildOf, the IsA cycle
  check) and guard readers stay unfiltered, because command paths never run under a row filter.
  - **Unreadable subject = has nothing.** `get` is `undefined`, `has`/`owns` are `false`, `targets`/`pairs`/`children`
    are empty and `target(i)` is `undefined`; none of them throws, so a hidden entity is indistinguishable from an
    entity with no data (`wildcard has does not reveal pairs on a hidden row` already pinned `false`). An unreadable
    subject also never starts an inherited read.
  - **Unreadable target = absent.** Wildcard `get` returns the first readable pair target in allocation order;
    `has(rel, Wildcard)`, `targets()`, `target(i)` (the index counts readable targets only), `pairs()`,
    `children()`, explicit-target `get`/`has`, `matchTargets` and `queryPairs` leave hidden entities out. Queries
    (`row-filter.ts`) drop a row whose wildcard target is hidden (required term) or unset the field and merge the
    duplicates (optional term). Under SQL grant push-down the entity, the inherited source and (since the D7
    completion, below) the wildcard targets are all filtered in SQL.
  - **One inheritance module** (`ecs/inheritance.ts`): `BaseWalk` is the order (depth-first pre-order, bases in creation
    order, each entity once, `descend` only below a readable base so an unreadable one ends its branch);
    `findInherited` / `hasInherited` are the storage-backed walks (`ownership.ts` keeps its two exports as thin
    wrappers); `closesIsACycle` is the one IsA cycle check (Transaction and Session flush both call it). The Session
    reader's synchronous walk is the same `BaseWalk`.
  - **Query traversal** is the same order: the Postgres CTE orders matching ancestors by their creation-ordinal route
    (array comparison sorts a prefix before its extensions, so no depth key is needed), and the in-memory query uses
    `BaseWalk`. Under SQL grant push-down an unreadable base is never a candidate in the recursive step, so its
    branch ends there.
- **Completed after step 3c: hidden is missing.** An entity the actor cannot read now answers every identity and
  metadata read exactly as an entity nothing stores (same value, same `AccessError` class and code `not_found`, and the
  same storage reads).
  - `Transaction.readableExists` is the one answer: the filter is asked first, existence only if it passes, so a
    hidden id costs what a missing id costs and storage is never asked about an id the actor may not read.
    `entityById`, `entityExists` and `isAlive` use it; `getName`, `getPath` (and its `relativeTo`), `isArchived` and
    `type()` require it (`existsReadable`) and throw `not_found` for a hidden handle; `lookup` skips a name that
    resolves to a hidden entity. `txEntityExists` and `exists()` stay unfiltered, because command paths run without a
    filter and the grant filter itself calls `txEntityExists` (putting a verdict inside it would await itself).
  - `#hasResourceAccess` asks the grant first and existence only after a grant, so a denied id is one read whether it
    is hidden or missing (the `AND` is unchanged).
  - Session hydration decides readability before it reads, records the verdict, and reads only readable ids through
    the gateway (`internalReadsOf(tx).loadEntities`: filter, hooks, flush ordering). `loadMany` leaves a hidden id out
    (so `load` is `not_found` and `tryLoad` is `undefined`), `ref` asks the filter first, and a Session handle whose
    verdict is "hidden" reads as a missing entity.
  - **Paging.** Under SQL grant push-down the grant is part of the match for entities, inherited sources **and wildcard
    targets** (join/`WHERE` condition per wildcard site: driving term, joined term, `ChildOf` parent, traversal), so a
    page is never short and `count()` agrees with the rows. On the JS filter path `readFilteredRows` fetches a growing
    window from the same `after` until the readable rows fill the page or storage is exhausted. Only a row that stands
    for hidden optional wildcard targets is provisional (a later row of its entity may merge it away): while the window
    is unfinished the page stops before the first one, so the cursor is always the last returned row.
  - **Fall-through on the JS path** matches SQL: `StorageQueryOptions.hiddenSources` lists the entities the actor cannot
    read; an inherited lookup never uses one as a source and does not climb through it, and it is applied before
    `where`, `orderBy` and `limit`. `readFilteredRows` learns the list from the rows (the chosen source, or a hidden base
    between the entity and the readable source), re-reads until it stops growing, and learns it from the term's
    unfiltered rows first when a `where`/`orderBy` is decided by an inherited value. A store that ignores the option
    still hides what it returns (drop/unset), it just does not fall through.

### D8 — Storage contract fails closed

- `StorageTransaction` has a required core (load, flushBatch with inserted/changed results, lock, query, aggregate,
  matchTargets, hasResourceAccess, typeEntries, names, archive state, recordHistory, readHistory).
- Optional features are declared once in `capabilities` (`sqlGrantFiltering`, `streamJournal`, `durableEvents`,
  `featureFlags`, `operationAccess`, and the platform-only `membershipAdmin`, which only a command's execute scope
  declares: security spec §5.5, D-33) and validated when the engine binds storage. Missing required members throw
  at bind. No silent fallback drops history, snapshots or archival.
- The in-memory test store implements the full core, and one behavioural suite runs against it and Postgres.
- Implemented in step 2a. `assertStorageAdapter` runs when `createEcs` / `createPolicyEcs` / `createEcsEngine` bind an
  adapter (adapter-level methods only: a transaction object does not exist until a transaction opens), and
  `assertStorageContract` validates every storage transaction the first time the engine receives it (`scoped` /
  `scopedRead`), listing every missing member and malformed capability in one `InvariantError`. A feature that needs an
  undeclared capability throws `"<capability> unavailable"` (including `hasOperationAccess` and `projectionRevision`,
  which used to answer `false` / `undefined`). `hasOperationAccess` answers inside Postgres commands (`checkInput`,
  `execute`, `checkResult`), because the adapter shares one `operationAccess` closure between `featureRead` and
  `command` (pinned by `storage-contract.integration.ts`). The managed-policy resolver scope deliberately gets none
  (resolving a policy cannot depend on a policy answer), and the basic `transaction()` declares none.
- `flushBatch` returns `StorageFlushResult` (`addedTags`, `initializedComponents`, `addedEdges`, `archived`,
  `restored`): rows storage actually inserted or transitioned. A ChildOf edge is reported only when the parent really
  changed. `initializeComponents` (insert-if-absent) is a batch field applied before `setComponents`. The mutation core
  consumes the tag and component-initialize parts of it in step 4a (every prefix write's result included), and the edge,
  archive and restore parts in step 4b.

### D9 — Public surface

- `packages/server` exports `createEcsEngine`, `Workspace`, `Session`, `ReadSession`, `SessionEntity`,
  `defineSlice`, definitions/vocabulary, and the error taxonomy. `Transaction`, `Entity`, `createEcs`,
  `createPolicyEcs` and capability internals are not exported.
- `EcsSlice.setup(ctx)` receives a `SliceContext` (command/read/stream/system/observer builders). Command
  `execute` gets a `Session`; `checkInput`/`checkResult`/reads get a `ReadSession`. One `CommandOptions` type.
- Guards receive `GuardContext = { mutation, read: ReadSession, effects: CommandEffects }`. The managed-policy
  resolver receives a `ReadSession`. Observers and systems receive a `Session`.
- Slices declare HTTP routes with contract descriptors; server matching, client paths and telemetry labels derive
  from that one table. `authenticate` belongs to the engine/HTTP layer, not a slice.
- Every production entry point composes `createEcsEngine`.
- Implemented in step 7a (how to use it: [docs/modules.md](../modules.md)). `defineSlice({ name, requires?, views?, definitions,
  guards?, setup(ctx) })` is the public slice shape and `createEcsEngine` consumes it; `engine.routes()` and
  `engine.authenticate` let the HTTP layer (`buildEngineHttpHandler`) serve every slice's declared routes. Deviations
  from the text above: `SliceContext.command/read/stream` take the verified `context` first (a slice's `setup` runs
  before any caller exists), `GuardContext` also carries `context` (a guard needs the actor), and `managedPolicy`,
  observers and systems are not on the module API yet (step 5; `managedPolicy` is platform-only). The names a module may
  import from the index are the list in `lint/module-boundary.mjs`. Slice guards compose by ownership, not by OR: see D12.
- Implemented in step 7b (the cut). `legacySlice` and its two hooks in `ecs/slice.ts` (`rawTransaction`, `legacyEcs`) are
  deleted; every production and test slice is a `defineSlice` module, and `SliceHost` carries no policy ECS. The HRMS routes
  moved into `modules/hrms/routes.ts` (the slice is `hrmsSlice`, no longer built from application-supplied routes);
  `apps/api/src/{slice,stream,routes}.ts` re-exports, `createInvoiceHttpHandler(commands)`, `packages/server/src/invoice/*`
  (`createInvoiceCommands`, `stageDraft`) and `createConfiguredInvoiceCommands` are deleted. `index.ts` exports the module API
  (`moduleApi`) plus the composition-root names (`platformApi`: `createEcsEngine`, `EcsEngine`, `Workspace`,
  `WorkspaceCommandOptions`, `PolicyStorage`, `SnapshotConfig`, `Guard`, `guard`, `GuardScope`, `TraceSink`, `TraceRecord`),
  and `fixtures/lint/architecture.mjs` fails when the index and those two lists differ. Not exported any more:
  `Transaction`, `Entity`, `createEcs`, `createPolicyEcs`, `composeSlices`, `composeSliceGuards`, `authorizeRead`,
  `ReadTransaction`, `GuardTransaction`, `ReadEntity`, `ReadQuery`, `MutableComponent`, `Observation` / `Observer`, the
  Transaction schedule types, `createSessionSchedule`, `createSessionObservers`, `CommandResult`, `SessionOptions`. Engine
  tests import these from `packages/server/src/ecs/*`; nothing under `modules/**` or `apps/**` does. Residual leaks, kept
  because behaviour must not change: `Guard` (`createEcsEngine({ guards })` and `extraGuards`) still hands a
  `GuardTransaction`, and `Query` / `QueryRow` still name `Entity` and `CommandTransaction` in their overloads. There is no
  public grant-filtered read: `authorizeRead` (registered queries, SQL grant push-down) needs the policy ECS and is
  engine-internal until the Session gets an authorized read.

### D10 — Errors

- One `errors.ts`: `AccessError(code)` for policy/visibility (incl. `not_found`), `ValidationError`,
  `StorageConflict` (transient), `RetryCommand`, `EntityPathConflictError`, `InvariantError` for programmer errors.
  No plain `Error` for conditions a caller can trigger. All exported.

### D11 — Size limits

- Target ≤400 non-blank/non-comment lines per file and ≤80 raw lines per function (blank lines and comments
  count) for `*.ts` under `packages/` and `apps/`.
  Enforced by `max-lines` and `max-lines-per-function` in `eslint.config.mjs` at 400/80. `sizeAllowlist` is
  empty and nothing may be added to it.
- ECS separates state and reads (`state-store.ts`, `store-reads.ts`, `read-gateway.ts`), mutation processing
  (`mutation-core.ts`, `entity-ops.ts`, `destruct-ops.ts`, `effect-ops.ts`, `flush-journal.ts`),
  and the public session and composition façades (`session.ts`, `engine.ts`, `engine-workspace.ts`).
  Postgres separates the adapter from policy and receipts, batched writes (`flush-batch.ts`,
  `flush-writers.ts`, `flush-edges.ts`, `flush-locks.ts`), scoped storage, and query planning.

### D12 — Guard ownership

Slice guards used to compose by OR: a mutation was applied when any slice's guard returned `true`, so one module's
`return true` for `create` (or for a write it never thought about) approved that mutation for every other module's data.
With modules written by different authors that is a silent privilege widening. A mutation is now decided only by the
slice(s) that **own** what it touches. Implemented in `ecs/guard-ownership.ts`; `composeSlices` builds the ownership.

**Who owns what**

- A tag, component or relationship belongs to the slice whose `definitions()` registered it. `composeSlices` records it by
  diffing `registry.definitionsInOrder()` around each `definitions()` call (the Registry itself only knows which registry a
  definition belongs to). A definition obtained again (a shared `registry.import`, a cached helper) stays with the first
  slice. ChildOf and IsA belong to no slice.
- A view belongs to the slice that declared its prefix in `EcsSlice.views` (`"invoice:"`: a name ending in a colon, never
  claimed twice; both are checked when the engine seals).
- A definition the registering slice marks with `shareDefinition(...)` inside its own `definitions()` (platform
  components such as `Version`, used by hrms and security) belongs to nobody: the entity's owners decide. Only the slice
  that registered a definition can share it.
- A definition registered outside every slice (on a registry handed to the engine) has no owner.

**Who decides a mutation**

| mutation                                                                  | decided by                                                                         |
| ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `addTag` / `removeTag`, `setComponent` / `removeComponent` / `removePair` | the slice that owns the tag or component                                           |
| `addEdge` / `removeEdge` of a slice-owned relationship                    | the slice that owns the relationship                                               |
| `publishView`                                                             | the slice that declared the view's prefix; an undeclared view: the issuer          |
| `destruct`, `archive`, `restore`, `rename`, `emit`, ChildOf/IsA edges     | **every** slice owning a tag or component the entity carries; none yet: the issuer |
| a ChildOf edge onto or off a **protected parent** (below)                 | the issuer must be a guardian of the parent; the guardians **and** the child's owners decide |
| a shared definition (`Version`)                                           | as the row above: the slices owning what the entity carries                        |
| `create`, `enqueue`, `invalidateVisibility`                               | the slice the write is attributed to: the issuing slice, or the registering slice of an observer or system that staged it |
| an unowned definition                                                     | nobody: forbidden                                                                  |

A mutation touching definitions of slices A and B needs A **and** B. A slice's guard is never invoked for something it
does not own, so a permissive guard cannot approve it and the effects a guard raises on grant (`requirePublication`,
`requireVisibilityInvalidation`) cannot come from a foreign slice. A slice with no guard grants nothing (deny by default); a
slice's own guards are OR among themselves. `extraGuards` are unchanged: AND-only, after the grants, for every mutation.

**Protected parents (`protectChildren`).** A container entity (`Security::Subject`, a folder, a vault) is only as safe
as who can put things under it, and D12 decides a ChildOf edge by the owners of its **source**: a new bare child owns
nothing, so its issuer decides, and a slice whose guard grants everything could squat any path below another module's
container (and block the owner's own create at that path). A slice declares, inside its own `definitions()`, that a tag it
registered marks a protected parent: `protectChildren(registry.tag("Container"))` (exported from the package index; only the
registering slice can mark, a component or a shared tag is rejected when the engine seals, and a mark on a definition the
slice did not register changes nothing). An entity carrying that tag then takes children only from the slice that owns the
tag:

- a ChildOf `addEdge` or `removeEdge` whose **target** carries a marked tag (a path create under it, a bare entity moved under
  it, a child detached or moved away; a reparent is the guarded `removeEdge` of the old parent then the `addEdge`) is decided
  by the owners of the child **and** by the guardians of the parent;
- the write must be attributed to one of the guardians (below): staged by a guardian's own command, observer or system.
  A write attributed to any other slice, or to none (a workspace command), is forbidden outright, so neither that
  slice's guard nor the guardian's is consulted for it. A foreign slice's observer or system does not pass by firing
  inside a guardian's command: it is attributed to the foreign slice;
- everything else is unchanged: the container's own archive, rename, restore, destruct, retag and reparent are decided by the
  owners of the tags it carries, which now include the guardian, so a guardian with no clause for them refuses them.

It is opt-in, not automatic, because the automatic form (every ChildOf edge also asks the owners of its parent) refuses
production's own invoice lines: `invoicing`'s guard grants only its billed-to edge, so it would refuse every line's edge
to its invoice. A module protects a container by tagging the container and marking the tag; one that does not keeps D12
as it was. Cost: when some slice has marked a tag, each ChildOf edge reads the target's marked tags (one probe per
marked tag, answered from the attempt's store for an entity the command touched); with none marked nothing is read.
Security marks `Container` (spec D-66).

**`create`: the issuing slice, not the first attached definition.** Both were candidates. A guard sees `create` before
anything is attached (the Transaction path writes each op as it is staged, and the Session path guards ops in order), so
the first-attached slice cannot be known when `create` is decided. The attach is decided by its owner anyway. The issuer is
known up front and is the stricter rule: `create` needs the issuing slice's grant, and every later write still needs its
owner's, so the effective rule is "issuer AND the owner of each attached definition". Consequence for production: the lines
slice now grants `create` itself (it relied on invoicing's grant), and invoicing grants `publishView` of `invoice:` views
(it was granted by lines).

**The issuer** is the slice whose `SliceContext.command` started the
command. It travels in an `AsyncLocalStorage` set around that call, so it survives the retry loop and does not touch the
verified `context` object whose identity the adapter checks. Commands run outside any slice (`engine.workspace(...)`) have no
issuer: a mutation naming nothing owned needs **every slice that has guards** to grant it (slices without guards do not take
part, and with none the mutation is forbidden). That never widens the old OR; it means a multi-module workspace create needs
each guard to grant `create`. Prefer commands issued from a slice.

**Observers and systems: the registering slice, not the issuer.** A write is attributed to a slice, and every decision
that names "the issuer" above (`create`, an unowned view, `enqueue`, `invalidateVisibility`, an entity that carries
nothing owned yet, and the guardian check of a protected parent) is made for **the slice the write is attributed to**:

- what a command's `execute` stages is attributed to the command's issuer, as before;
- what an observer or a system stages is attributed to **the slice that registered it** (`SliceContext.observer`,
  `SliceContext.system`: the engine records `slice.name` there, a module cannot supply it), whichever command raised the
  event or ran the pipeline, whichever slice owns the entity it fired on, and whichever observer woke it. An observer woken
  by another observer's write is attributed to its own registrar, never to the observer that raised it or to the command;
- it covers every kind of write alike: a path `create`, a staged op (`create`, a ChildOf edge, a tag), an `enqueue`.

So a foreign module can no longer borrow the authority of the slice whose command it happens to run inside: its observer
cannot squat under a protected container of a guardian whose command fired it (the residual of spec D-66), and an
observer a guardian registered keeps the guardian's authority inside a foreign command. What an observer writes to a
definition another slice owns is still decided by the owner alone, so attribution adds the registrar as the decider of
the unowned writes and nothing else (the registrar's guard is no second veto on owned writes). In production the only
system, `InvoiceTotals`, is registered by the lines slice and run by lines commands, so nothing changes for it.

Mechanism. The attribution is the `AsyncLocalStorage` value the guards already read. A command's `execute` runs under its
issuer; an observer's `each` and a system's `run` run under their registrar (`runRegistered`, `guard-ownership.ts`;
`session-observer.ts`, `session-schedule.ts`), and an observer it wakes enters its own scope, so the registrar's scope
ends with its delivery and the previous one is back. A write that is made at once (a path `create`) is guarded inside
that scope. A **staged** write is guarded later, when the Session is flushed, so the Session records the attribution
**when the op is staged** (`SessionStager`, from the async context the write is staged in) and the flush guards each op
under the one it recorded (`flushStagedOps`), whichever command, observer or read triggers the flush and whenever it
happens. That is what keeps a write an observer leaves running (a timer, a promise it did not await) its own: it is
staged from the observer's async context, so it is the registrar's even when it lands after the delivery returned, while
the command's flush decides it. An observer or system registered without a slice (the engine's own wiring, tests that
build a `Session` by hand) is not given a scope and keeps the attribution of the context that runs it. A write staged
from a context that carries no slice at all (a timer started outside every command) is a workspace write: it needs every
guarded slice to grant it.

**Isolation between slices.** A slice reads only the slices it names. `definitions`, `guards` and `setup` receive `required`:
a frozen map holding exactly the definitions of the slices in `requires` (`setup` also sees those in `uses`, which may
register later or be absent and then read `undefined`). Reading any other slice's definitions throws `InvariantError`
while the engine composes, writing to the map or to a slice's definitions throws `TypeError` (`composeSlices` freezes each
slice's returned definitions). `Registry.setInheritance` is refused for a definition another slice registered: the registry
records the registering slice while `composeSlices` runs each `definitions` (`slice-scope.ts`, not exported), and only the
composition root, outside any slice, may mark any definition before freeze. The `membershipAdmin` capability follows the
issuer the same way: `SliceContext.command` marks the command `provisionsMembership` only for the slice that declares it,
`Front.command` takes that mark as an engine-side argument (a slice's own `CommandOptions` cannot carry it) and the adapter
declares the capability in the execute scope of marked commands alone.

**What "carries" means.** The entity's owners are read with one `owns` probe per owned tag and component, stopping per slice
at the first hit, through the attempt's store: an entity this command created is seen with the tags it already staged. It is
not `Entity.type()`, which re-reads storage pairs, re-hydrates the store and throws a race conflict when the command already
changed them. Consequences: an entity carrying nothing owned yet (a bare create, an entity created and destroyed in one
command before anything was attached) ends at the issuer, never at "no owners, so allowed"; an entity that carries only a
slice's relationship edge, with no tag or component of its own, is not attributed to it.

**Known limits.**

- Durable event names (`enqueue`) are not owned: the issuing slice decides.
- A ChildOf/IsA edge is decided by the owners of its **source** entity only, except a ChildOf edge onto a protected parent
  (above). The target's owner is otherwise not asked (the lines guard checks its invoice target itself). A bare entity
  squatting on a path **before** its container exists cannot be refused by anyone (there is no container to guard it): the
  module that needs the path must refuse it when it creates the container, as the security seed does (spec D-66). An observer
  or a system of another module that fires inside a guardian's command no longer gets past the guardian check: it is
  attributed to its own slice ("Observers and systems", above).
- A slice can add its own tag to another slice's entity on its own authority. That makes it a required approver for the
  entity's destruct, archive, rename and reparent from then on: a veto, never a grant.
- Writes staged by an observer or a system are attributed to the slice that registered it, not to the issuer of the command
  that runs it (above). In production the only system, `InvoiceTotals`, is registered by lines, runs inside lines
  commands and writes the lines-owned `Total`.
- A shared definition written on an entity that carries tags of two slices needs both slices' grants. No production code
  attaches the hrms `Employee` or a security tag (`Subject`, `Role`, `Cohort`): they are read, and seeded as separate
  entities (employee records, `Security::Subject::<actor>` paths), so no production entity carries both.
- `emit` is classified with the entity-level rows but has no `Session` surface until step 5, so no test reaches it.
- Cost, unmeasured: a structural or shared write on a **stored** entity costs one storage read per owned tag and component
  (a component probe fetches its value), less once a slice's first definition is found, and a cascade destruct repeats it
  per descendant. An entity the command created is answered from the store without reading storage.

## Migration order

Each step is one verified commit with the release gate green and the characterization suite at the expected
state. Every commit lists the assertions it changed and why.

- **Step 1** — Errors (D10) + shared helpers (one `absent` sentinel, `compareUtf16`, `sortEdge`, name validator, one
  `CommandOptions`) + size lint for new modules (existing oversized files allowlisted, shrinking only). _Done._
- **Step 2** — Storage contract + complete in-memory store (D8) + **characterization suite**
  (`tests/ecs-characterization*`): one case per divergence row in [ecs-write-paths.md](ecs-write-paths.md) §2, run on
  both front-ends × both stores. Divergent cases are `todo("step N")`; `CHARACTERIZATION_VERIFY_TODO=1` proves every
  todo still fails. A step that makes a todo pass removes the todo in the same commit.

  > **Priority order (2026-11-22):** module authors must be unblocked first. After step 3b, steps 5 and 7a run
  > before 3c/4a–4c/6/7b/8, so the public module API is fixed early and the remaining steps are internal and
  > invisible to modules. Step 7a: `SliceContext`/`GuardContext`, slice-declared routes, production composed through
  > `createEcsEngine`, the four existing slices wrapped by a temporary compatibility adapter (removed in 7b), a reference module and
  > `docs/modules.md` (how to build a module). Step 7b (after 6) removed the adapter and the internal exports (done).

- **Step 3a** — `TxStateStore` under `Transaction` (replaces `TxCache`, WeakMaps, `tx*` cache methods). _Done._
- **Step 3b** — `Session` onto `TxStateStore` (drops `#states/#baselines`). _Done._
- **Step 3c** — Storage-read gateway + one filtered read path + inheritance module with Flecs DFS order, SQL
  traversal aligned. _Done._
- **Step 4a** — Mutation core for tags, components and pairs (D2, D6) with `CommandEffects`; both front-ends call it. _Done (see D2)._
- **Step 4b** — Edges, ChildOf/IsA, names, archive, create and named create. _Done (see D2)._
- **Step 4c** — Destruct/cascade, effects (publishView, enqueue, invalidateVisibility), observers and flush ordering
  (D3b). _Done (see D2)._
- **Step 5** — Session surface completed (`lookup`, path create, `matchTargets`, `target`, pairs, `emit`, children,
  type); systems/pipelines over Session; deferral becomes staging (D4). _Done (see below)._
  Implemented in step 5 (`session-*.ts`; `session.ts` stays a thin facade over the parts):
  - **Reads.** `lookup(path, { parent?, recursive?, separator?, prefix? })`, `matchTargets`, `queryPairs` on
    `ReadSession`/`Session` (same arguments as the Transaction's, returning hydrated Session handles);
    `entity.target(rel, index?)` and `targets(rel)` (ids), `owns(kind, target?)` (direct membership, no IsA),
    `get/fetch/has(component, target)`, `pairs(component)`, `children()` and `type()` (ids / `EntityTypeEntry[]`).
    Every storage-backed read first applies the Session's staged ops (`#flushPending`, the D3 prefix flush), so a
    read sees the Session's own writes; synchronous reads are answered from hydrated state and an unread pair is an
    error, never a guess.
  - **D7.** Under a row filter every id a read returns has a recorded verdict and a hidden one is left out
    (`matchTargets`, `queryPairs` rows with either end hidden, `children`, `pairs`, `type`, `lookup` including a
    hidden ancestor on the way, `targets`/`target`/`has(rel, t)`). `hydrate` decides every edge target of what it
    reads, and `load` decides the targets of an entity that is already hydrated too; an edge target with no
    verdict (a filter installed after the load, or a lock) is an `InvariantError` until the entity is loaded again (fail
    closed, like the IsA walk). So `targets()`/`has(rel)` now throw under a late-installed filter where they used
    to answer. The subject of a handle is still unfiltered (step 3c).
  - **Writes.** `create({ path, parent?, ... })` is **async and an immediate write**, not a staged one: it applies
    the staged ops first (creation order follows staged order), then runs the Transaction's race-safe
    `createNamedSegment` per segment, so guard, history and OnAdd run for created segments only, an existing segment
    is reused and not re-guarded, and a lost race is `EntityPathConflictError`. `create({ name, parent })` stays the
    synchronous staged create (a duplicate name at flush is `EntityPathConflictError`; it cannot return an existing
    id synchronously). `set(component, target, value)`, `remove(component, target)` and `emit(event, payload)` are
    ordinary staged ops: guarded (`setComponent` with `target`, `removePair`, `emit`), recorded in history
    (`setPair`/`removePair`) and observed in staged order.
  - **Pairs.** The flush keeps one value per (entity, component, target), read from storage at first touch (set+set is
    one OnAdd, set+remove ends absent) and writes each pair with the batch (`setPairs` / `removePairs`, step 4a). Pair
    values and completeness markers live in the attempt's `TxStateStore`; the per-Session `StagedView` overlays pending
    pair writes. Locks invalidate non-fresh pair reads and destruct removes affected pair facts. Every front end shares
    applied pair values, and a fresh entity starts with a known-empty pair set.
  - **Systems and pipelines** (`createSessionSchedule(registry)`): `system(name, spec)` with
    `spec = { query, optional?, tags?, run(session, rows) }`, `pipeline(name).select(...).after(...)` and
    `runPipeline(pipeline, session, { subjects? })`. Rows carry Session handles (one batched `loadMany`), a system's writes are flushed when it returns (D4), a
    non-empty query with no rows does not run, a system cannot start itself. `schedule.ts` (Transaction-based) is
    untouched; since step 7b no slice uses it and only the engine-internal Transaction front-end (and its tests) does; the `reads`/`writes` stage hints are not carried over
    because every system flushes.
  - **Observers** (`createSessionObservers(registry)`, `createSession(tx, { observers })`): the handle type is
    `SessionObservation = { event, id?, payload, entity: SessionEntity, session: Session }`. Step 4c replaced
    the original delivery (after the whole batch) with D3b's order: an observer runs right after the op that raised the
    event, its staged writes are flushed before the next staged op, OnRemove arrives before the removal, a destruct
    announces each entity of the subtree, and the nesting bound (depth 32, `InvariantError` beyond) is the attempt's
    one counter.
  - `Entity.type()`'s body moved to `entity-type.ts` so both front-ends share it.

- **Step 6** — Port slices: `invoicing`, `hrms`, `security`, `invoiceLines` (parallel, one worker each). _Done:_ all four are
  `defineSlice` modules under `packages/server/src/modules/` and `apps/api/src/modules.ts` composes them.
  - `security` is ported (`packages/server/src/modules/security/`): `defineSlice`, guard through `GuardContext`
    (`effects.requireVisibilityInvalidation()`), `managedPolicy` over a `ReadSession`, routes declared by `setup`.
    It uses only the module API plus `registerApplicationComponent` / `versionComponent` (now public) and the pure
    `packages/rules`; no Session surface was added.
- **Step 7** — Production on the engine, `SliceContext`, `GuardContext`, slice routes, public-surface cut; remove
  `Transaction`/`Entity`/`createEcs`/`createPolicyEcs` (D9). Each Transaction-bound test file is ported to the public
  Session API, or deleted only when the characterization suite covers it; Phase 1 regression tests that poke internals
  are re-expressed through the public API, never dropped.
  - _Surface cut: done_ (7a, 7b: see D9). `Transaction`/`Entity`/`createEcs`/`createPolicyEcs` are no longer public, and the
    compatibility layers (`legacySlice`, `rawTransaction`/`legacyEcs`, the `apps/api` re-export shims,
    `createInvoiceHttpHandler(commands)`, `packages/server/src/invoice/*`) are deleted.
  - _Test port: partly done._ Ported to `createEcsEngine`, the test kit, `Session`/`ReadSession` or the production engine's
    routes: every test that built a slice with `legacySlice`, the HTTP tests that used `createInvoiceHttpHandler`
    (`api-wiki`, `streams.integration`, `security.integration`, `invoice-lines.integration`; the stub-handler ones now call
    `composeHttpRoutes` over the module's route builders: `route-table`, `http-client`, `invoice-screen`,
    `stream-identity-recheck`, `telemetry`, `api-deployment`, `security-grants`), the HRMS stream tests
    (`stream-policy`, `stream-withdrawal`, `lock-result-checked`, `streams.integration`), `entity-id-canonical.*`,
    `type-enumeration`, `events.integration`, the guard-ownership issuer tests. **Remainder, still on the engine's own
    Transaction or policy ECS through `ecs/*` imports**, each for what it needs that the public API cannot give:
    - the Transaction/Entity API is the subject (handles, expiry, `ensure`, `addPath`, `entityById`, wildcard get,
      system stages): `ecs.test`, `ecs-tx-fixes.test`, `facade.test`, `ownership.test`, `ecs-int-deferral-cap.test`,
      `wildcard-get.test` (the Session has no wildcard get), `observer-match.test`, `vocabulary.test` /
      `vocabulary-process`, `entity-path.integration`;
    - a row filter, the read gateway, the state store or two front-ends on one attempt
      (`restrictRows`, `unwrapCapability`, `internalStateOf`): `hidden-equals-missing.*`, `inheritance-read-filter.*`,
      `read-gateway.*`, `session-state.*`, `session-surface.*`, `mutation-core.*`, `delete-keeps-fresh-edges.*`,
      `destructed-after-lock.*`;
    - the policy ECS or an authorized read, for which no public entry point exists: `authorized-read.integration`,
      `public-extensions.test`, `perf-concurrency.integration`, `storage-contract.*` (adapter validation at bind),
      the Transaction front of the characterization suite;
    - seeding around the slice guards on the storage the engine under test uses (`guards: []`), or a spying storage or
      recording pool: `security.integration`, `security-grants.test`, `security-model.test`,
      `security-resolution-fixture`, `permission-catalogue-*`, `saas-primitives.*`, `postgres.integration`,
      `custom-guards-and.integration`, `index-plan.integration`, `telemetry.test`.
    Every one of them is to be re-expressed on the Session/`ReadSession` surface when its blocker goes (a public authorized
    read, a Session wildcard get, a way to seed around a guard); until then none is dropped. Deleted (D4): the Transaction
    test "nested deferral applies detached values and evaluates guards at the outer merge" (Session counterparts: the Session
    variant of `deferred-scope-merges-in-staged-order` and the new detached-value Session test) and the Transaction variants
    of that characterization case.
- **Step 8** — Split remaining large functions/files to the size lint, fix the `transaction.ts` ↔ `query.ts` cycle,
  options-object constructors (D11). _Done._ The size allowlist in `eslint.config.mjs` is empty: no file or function
  exceeds the limits. `transaction.ts` keeps the `Transaction` class and re-exports `Entity`, `parsePath`,
  `MutableComponent` and `SnapshotConfig`; `Entity` lives in `entity.ts` and delegates its `ensure` writes to the
  mutation core. Path parsing lives in `entity-path.ts`, and the transaction's query, history and access plumbing
  in `tx-query.ts`, `tx-history.ts` and `tx-access.ts`. `unwrapCapability` recognises a raw `Transaction` by its
  `internals` slot, so `query.ts`, `schedule.ts`, `session.ts` and `runtime.ts` no longer import the class as a value
  (no value-import cycle remains in `packages/server/src/ecs` or `packages/postgres/src`). `new Transaction(init)` takes
  a `TransactionInit` options object. The Postgres storage is composed in `storage.ts` from `storage-entities`,
  `-components`, `-edges`, `-hierarchy`, `-history` and `-locks` over one `TenantScope` (`tenant-query.ts`); the engine's
  workspace construction is `engine-workspace.ts`.

## Open items carried into the steps

- ~~Wildcard `get` bypasses the row filter and hooks; wildcard `has()` does not filter edge targets; direct get/has on
  the subject is unfiltered~~ — done in step 3c.
- ~~`entityById`, `entityExists`, `Session.load`/`tryLoad`/`ref`, `type()`, `getName`, `getPath`, `isArchived` and
  `isAlive` tell a hidden entity from a missing one~~; ~~Session hydration's `loadEntities` reads storage around the
  gateway~~; ~~wildcard-target hiding runs after `LIMIT`, so a filtered page comes back short~~; ~~a hidden first
  inherited match drops the field on the JS path instead of falling through~~ — done in the D7 completion (see D7).
  What D7 still does not cover:
  - `get`/`has`/`targets`/`pairs`/`children` on a **handle** whose entity is hidden still answer "nothing" instead of
    throwing `not_found` (the step 3c rule, pinned by tests). No public read hands out such a handle any more, so it
    is reachable only through a handle issued before the filter was installed or the internal `Transaction.handle()`.
    A Session handle loaded before the filter existed has no verdict and keeps reading its hydrated facts until a
    lock re-decides it (the walk over its bases already fails closed).
  - The JS filter path (no SQL grant push-down) still lets storage decide a `not` term on a hidden value: `not
    pair(rel, Wildcard)` fails for an entity whose only targets are hidden, and `not` over an inherited term fails when
    a hidden base holds it. SQL push-down is right for both (the grant is part of the match). Production reads
    (`authorizeRead`) always push down.
  - JS path, optional wildcard term: a page boundary right after a row whose only targets are hidden encodes that
    row's target as `null` in the cursor (never the hidden id), so the next page can show one extra unset row for an
    entity whose readable target was on the previous page. SQL push-down has no such row.
  - `lookup` by name asks the filter only for a name that resolves, so a hidden name costs one more read than a name
    nothing holds (by-id reads are equalised; a by-name read cannot ask the filter before it knows the id).
  - Edge lists the attempt itself wrote are in insertion order, not creation order, until re-read, so a walk over
    edges added newest-first inside one attempt can differ from storage order (`TxStateStore` does not know creation
    ordinals).
  - `.up()` over ChildOf is the same recursive walk, so under grant push-down a hidden ancestor now ends that chain
    as well (before, only the chosen ancestor was checked).
- ~~Named-entity upsert "no winner" throws a causeless `StorageConflict`~~ — done in step 1: transient, with a cause.
- ChildOf reparent locks the whole ancestor chain to the root, so reparents under one root serialize; cold review to
  weigh an advisory lock per root.
- ~~`tsc` emits on type errors~~ — `noEmitOnError` set in step 1.
- ~~A failed op poisons the transaction; if user code swallows that error, `finish` throws
  `InvariantError("transaction failed")` and hides the original class~~ — done in step 4a: `finish` rethrows the
  original error (class and code), and so does a command's terminal `session.flush()` (`flushCommandSession`). Later
  operations on the poisoned attempt still get `InvariantError("transaction failed", { cause })`. A swallowed
  `StorageConflict` now surfaces as itself, so the retry loop retries it.
- ~~A term observer on a tag (or component) is matched against storage when a Session delivers the event after the
  batch~~ — done in step 4c: events are delivered at their flush point and matched in memory.
- The `deferred-scope-merges-in-staged-order` characterization runs through Session (D4).
- The guard-driven visibility auto-bump (D2, step 4c note) is kept; see D2.
- Residual leaks in the public surface (D9, step 7b): `extraGuards` still receive a raw `GuardTransaction`, `Query` / `QueryRow`
  overloads still name `Entity` and `CommandTransaction`, and there is no public grant-filtered read for a module
  (`authorizeRead` stays engine-internal). [docs/modules.md](../modules.md) section 10 lists what a module author sees of them.
