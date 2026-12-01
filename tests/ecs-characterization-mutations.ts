import assert from "node:assert/strict";
import { EntityPathConflictError } from "../src";
import { ValidationError } from "../src/ecs/errors";
import {
  characterize,
  eventsOf,
  heldCommand,
  historyOps,
  notFound,
  singleConnection,
  uuidPattern,
} from "./ecs-characterization-register";
/* ------------------------------------------------------------------ create */

/**
 * @intent An unnamed create under a parent runs the create guard then the ChildOf addEdge guard, records create then addEdge history, and returns a canonical lowercase UUID.
 * @guards D2 single guard→history pipeline and D5 canonical ids stay identical for both front-ends (write-paths §2 "create (unnamed)").
 */
characterize({
  id: "create-unnamed-guards-then-history",
  rule: 'D2 "validate → guard → apply to `TxStateStore` → queue history op → queue observer event"; D5 "IDs are client-allocated UUIDs ... canonical lowercase at every boundary"',
  async run(front) {
    const parent = await front.command((ops) => ops.create());
    front.guards.length = 0;
    const child = await front.command((ops) => ops.create({ parent }));

    assert.match(child, uuidPattern);
    assert.deepEqual(
      front.guards
        .filter((g) => g.entity === child)
        .map((g) => [g.type, g.def, g.target]),
      [
        ["create", undefined, undefined],
        ["addEdge", "ChildOf", parent],
      ],
    );
    assert.deepEqual(await historyOps(front, child), [
      { op: "create" },
      { op: "addEdge", relationship: "ChildOf", target: parent },
    ]);
    assert.deepEqual(
      await front.read((r) => r.targets(child, front.defs.ChildOf)),
      [parent],
    );
  },
});

/**
 * @intent A named create finds an existing path segment instead of creating a duplicate, re-guards nothing for the reused segments, and lookup resolves the same entity.
 * @guards Find-or-create naming (D5) stays race-safe and reusable from both front-ends (write-paths §2 "create (named)").
 */
characterize({
  id: "create-named-finds-or-creates-path",
  rule: 'D5 "Named create keeps find-or-create: `session.create({ path })` / `session.lookup(path)` use the race-safe `createNamedEntity`; an existing segment is reused and not re-guarded."',
  async run(front) {
    const first = await front.command((ops) => ops.createPath("zone::alpha"));
    front.guards.length = 0;
    const again = await front.command((ops) => ops.createPath("zone::alpha"));

    assert.equal(again, first);
    assert.deepEqual(
      front.guards.filter((g) => g.type === "create"),
      [],
      "an existing segment is reused and not re-guarded",
    );
    assert.equal(await front.read((r) => r.lookup("zone::alpha")), first);
    assert.equal(await front.read((r) => r.name(first)), "alpha");

    const [x, y] = await front.command(async (ops) => [
      await ops.createPath("zone::beta"),
      await ops.createPath("zone::beta"),
    ]);
    assert.equal(x, y, "the same path twice in one command is one entity");
  },
});

/**
 * @intent Two concurrent commands creating the same path both resolve it; any loser is a typed EntityPathConflictError, never a raw unique violation, and exactly one entity exists at the path.
 * @guards The named-create duplicate race (D5, D10) cannot leak a raw database error or create a duplicate.
 */
characterize({
  id: "create-named-duplicate-race-is-typed",
  rule: 'D5 "Duplicate-name races surface as `EntityPathConflictError`, never a raw unique violation."',
  needs: ["concurrentTransactions"],
  skip: {
    "transaction/double": singleConnection,
    "session/double": singleConnection,
  },
  async run(front) {
    const settled = await Promise.allSettled(
      [0, 1, 2, 3].map(() =>
        front.command((ops) => ops.createPath("race::target")),
      ),
    );
    const fulfilled = settled.flatMap((s) =>
      s.status === "fulfilled" ? [s.value] : [],
    );

    for (const s of settled) {
      if (s.status === "rejected") {
        assert.ok(
          s.reason instanceof EntityPathConflictError,
          `loser must be EntityPathConflictError, got ${String(s.reason)}`,
        );
      }
    }

    assert.ok(fulfilled.length >= 1, "at least one creator wins");
    assert.equal(new Set(fulfilled).size, 1, "all winners resolve one entity");
    assert.equal(
      await front.read((r) => r.lookup("race::target")),
      fulfilled[0],
    );
  },
});

/**
 * @intent Renaming an entity to a name a sibling already holds in the same scope rejects with the typed EntityPathConflictError.
 * @guards Duplicate scoped names surface as one typed conflict (D5, D10) from every front-end and store.
 */
characterize({
  id: "set-name-duplicate-sibling-is-typed-conflict",
  rule: 'D5 "Duplicate-name races surface as `EntityPathConflictError`, never a raw unique violation."; D10 "No plain `Error` for conditions a caller can trigger."',
  async run(front) {
    const parent = await front.command((ops) => ops.create());
    const [a, b] = await front.command(async (ops) => [
      await ops.create({ parent }),
      await ops.create({ parent }),
    ]);
    await front.command((ops) => ops.setName(a, "same"));

    await assert.rejects(
      front.command((ops) => ops.setName(b, "same")),
      (err: unknown) => err instanceof EntityPathConflictError,
    );
  },
});

/* --------------------------------------------------------------- components */

/**
 * @intent Setting an absent component fires OnAdd then OnSet after the write (storage already holds the value); setting an existing one fires only OnSet; history records before/after.
 * @guards `set` semantics (D6) and the "observers fire after the batch is written" ordering stay identical across front-ends (write-paths §2 "set component").
 */
characterize({
  id: "set-component-fires-onadd-then-onset",
  rule: 'D6 "`set(component)`: OnAdd if previously absent, then OnSet."; "OnAdd/OnSet fire after the batch is written."',
  setup: { observers: ["count"] },
  async run(front) {
    const { Count } = front.defs;
    const e = await front.command((ops) => ops.create());

    await front.command((ops) => ops.setComponent(e, Count, 5));
    assert.deepEqual(
      eventsOf(front, "count").map((r) => [r.event, r.live.count]),
      [
        ["OnAdd", 5],
        ["OnSet", 5],
      ],
      "storage already holds the value when OnAdd/OnSet are delivered",
    );

    front.events.length = 0;
    await front.command((ops) => ops.setComponent(e, Count, 6));
    assert.deepEqual(
      eventsOf(front, "count").map((r) => r.event),
      ["OnSet"],
    );
    assert.equal(await front.read((r) => r.get(e, Count)), 6);
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["name"] === "Count"),
      [
        { op: "setComponent", name: "Count", after: 5 },
        { op: "setComponent", name: "Count", before: 5, after: 6 },
      ],
    );
  },
});

/**
 * @intent `add(component)` on a component with a schema default initializes it (insert-if-absent): OnAdd fires once, OnSet never, and an existing value is neither overwritten nor re-announced.
 * @guards The initialize-vs-set split (D6) so `add` can never emit OnSet or clobber a stored value (write-paths §2 "add component (default)").
 */
characterize({
  id: "add-component-default-initializes-without-onset",
  rule: 'D6 "`add(component)` with a default = initialize (insert-if-absent); OnAdd only if storage inserted; no OnSet."',
  setup: { observers: ["count"] },
  async run(front) {
    const { Count } = front.defs;
    const e = await front.command((ops) => ops.create());

    await front.command((ops) => ops.addComponent(e, Count));
    assert.deepEqual(
      eventsOf(front, "count").map((r) => r.event),
      ["OnAdd"],
    );
    assert.equal(await front.read((r) => r.get(e, Count)), 0);

    await front.command((ops) => ops.setComponent(e, Count, 7));
    front.events.length = 0;
    await front.command((ops) => ops.addComponent(e, Count));
    assert.deepEqual(front.events, [], "existing value: no event");
    assert.equal(await front.read((r) => r.get(e, Count)), 7);
  },
});

/**
 * @intent When a concurrent command inserts the component between this command's read and its `add(component)`, the add does not overwrite the winner's value and emits no OnAdd or history.
 * @guards Lost-race initialize (D6, write-paths §10.4): the insert-if-absent signal must come from storage, not from the baseline read.
 */
characterize({
  id: "add-component-initialize-loses-race-quietly",
  rule: 'D6 "`add(component)` with a default = initialize (insert-if-absent); OnAdd only if storage inserted"; D2 "`inserted` / `changed` come from storage, not guesses"',
  setup: { observers: ["count"] },
  needs: ["concurrentTransactions"],
  skip: {
    "transaction/double": singleConnection,
    "session/double": singleConnection,
  },
  async run(front) {
    const { Count } = front.defs;
    const e = await front.command((ops) => ops.create());
    const slow = heldCommand(
      front,
      async (ops) => {
        assert.equal(await ops.get(e, Count), undefined);
      },
      (ops) => ops.addComponent(e, Count),
    );
    await slow.started;
    await front.command((ops) => ops.setComponent(e, Count, 9));
    slow.release();
    await slow.done;

    assert.equal(await front.read((r) => r.get(e, Count)), 9);
    assert.equal(
      eventsOf(front, "count", "OnAdd").length,
      1,
      "only the winner",
    );
    assert.equal(
      (await historyOps(front, e)).filter((o) => o["name"] === "Count").length,
      1,
    );
  },
});

/**
 * @intent Removing a component fires OnRemove before the removal is applied, with the pre-removal value, and a term-matching observer on that component still fires; removing an absent component is silent.
 * @guards OnRemove timing (D3b/D6, write-paths §2.1): post-write delivery makes term-matching observers miss the removal.
 */
characterize({
  id: "remove-component-onremove-sees-pre-removal-value",
  rule: 'D6 "OnRemove fires **before** the removal is applied, with the pre-removal value, matched against the store (single-subject term matching is evaluated in memory, never via a post-write SQL query)."',
  setup: { observers: ["count", "all"] },
  async run(front) {
    const { Count } = front.defs;
    const e = await front.command((ops) => ops.create());
    await front.command((ops) => ops.setComponent(e, Count, 5));
    front.events.length = 0;

    await front.command((ops) => ops.removeComponent(e, Count));
    const termed = eventsOf(front, "count", "OnRemove");
    assert.equal(termed.length, 1, "term-matching observer still fires");
    assert.equal(termed[0]?.payload, 5);
    assert.equal(termed[0]?.live.count, 5, "store still holds the value");
    const bulk = eventsOf(front, "all", "OnRemove").filter(
      (r) => r.def === "Count",
    );
    assert.equal(bulk.length, 1);
    assert.equal(bulk[0]?.payload, 5, "payload is the pre-removal value");
    assert.equal(await front.read((r) => r.get(e, Count)), undefined);
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "removeComponent"),
      [{ op: "removeComponent", name: "Count", before: 5 }],
    );

    front.events.length = 0;
    const before = (await historyOps(front, e)).length;
    await front.command((ops) => ops.removeComponent(e, Count));
    assert.deepEqual(front.events, []);
    assert.equal((await historyOps(front, e)).length, before);
  },
});

/**
 * @intent A pair component set records guard, OnAdd (first time), OnSet and setPair history; removing it records removePair history and the value is gone.
 * @guards Pair components (D2 setPair/removePair) behave identically on every front-end; Session lacks them today (write-paths §2 "set/remove pair component").
 */
characterize({
  id: "pair-component-set-and-remove",
  rule: 'D2 "Every write is a typed `Mutation` (create, createNamed, setComponent, initializeComponent, removeComponent, setPair, removePair, ...)"; D6 "`set(component)`: OnAdd if previously absent, then OnSet."',
  setup: { observers: ["all"] },
  async run(front) {
    const { Rating } = front.defs;
    const [e, t] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    front.events.length = 0;
    front.guards.length = 0;

    await front.command((ops) => ops.setPair(e, Rating, t, 3));
    assert.equal(await front.read((r) => r.getPair(e, Rating, t)), 3);
    assert.deepEqual(
      eventsOf(front, "all")
        .filter((r) => r.def === "Rating")
        .map((r) => [r.event, r.entity, r.target]),
      [
        ["OnAdd", e, t],
        ["OnSet", e, t],
      ],
    );
    assert.ok(
      front.guards.some((g) => g.type === "setComponent" && g.target === t),
    );
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "setPair"),
      [{ op: "setPair", name: "Rating", target: t, after: 3 }],
    );

    await front.command((ops) => ops.removePair(e, Rating, t));
    assert.equal(await front.read((r) => r.getPair(e, Rating, t)), undefined);
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "removePair"),
      [{ op: "removePair", name: "Rating", target: t, before: 3 }],
    );
  },
});

/* --------------------------------------------------------------------- tags */

/**
 * @intent Adding the same tag twice in one command and again in a later command emits one OnAdd and one addTag history entry; the tag guard fires per effective add.
 * @guards Tag add idempotence: history and OnAdd only when storage reports an insert (D6; write-paths §2 "add tag").
 */
characterize({
  id: "add-tag-once-history-and-onadd",
  rule: 'D6 "`add(tag)` / `addEdge`: history and OnAdd only if storage reports the row inserted."',
  setup: { observers: ["tagA"] },
  async run(front) {
    const { A } = front.defs;
    const e = await front.command((ops) => ops.create());
    await front.command(async (ops) => {
      await ops.addTag(e, A);
      await ops.addTag(e, A);
    });
    await front.command((ops) => ops.addTag(e, A));

    assert.deepEqual(
      eventsOf(front, "tagA").map((r) => r.event),
      ["OnAdd"],
    );
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "addTag"),
      [{ op: "addTag", name: "A" }],
    );
    assert.equal(await front.read((r) => r.hasTag(e, A)), true);
  },
});

/**
 * @intent If a concurrent command inserts the tag between this command's read and its add, the late add records no history and fires no OnAdd.
 * @guards Lost-race tag add (D6, write-paths §10.4): the inserted signal must come from storage.
 */
characterize({
  id: "add-tag-lost-race-emits-nothing",
  rule: 'D6 "`add(tag)` / `addEdge`: history and OnAdd only if storage reports the row inserted."',
  setup: { observers: ["tagA"] },
  needs: ["concurrentTransactions"],
  skip: {
    "transaction/double": singleConnection,
    "session/double": singleConnection,
  },
  async run(front) {
    const { A } = front.defs;
    const e = await front.command((ops) => ops.create());
    const slow = heldCommand(
      front,
      async (ops) => {
        assert.equal(await ops.hasTag(e, A), false);
      },
      (ops) => ops.addTag(e, A),
    );
    await slow.started;
    await front.command((ops) => ops.addTag(e, A));
    slow.release();
    await slow.done;

    assert.equal(eventsOf(front, "tagA", "OnAdd").length, 1);
    assert.equal(
      (await historyOps(front, e)).filter((o) => o["op"] === "addTag").length,
      1,
    );
  },
});

/**
 * @intent Removing a tag fires OnRemove while the tag is still stored and a term-matching observer on that tag still fires; removing an absent tag is silent and records no history.
 * @guards OnRemove-before-write for tags and the term-matching consequence (D3b/D6, write-paths §2.1).
 */
characterize({
  id: "remove-tag-onremove-term-observer-still-fires",
  rule: 'D3b "OnRemove: delivered before the op is applied, against the pre-removal store state."; D6 "single-subject term matching is evaluated in memory, never via a post-write SQL query"',
  setup: { observers: ["tagA"] },
  async run(front) {
    const { A } = front.defs;
    const e = await front.command((ops) => ops.create());
    await front.command((ops) => ops.addTag(e, A));
    front.events.length = 0;

    await front.command((ops) => ops.removeTag(e, A));
    const removed = eventsOf(front, "tagA", "OnRemove");
    assert.equal(removed.length, 1, "term-matching observer still fires");
    assert.equal(removed[0]?.live.hasA, true, "tag still stored at delivery");
    assert.equal(await front.read((r) => r.hasTag(e, A)), false);
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "removeTag"),
      [{ op: "removeTag", name: "A" }],
    );

    front.events.length = 0;
    const before = (await historyOps(front, e)).length;
    await front.command((ops) => ops.removeTag(e, A));
    assert.deepEqual(front.events, []);
    assert.equal((await historyOps(front, e)).length, before);
  },
});

/* -------------------------------------------------------------------- edges */

/**
 * @intent Adding a Link edge fires the guard and OnAdd(pair), records addEdge history, is idempotent, and rejects a missing target; an IsA cycle is rejected.
 * @guards Edge add semantics and the single IsA cycle check (D6, D7; write-paths §2 "add edge (generic)").
 */
characterize({
  id: "add-edge-history-onadd-and-isa-cycle",
  rule: 'D6 "`add(tag)` / `addEdge`: history and OnAdd only if storage reports the row inserted."; D7 "One IsA cycle check."',
  setup: { observers: ["all"] },
  async run(front) {
    const { Link, IsA } = front.defs;
    const [a, b] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    front.events.length = 0;
    front.guards.length = 0;

    await front.command(async (ops) => {
      await ops.addEdge(a, Link, b);
      await ops.addEdge(a, Link, b);
    });
    assert.deepEqual(
      eventsOf(front, "all")
        .filter((r) => r.def === "Link")
        .map((r) => [r.event, r.entity, r.target]),
      [["OnAdd", a, b]],
    );
    assert.ok(
      front.guards.some((g) => g.type === "addEdge" && g.def === "Link"),
    );
    assert.deepEqual(await front.read((r) => r.targets(a, Link)), [b]);
    assert.deepEqual(
      (await historyOps(front, a)).filter((o) => o["op"] === "addEdge"),
      [{ op: "addEdge", relationship: "Link", target: b }],
    );

    await assert.rejects(
      front.command((ops) =>
        ops.addEdge(a, Link, "00000000-0000-4000-8000-00000000dead"),
      ),
      notFound,
    );

    await front.command((ops) => ops.addEdge(a, IsA, b));
    await assert.rejects(
      front.command((ops) => ops.addEdge(b, IsA, a)),
      ValidationError,
    );
    assert.deepEqual(await front.read((r) => r.targets(b, IsA)), []);
  },
});

/**
 * @intent Removing an edge fires OnRemove before the edge is deleted (the observer still reads the target) and records removeEdge history; removing an absent edge is silent.
 * @guards Edge OnRemove timing (D3b/D6, write-paths §2 "remove edge").
 */
characterize({
  id: "remove-edge-onremove-before-write",
  rule: 'D6 "OnRemove fires **before** the removal is applied, with the pre-removal value, matched against the store"',
  setup: { observers: ["all"] },
  async run(front) {
    const { Link } = front.defs;
    const [a, b] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    await front.command((ops) => ops.addEdge(a, Link, b));
    front.events.length = 0;

    await front.command((ops) => ops.removeEdge(a, Link, b));
    const removed = eventsOf(front, "all", "OnRemove").filter(
      (r) => r.def === "Link",
    );
    assert.equal(removed.length, 1);
    assert.deepEqual(removed[0]?.live.linkTargets, [b], "edge still stored");
    assert.deepEqual(await front.read((r) => r.targets(a, Link)), []);
    assert.deepEqual(
      (await historyOps(front, a)).filter((o) => o["op"] === "removeEdge"),
      [{ op: "removeEdge", relationship: "Link", target: b }],
    );

    front.events.length = 0;
    await front.command((ops) => ops.removeEdge(a, Link, b));
    assert.deepEqual(front.events, []);
  },
});

/**
 * @intent Reparenting an entity records removeEdge(old) then addEdge(new) history and fires OnRemove(old) then OnAdd(new), and the guard sees both mutations.
 * @guards ChildOf replace shape (D6; write-paths §2 "add edge (generic)" and §10.6): history and events must not depend on the front-end.
 */
characterize({
  id: "childof-replace-records-remove-then-add",
  rule: 'D6 "ChildOf replace records `removeEdge(old)` + `addEdge(new)` history and fires OnRemove(old) + OnAdd(new)."',
  setup: { observers: ["all"] },
  async run(front) {
    const { ChildOf } = front.defs;
    const [p1, p2] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    const c = await front.command((ops) => ops.create({ parent: p1 }));
    front.events.length = 0;
    front.guards.length = 0;

    await front.command((ops) => ops.addEdge(c, ChildOf, p2));

    assert.deepEqual(await front.read((r) => r.targets(c, ChildOf)), [p2]);
    const hist = await historyOps(front, c);
    assert.deepEqual(hist.slice(-2), [
      { op: "removeEdge", relationship: "ChildOf", target: p1 },
      { op: "addEdge", relationship: "ChildOf", target: p2 },
    ]);
    assert.deepEqual(
      eventsOf(front, "all")
        .filter((r) => r.def === "ChildOf")
        .map((r) => [r.event, r.target]),
      [
        ["OnRemove", p1],
        ["OnAdd", p2],
      ],
    );
    assert.deepEqual(
      front.guards
        .filter((g) => g.def === "ChildOf")
        .map((g) => [g.type, g.target]),
      [
        ["removeEdge", p1],
        ["addEdge", p2],
      ],
    );
  },
});

/**
 * @intent A ChildOf replace staged from a handle that never hydrated the old parent still records removeEdge(old) + addEdge(new) history and OnRemove(old).
 * @guards A cold handle must not silently drop the old-parent removal (D6; write-paths §2 "add edge (generic)" last sentence).
 */
characterize({
  id: "childof-replace-from-cold-handle-still-removes-old-parent",
  rule: 'D6 "ChildOf replace records `removeEdge(old)` + `addEdge(new)` history and fires OnRemove(old) + OnAdd(new)."',
  setup: { observers: ["all"] },
  async run(front) {
    const { ChildOf } = front.defs;
    const [p1, p2] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    const c = await front.command((ops) => ops.create({ parent: p1 }));
    front.events.length = 0;

    await front.command((ops) => ops.addEdge(c, ChildOf, p2, { cold: true }));

    assert.deepEqual((await historyOps(front, c)).slice(-2), [
      { op: "removeEdge", relationship: "ChildOf", target: p1 },
      { op: "addEdge", relationship: "ChildOf", target: p2 },
    ]);
    assert.deepEqual(
      eventsOf(front, "all", "OnRemove")
        .filter((r) => r.def === "ChildOf")
        .map((r) => r.target),
      [p1],
    );
  },
});
