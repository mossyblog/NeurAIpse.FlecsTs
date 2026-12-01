import assert from "node:assert/strict";
import type { Tag } from "../src";
import { InvariantError, StorageConflict } from "../src/ecs/errors";
import { type Front, type Id } from "./ecs-characterization-fronts";
import {
  characterize,
  eventsOf,
  historyOps,
  notFound,
} from "./ecs-characterization-register";
/* -------------------------------------------------------- names / lifecycle */

/**
 * @intent Setting an entity's name to the name it already has runs no guard and records no history; changing it runs the rename guard and records before/after.
 * @guards setName no-op (D6; write-paths §2 "setName"): the guard must not fire on an unchanged name in either front-end.
 */
characterize({
  id: "set-name-same-name-is-a-noop",
  rule: 'D6 "`setName` to the same name is a no-op (no guard, no history)."',
  async run(front) {
    const e = await front.command((ops) => ops.create());

    front.guards.length = 0;
    await front.command((ops) => ops.setName(e, "named"));
    assert.deepEqual(
      front.guards.filter((g) => g.type === "rename").map((g) => g.name),
      ["named"],
    );
    assert.equal(await front.read((r) => r.name(e)), "named");
    const before = (await historyOps(front, e)).length;

    front.guards.length = 0;
    await front.command((ops) => ops.setName(e, "named"));
    assert.deepEqual(
      front.guards.filter((g) => g.type === "rename"),
      [],
      "no guard",
    );
    assert.equal((await historyOps(front, e)).length, before, "no history");
    assert.deepEqual(
      (await historyOps(front, e)).filter((o) => o["op"] === "setName"),
      [{ op: "setName", before: null, after: "named" }],
    );
  },
});

/**
 * @intent Archive then restore flips isArchived with one history entry each; archiving an already-archived entity (and restoring a live one) adds no history.
 * @guards Archive/restore history comes from the storage `changed` result (D2; write-paths §2 "archive / restore").
 */
characterize({
  id: "archive-restore-record-history-once",
  rule: 'D2 "History is recorded from the batch result (so `inserted` / `changed` come from storage, not guesses)"',
  async run(front) {
    const e = await front.command((ops) => ops.create());

    await front.command((ops) => ops.archive(e));
    assert.equal(await front.read((r) => r.isArchived(e)), true);
    await front.command((ops) => ops.archive(e));
    await front.command((ops) => ops.restore(e));
    assert.equal(await front.read((r) => r.isArchived(e)), false);
    await front.command((ops) => ops.restore(e));

    assert.deepEqual(
      (await historyOps(front, e))
        .filter((o) => o["op"] === "archive" || o["op"] === "restore")
        .map((o) => o.op),
      ["archive", "restore"],
    );
  },
});

/**
 * @intent Destructing a parent cascades through its subtree: the destruct guard runs for every entity (parent first), a termless OnRemove observer sees each entity before deletion, all are gone afterwards, and destruct history stays readable.
 * @guards Cascade ordering and pre-delete OnRemove (D2/D6; write-paths §2 "destruct (+cascade)").
 */
characterize({
  id: "destruct-cascade-guards-and-onremove-pre-delete",
  rule: 'D6 "Destruct cascades through the core; it is ordered where it was staged"; D3b "OnRemove: delivered before the op is applied"',
  setup: { observers: ["all"] },
  async run(front) {
    const p = await front.command((ops) => ops.create());
    const [c1, c2] = await front.command(async (ops) => [
      await ops.create({ parent: p }),
      await ops.create({ parent: p }),
    ]);
    const g = await front.command((ops) => ops.create({ parent: c1 }));
    front.events.length = 0;
    front.guards.length = 0;

    await front.command((ops) => ops.destruct(p));

    const guarded = front.guards
      .filter((x) => x.type === "destruct")
      .map((x) => x.entity);
    assert.equal(guarded[0], p, "parent is guarded first");
    assert.deepEqual([...guarded].sort(), [p, c1, c2, g].sort());
    const removed = eventsOf(front, "all", "OnRemove").map((r) => r.entity);
    assert.equal(removed[0], p);
    assert.deepEqual([...removed].sort(), [p, c1, c2, g].sort());

    for (const id of [p, c1, c2, g]) {
      assert.equal(await front.read((r) => r.exists(id)), false);
      assert.equal(
        (await historyOps(front, id)).at(-1)?.op,
        "destruct",
        "history readable after destruction",
      );
    }
  },
});

/**
 * @intent A destruct is applied where it was staged: a later operation's guard in the same command no longer sees the destructed subtree, and operating on a destructed entity afterwards throws.
 * @guards Destruct is not hoisted to the end of a flush (D6; write-paths §2 "destruct", §10.7).
 */
characterize({
  id: "destruct-is-ordered-where-staged",
  rule: 'D6 "Destruct cascades through the core; it is ordered where it was staged (ops after a destruct on that entity throw at stage time)."',
  async run(front) {
    const { B } = front.defs;
    const [p, x] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    const c = await front.command((ops) => ops.create({ parent: p }));
    const probes: boolean[] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        probes.push(await tx.entityExists(c));
      }
    };

    await front.command(async (ops) => {
      await ops.destruct(p);
      await ops.addTag(x, B);
    });
    assert.deepEqual(
      probes,
      [false],
      "cascade applied before the next op's guard",
    );
  },
});

/**
 * @intent Staging any write on an entity after it was destructed in the same command rejects with an entity-not-found error.
 * @guards Destruct is final within a command (D6 "ops after a destruct on that entity throw at stage time").
 */
characterize({
  id: "operations-after-destruct-throw",
  rule: 'D6 "ops after a destruct on that entity throw at stage time"',
  async run(front) {
    const { A } = front.defs;
    const x = await front.command((ops) => ops.create());

    await assert.rejects(
      front.command(async (ops) => {
        await ops.destruct(x);
        await ops.addTag(x, A);
      }),
      notFound,
    );
  },
});

/* ------------------------------------------------------------------- ids */

/**
 * @intent Ids supplied in upper case resolve to the same entity as lower case, edges written with them store canonical ids, and read-back ids are lowercase.
 * @guards One identity per entity regardless of id case (D5; write-paths §2 "IDs").
 */
characterize({
  id: "ids-are-canonical-lowercase-at-every-boundary",
  rule: 'D5 "IDs are canonical lowercase at every boundary (`canonicalEntityId`)."',
  async run(front) {
    const { Link, A } = front.defs;
    const [a, b] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);

    await front.command(async (ops) => {
      assert.equal(await ops.exists(a.toUpperCase()), true);
      await ops.addTag(a.toUpperCase(), A);
      await ops.addEdge(a.toUpperCase(), Link, b.toUpperCase());
    });

    assert.deepEqual(await front.read((r) => r.targets(a, Link)), [b]);
    assert.equal(await front.read((r) => r.hasTag(a.toUpperCase(), A)), true);
    assert.equal(await front.read((r) => r.exists(b.toUpperCase())), true);
  },
});

/* ---------------------------------------------------------------- deferral */

/**
 * @intent Operations grouped in one staging scope land in staged order at the flush: the final state and the event order equal the immediate path, and staged writes are readable inside the scope.
 * @guards Deferral is staging (D4) with read-your-writes (D3): a Session's staged writes are processed in order at the flush and never hidden from reads inside the scope. The Transaction front has no deferral (retired by D4), so the case runs on the Session front only.
 */
characterize({
  id: "deferred-scope-merges-in-staged-order",
  rule: 'D4 "Flecs `defer_begin/defer_end` maps to Session staging; merge = `flush`."; D3 "Read-your-writes everywhere"',
  setup: { observers: ["all"] },
  only: ["session"],
  async run(front) {
    const { A, B, Count } = front.defs;
    const e = await front.command((ops) => ops.create());
    front.events.length = 0;

    await front.command((ops) =>
      ops.deferred(async () => {
        await ops.addTag(e, A);
        assert.equal(await ops.hasTag(e, A), true, "staged write is readable");
        await ops.setComponent(e, Count, 4);
        await ops.addTag(e, B);
        await ops.removeTag(e, A);
      }),
    );

    assert.deepEqual(
      eventsOf(front, "all").map((r) => `${r.event}:${r.def}`),
      ["OnAdd:A", "OnAdd:Count", "OnSet:Count", "OnAdd:B", "OnRemove:A"],
    );
    assert.equal(await front.read((r) => r.hasTag(e, A)), false);
    assert.equal(await front.read((r) => r.hasTag(e, B)), true);
    assert.equal(await front.read((r) => r.get(e, Count)), 4);
  },
});

/* --------------------------------------------------- guards and observers */

/**
 * @intent A guard that reads an entity's tag sees the tag staged earlier in the same command.
 * @guards Read-your-writes for guards through the entity read path (D3; write-paths §10.1).
 */
characterize({
  id: "guard-sees-earlier-staged-op-via-entity-read",
  rule: 'D3 "Guards, observers, `checkResult` and slice reads all read through the same store overlay, so they see every earlier staged op of the command."',
  async run(front) {
    const { A, B } = front.defs;
    const seen: boolean[] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        seen.push(await (await tx.entityById(mutation.entity)).has(A));
      }
    };

    await front.command(async (ops) => {
      const x = await ops.create();
      await ops.addTag(x, A);
      await ops.addTag(x, B);
    });
    assert.deepEqual(seen, [true]);
  },
});

/**
 * @intent A guard that runs a storage query counts an entity whose tag was staged earlier in the same command.
 * @guards Every storage read goes through one gateway that first writes the applied prefix (D3; write-paths §10.1: guard reads that miss the cache see pre-batch state).
 */
characterize({
  id: "guard-sees-earlier-staged-op-via-query",
  rule: 'D3 "Every storage read goes through one `StorageReadGateway` ... Before it touches storage it writes the already-applied prefix of the current flush (prefix flush)."',
  async run(front) {
    const { A, B } = front.defs;
    const counts: number[] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        counts.push(await tx.query([A]).count());
      }
    };

    await front.command(async (ops) => {
      const x = await ops.create();
      await ops.addTag(x, A);
      await ops.addTag(x, B);
    });
    assert.deepEqual(counts, [1]);
  },
});

/**
 * @intent A guard that follows a relationship with matchTargets sees the tag and edge staged earlier in the same command.
 * @guards matchTargets is part of the single read gateway (D3; write-paths §10.1 lists it among guard reads that bypass the cache).
 */
characterize({
  id: "guard-sees-earlier-staged-op-via-match-targets",
  rule: 'D3 "Every storage read goes through one `StorageReadGateway` (load, query, aggregate, matchTargets, ...)"',
  async run(front) {
    const { A, B, Link } = front.defs;
    const found: Id[][] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        found.push(
          (await tx.matchTargets(mutation.entity, A, Link)).map((t) => t.id),
        );
      }
    };

    const target = await front.command(async (ops) => {
      const t = await ops.create();
      const x = await ops.create();
      await ops.addTag(x, A);
      await ops.addEdge(x, Link, t);
      await ops.addTag(x, B);
      return t;
    });
    assert.deepEqual(found, [[target]]);
  },
});

/**
 * @intent A write staged by an OnAdd observer is visible to the guard of the next operation and to reads right after the merge.
 * @guards Observer writes are inserted immediately after the triggering op (D3b; write-paths §2 "Observer timing").
 */
characterize({
  id: "onadd-observer-write-is-seen-by-next-op",
  rule: 'D3b "Writes an observer stages are inserted immediately after the triggering op and processed next, so later ops see them (same visibility as today\'s immediate writes)."',
  setup: { observers: ["trigger"] },
  async run(front) {
    const { Trigger, Marked, B } = front.defs;
    const e = await front.command((ops) => ops.create());
    const seen: boolean[] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        seen.push(await (await tx.entityById(e)).has(Marked));
      }
    };

    await front.command(async (ops) => {
      await ops.addTag(e, Trigger);
      await ops.addTag(e, B);
      await ops.flush();
      assert.equal(await ops.hasTag(e, Marked), true);
    });

    assert.deepEqual(seen, [true]);
    assert.equal(eventsOf(front, "trigger", "OnAdd").length, 1);
    assert.equal(await front.read((r) => r.hasTag(e, Marked)), true);
  },
});

/**
 * @intent An entity loaded in the command (absent component cached) can be read through a guard's transaction without a clone error and reads as absent.
 * @guards One `absent` sentinel across Session and Transaction reads (D1; write-paths §2.2).
 */
characterize({
  id: "absent-component-read-across-session-and-guard",
  rule: 'D1 "One `absent` sentinel. Missing key on a `fresh` entity means empty; on a non-fresh entity means "not hydrated"."',
  async run(front) {
    const { B, Count } = front.defs;
    const e = await front.command((ops) => ops.create());
    const probes: { value?: unknown; error?: string }[] = [];

    front.hooks.guard = async (mutation, tx) => {
      if (mutation.type === "addTag" && mutation.tag.name === "B") {
        try {
          probes.push({ value: await (await tx.entityById(e)).get(Count) });
        } catch (error) {
          probes.push({ error: (error as Error).name });
        }
      }
    };

    await front.command(async (ops) => {
      await ops.touch(e);
      const other = await ops.create();
      await ops.addTag(other, B);
    });
    assert.deepEqual(probes, [{ value: undefined }]);
  },
});

/* ---------------------------------------------------------- inheritance */

/**
 * Diamond: D IsA B, D IsA C; B IsA A; C IsA A. A and C carry `Inh`.
 * Flecs depth-first pre-order from D visits B, then A (match), before C.
 */
async function buildDiamond(front: Front) {
  const { Base, Inh, IsA } = front.defs;
  // One command per entity: ids inside one flush are written in primary-key
  // order, so creation order (which orders IsA targets) is only the staged
  // order when each entity is created by its own commit.
  const make = () => front.command((ops) => ops.create());
  const a = await make();
  const b = await make();
  const c = await make();
  const d = await make();
  await front.command(async (ops) => {
    await ops.setComponent(a, Inh, "fromA");
    await ops.setComponent(c, Inh, "fromC");
    await ops.addEdge(b, IsA, a);
    await ops.addEdge(c, IsA, a);
    await ops.addEdge(d, IsA, b);
    await ops.addEdge(d, IsA, c);
    await ops.addTag(d, Base);
  });
  return { a, b, c, d };
}

/**
 * @intent Reading an inherited component on an entity with a diamond IsA graph returns the first match in depth-first pre-order (the grand-base through the first base), not the nearest base.
 * @guards Flecs-parity inheritance order for direct reads (D7; write-paths §4 rows 1-3).
 */
characterize({
  id: "isa-direct-read-is-depth-first-pre-order",
  rule: 'D7 "One inheritance module, Flecs parity: depth-first pre-order over IsA targets (targets in creation order), first match wins."',
  async run(front) {
    const { Inh } = front.defs;
    const { d } = await buildDiamond(front);

    assert.equal(await front.read((r) => r.get(d, Inh)), "fromA");
  },
});

/**
 * @intent The query path returns the same inherited value as the direct read for a diamond IsA graph (depth-first pre-order), not the nearest ancestor by hop count.
 * @guards Query traversal aligned to Flecs order so reads cannot disagree (D7; write-paths §4 row 6).
 */
characterize({
  id: "isa-query-read-is-depth-first-pre-order",
  rule: 'D7 "The SQL and in-memory query traversals are changed to the same order (today they pick the nearest ancestor by hop count, which is not Flecs order)."',
  async run(front) {
    const { Base, Inh } = front.defs;
    const { d } = await buildDiamond(front);

    assert.deepEqual(await front.read((r) => r.queryValues([Base, Inh], Inh)), [
      { id: d, value: "fromA" },
    ]);
  },
});

/**
 * @intent A base the actor cannot read contributes nothing and ends that branch: through an unreadable first base the grand-base is unreachable, while another readable branch still supplies the value.
 * @guards One filtered read path for IsA bases (D7; write-paths §4 row 5).
 */
characterize({
  id: "isa-unreadable-base-ends-its-branch",
  rule: 'D7 "An unreadable base contributes nothing and ends that branch."',
  async run(front) {
    const { Inh, IsA } = front.defs;
    const { a, b, c, d } = await buildDiamond(front);

    assert.equal(
      await front.readRestricted([d, c, a], (r) => r.get(d, Inh)),
      "fromC",
      "B unreadable: its branch (and A behind it) is skipped, C still answers",
    );

    const [x, y, z] = await front.command(async (ops) => {
      const base = await ops.create();
      const mid = await ops.create();
      const leaf = await ops.create();
      await ops.setComponent(base, Inh, "deep");
      await ops.addEdge(mid, IsA, base);
      await ops.addEdge(leaf, IsA, mid);
      return [base, mid, leaf];
    });
    assert.equal(
      await front.readRestricted([z, x], (r) => r.get(z, Inh)),
      undefined,
      "unreadable middle base hides the readable grand-base",
    );
    assert.equal(
      await front.readRestricted([z, y, x], (r) => r.get(z, Inh)),
      "deep",
    );
    assert.ok(b);
  },
});

/**
 * @intent A guard that tries to stage a write through the transaction it was handed is rejected, so the command fails instead of the guard mutating state.
 * @guards Guards are read-only (D3b); a guard-time write would bypass ordering, history and observers.
 */
characterize({
  id: "guard-write-is-rejected",
  rule: 'D3b "Guards are read-only (a `ReadSession` plus `CommandEffects` requirements); staging a write from a guard throws."',
  async run(front) {
    const { A, B } = front.defs;
    let attempted = false;

    front.hooks.guard = async (mutation, tx) => {
      if (
        !attempted &&
        mutation.type === "addTag" &&
        mutation.tag.name === "A"
      ) {
        attempted = true;
        const handle = (await tx.entityById(mutation.entity)) as unknown as {
          add(tag: Tag): Promise<void>;
        };
        await handle.add(B);
      }
    };

    const e = await front.command((ops) => ops.create());

    await assert.rejects(
      front.command((ops) => ops.addTag(e, A)),
      InvariantError,
    );
    assert.equal(await front.read((r) => r.hasTag(e, B)), false);
  },
});

/**
 * @intent A durable event enqueued between two writes is guarded between them, in staged order.
 * @guards Effects are ordered with mutations (D2); a batching core must not hoist or sink effects.
 */
characterize({
  id: "effects-are-ordered-with-mutations",
  rule: 'D2 "Effects are ordered with mutations."',
  needs: ["durableEvents"],
  async run(front) {
    const { A, B } = front.defs;
    const e = await front.command((ops) => ops.create());
    front.guards.length = 0;

    await front.command(async (ops) => {
      await ops.addTag(e, A);
      await ops.enqueue("char.event", { n: 1 });
      await ops.addTag(e, B);
    });

    assert.deepEqual(
      front.guards.map((g) => [g.type, g.def]),
      [
        ["addTag", "A"],
        ["enqueue", undefined],
        ["addTag", "B"],
      ],
    );
  },
});

/**
 * @intent A command that fails with a retryable conflict and is re-run starts from a clean state: a destruct staged in the failed attempt is not remembered, and the entity is writable again.
 * @guards `reset()` is only between attempts and nothing (destructed, fresh, handles) leaks across them (D1).
 */
characterize({
  id: "retried-attempt-starts-clean",
  rule: 'D1 "`reset()` is only for a new attempt." (`invalidateReads()` keeps `fresh`/`destructed`; a new attempt keeps nothing)',
  needs: ["retryOnConflict"],
  async run(front) {
    const { A } = front.defs;
    const x = await front.command((ops) => ops.create());
    let attempts = 0;

    await front.command(async (ops) => {
      attempts += 1;

      if (attempts === 1) {
        await ops.destruct(x);
        throw new StorageConflict();
      }

      assert.equal(
        await ops.exists(x),
        true,
        "first attempt's destruct is gone",
      );
      await ops.addTag(x, A);
    });

    assert.equal(attempts, 2);
    assert.equal(await front.read((r) => r.hasTag(x, A)), true);
  },
});

/**
 * @intent An observer that keeps re-triggering itself is cut off at a fixed nesting depth of 32 deliveries and the command fails, instead of recursing further.
 * @guards Observer recursion is bounded (D3b) so a cycle fails fast rather than hanging or exhausting the stack.
 */
characterize({
  id: "observer-recursion-is-bounded-at-32",
  rule: 'D3b "Observer recursion is bounded (depth 32; exceeding it is an `InvariantError`)."',
  setup: { observers: ["chain"] },
  async run(front) {
    const { Trigger } = front.defs;
    const e = await front.command((ops) => ops.create());

    await assert.rejects(
      front.command((ops) => ops.addTag(e, Trigger)),
      InvariantError,
    );
    assert.equal(eventsOf(front, "chain").length, 32);
  },
});

/* ---------------------------------------------------------------- locking */

/**
 * @intent lockEntities keeps entities created or destructed earlier in the attempt coherent (fresh stays readable, destructed stays gone, writes to it still throw) and keeps handle continuity.
 * @guards `invalidateReads()` drops only non-fresh hydrated state and keeps handles (D1; write-paths §10.11).
 */
characterize({
  id: "lock-entities-keeps-handles-and-fresh-destructed-facts",
  rule: 'D1 "`invalidateReads()` (after `lockEntities`) drops non-fresh hydrated state but keeps `fresh`, `destructed` and handles; handles re-hydrate in place (same object identity)."',
  async run(front) {
    const { A, Label } = front.defs;
    const [locked, doomed] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    await front.command((ops) => ops.setComponent(locked, Label, "before"));

    await front.command(async (ops) => {
      const handleBefore = await ops.handle(locked);
      const fresh = await ops.create();
      await ops.addTag(fresh, A);
      await ops.destruct(doomed);

      assert.equal(await ops.lockEntities([locked]), true);

      const handleAfter = await ops.handle(locked);

      if (front.kind === "session") {
        // Session handles are stateful identity-map objects (D1); the
        // Transaction `Entity` is a stateless id wrapper, so only
        // continuity (below) applies to it.
        assert.equal(handleAfter, handleBefore, "same handle object");
      }

      assert.equal(
        await ops.get(locked, Label),
        "before",
        "re-hydrated in place",
      );
      assert.equal(await ops.hasTag(fresh, A), true, "fresh survives the lock");
      assert.equal(
        await ops.exists(doomed),
        false,
        "destructed survives the lock",
      );
    });

    // A failed operation poisons the whole command, so the "still destructed"
    // write must run in its own command and surface as its rejection.
    const [locked2, doomed2] = await front.command(async (ops) => [
      await ops.create(),
      await ops.create(),
    ]);
    await assert.rejects(
      front.command(async (ops) => {
        await ops.destruct(doomed2);
        await ops.lockEntities([locked2]);
        await ops.addTag(doomed2, A);
      }),
      notFound,
    );
  },
});
