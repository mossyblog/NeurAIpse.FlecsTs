import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { Registry, Wildcard } from "../src";
import { createEcs } from "../src/ecs/runtime";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { BaseWalk } from "../src/ecs/inheritance";
import { createSession } from "../src/ecs/session";
import { unwrapCapability } from "../src/ecs/transaction-capability";
import { internalReadsOf } from "../src/ecs/transaction-internals";
import type { Transaction } from "../src/ecs/transaction";
import type { StorageFlushBatch } from "../src/ecs/storage";
import { Double } from "./ecs-tx-double";

const context = () =>
  ({ tenantId: randomUUID(), actorId: randomUUID() }) as VerifiedTenantContext;
const meta = { description: "test value", secondUse: "another test value" };

/** Registry with an inheritable component, a pair component, a tag and two relationships. */
function fixture(storage: Double = new Double()) {
  const registry = new Registry();
  const Inh = registry.component("Inh", z.string(), meta);
  registry.setInheritance(Inh, "inherit");
  const Amount = registry.component("Amount", z.number(), meta);
  const Owns = registry.relationship("Owns");
  const Base = registry.tag("Base");
  const A = registry.tag("A");
  const ecs = createEcs({ registry, storage, guards: [] });
  return { registry, Inh, Amount, Owns, Base, A, ecs, storage };
}

/** A complete in-memory adapter that records every batch the engine writes. */
function recording(double: Double, writes: StorageFlushBatch[]): Double {
  const spy = Object.create(double) as Double;
  spy.transaction = (ctx, callback) =>
    double.transaction(ctx, (storage) =>
      callback(
        new Proxy(storage, {
          get(target, key, receiver) {
            if (key === "flushBatch") {
              return (batch: StorageFlushBatch) => {
                writes.push(batch);
                return target.flushBatch(batch);
              };
            }

            return Reflect.get(target, key, receiver) as unknown;
          },
        }),
      ),
    );
  return spy;
}

/** The unwrapped transaction behind a command capability, to install a row filter. */
function raw(tx: object): Transaction {
  const unwrapped = unwrapCapability(tx);

  if (!unwrapped) {
    throw new Error("expected an unwrapped transaction");
  }

  return unwrapped;
}

/**
 * @intent A wildcard pair get skips pair targets the row filter hides and answers from the first readable one, in allocation order.
 * @guards D7: wildcard `get` (pairTargets/getPair) goes through the row filter, so a hidden target's value is never returned.
 */
void test("wildcard get skips pair targets the row filter hides", async () => {
  const { Amount, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const one = await tx.entity();
    const two = await tx.entity();
    const source = await tx.entity();
    await source.set(Amount, one, 11);
    await source.set(Amount, two, 22);

    // Whichever target storage lists first is the one to hide, so the read must move on.
    const first = await source.get(Amount, Wildcard);
    assert.ok(first === 11 || first === 22, "control: unfiltered answer");
    const hidden = first === 11 ? one : two;
    raw(tx).restrictRows(async (id) => id !== hidden.id);
    assert.equal(await source.get(Amount, Wildcard), first === 11 ? 22 : 11);
  });
});

/**
 * @intent A wildcard pair get with every target hidden answers exactly like an entity with no pairs at all.
 * @guards D7: an unreadable target is indistinguishable from an absent one, so the read must not reveal that a pair exists.
 */
void test("wildcard get with every target hidden reads as absent", async () => {
  const { Amount, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const target = await tx.entity();
    const source = await tx.entity();
    const lonely = await tx.entity();
    await source.set(Amount, target, 5);
    raw(tx).restrictRows(async (id) => id !== target.id);

    assert.equal(await source.get(Amount, Wildcard), undefined);
    assert.equal(await lonely.get(Amount, Wildcard), undefined);
  });
});

/**
 * @intent A pair read naming a hidden target answers absent for get and has, while a readable target still answers.
 * @guards D7: an explicit-target pair read must honour the row filter on the target, not only on the subject.
 */
void test("an explicit pair target the filter hides reads as absent", async () => {
  const { Amount, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const source = await tx.entity();
    await source.set(Amount, hidden, 1);
    await source.set(Amount, shown, 2);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.equal(await source.get(Amount, hidden), undefined);
    assert.equal(await source.has(Amount, hidden), false);
    assert.equal(await source.get(Amount, shown), 2);
    assert.equal(await source.has(Amount, shown), true);
  });
});

/**
 * @intent pairs() lists only the readable pair targets and nothing for an unreadable subject.
 * @guards D7: enumerating pairs must not leak hidden targets or the pairs of a hidden entity.
 */
void test("pairs lists only readable targets", async () => {
  const { Amount, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const source = await tx.entity();
    await source.set(Amount, hidden, 1);
    await source.set(Amount, shown, 2);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.deepEqual(
      (await source.pairs(Amount)).map(({ target, value }) => [
        target.id,
        value,
      ]),
      [[shown.id, 2]],
    );
  });
});

/**
 * @intent targets(), target() and children() leave out hidden entities, and target(i) indexes among the readable ones.
 * @guards D7: edge targets the actor cannot read are absent; an index must not reveal a hidden target by skipping over it.
 */
void test("targets, target and children hide unreadable entities", async () => {
  const { Owns, registry, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const source = await tx.entity();
    await source.add(Owns, hidden);
    await source.add(Owns, shown);
    await hidden.add(registry.childOf, source);
    await shown.add(registry.childOf, source);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.deepEqual(
      (await source.targets(Owns)).map(({ id }) => id),
      [shown.id],
    );
    assert.equal((await source.target(Owns, 0))?.id, shown.id);
    assert.equal(await source.target(Owns, 1), undefined);
    const children: string[] = [];
    await source.children((child) => children.push(child.id));
    assert.deepEqual(children, [shown.id]);
  });
});

/**
 * @intent has(rel, Wildcard) is false when every edge target is hidden, true when one target is readable, and a hidden target never adds a match.
 * @guards D7: wildcard has() filters edge targets as well as the subject, so a hidden target's existence cannot leak through the boolean.
 */
void test("wildcard has ignores hidden edge targets", async () => {
  const { Owns, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const onlyHidden = await tx.entity();
    const both = await tx.entity();
    await onlyHidden.add(Owns, hidden);
    await both.add(Owns, hidden);
    await both.add(Owns, shown);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.equal(await onlyHidden.has(Owns, Wildcard), false);
    assert.equal(await both.has(Owns, Wildcard), true);
    assert.equal(await both.has(Owns, hidden), false);
    assert.equal(await both.has(Owns, shown), true);
  });
});

/**
 * @intent Direct get, has and owns on an entity the filter hides read as having nothing, while a readable entity answers normally.
 * @guards D7: direct reads on the subject were unfiltered, so a hidden entity's components and tags leaked to a handle holder.
 */
void test("an unreadable subject reads as having nothing", async () => {
  const { Inh, A, Owns, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const target = await tx.entity();

    for (const entity of [hidden, shown]) {
      await entity.set(Inh, "value");
      await entity.add(A);
      await entity.add(Owns, target);
    }

    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.equal(await hidden.get(Inh), undefined);
    assert.equal(await hidden.has(A), false);
    assert.equal(await hidden.has(Inh), false);
    assert.equal(await hidden.owns(A), false);
    assert.equal(await hidden.has(Owns, target), false);
    assert.deepEqual(await hidden.targets(Owns), []);
    assert.equal(await shown.get(Inh), "value");
    assert.equal(await shown.has(A), true);
    assert.equal((await shown.targets(Owns)).length, 1);
  });
});

/**
 * @intent An unreadable subject does not start an inherited read: its bases are never consulted, so a readable base cannot leak through it.
 * @guards D7: the starting entity of an IsA walk is subject to the row filter too, so a hidden instance cannot answer from its readable base.
 */
void test("a hidden subject does not inherit from a readable base", async () => {
  const { Inh, Base, registry, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const base = await tx.entity();
    const instance = await tx.entity();
    await base.set(Inh, "inherited");
    await base.add(Base);
    await instance.add(registry.isA, base);

    assert.equal(await instance.get(Inh), "inherited", "control");
    raw(tx).restrictRows(async (id) => id !== instance.id);
    assert.equal(await instance.get(Inh), undefined);
    assert.equal(await instance.has(Inh), false);
    assert.equal(await instance.has(Base), false);
  });
});

/**
 * @intent matchTargets and queryPairs omit entities the filter hides, and return nothing for a hidden source.
 * @guards D7: matchTargets and queryPairs answer exactly what the actor may read.
 */
void test("matchTargets and queryPairs omit hidden entities", async () => {
  const { Amount, Owns, A, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const source = await tx.entity();
    await source.add(A);
    await source.add(Owns, hidden);
    await source.add(Owns, shown);
    await source.set(Amount, hidden, 1);
    await source.set(Amount, shown, 2);

    assert.equal((await tx.matchTargets(source.id, A, Owns)).length, 2);
    assert.equal((await tx.queryPairs(Amount)).length, 2);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    assert.deepEqual(
      (await tx.matchTargets(source.id, A, Owns)).map(({ id }) => id),
      [shown.id],
    );
    assert.deepEqual(
      (await tx.queryPairs(Amount)).map(({ target }) => target.id),
      [shown.id],
    );
  });
});

/**
 * @intent A query over a wildcard pair drops the rows whose target is hidden, so no row or count reveals a hidden target.
 * @guards D7: queries filtered the row's entity and inherited sources but not wildcard targets.
 */
void test("a wildcard query hides rows whose target is unreadable", async () => {
  const { Owns, A, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const hidden = await tx.entity();
    const shown = await tx.entity();
    const source = await tx.entity();
    const onlyHidden = await tx.entity();
    await source.add(Owns, hidden);
    await source.add(Owns, shown);
    await onlyHidden.add(Owns, hidden);
    await source.add(A);
    await onlyHidden.add(A);
    raw(tx).restrictRows(async (id) => id !== hidden.id);

    const required: [string, string | undefined][] = [];
    await tx.query([tx.pair(Owns, Wildcard)]).each(({ entity, fields }) => {
      required.push([entity.id, fields[0]?.target?.id]);
    });
    assert.deepEqual(required, [[source.id, shown.id]]);

    const optional: [string, string | undefined][] = [];
    await tx
      .query([A])
      .optional(tx.pair(Owns, Wildcard))
      .each(({ entity, fields }) => {
        optional.push([entity.id, fields[1]?.target?.id]);
      });
    assert.deepEqual(
      optional.sort(([a], [b]) => a.localeCompare(b)),
      [
        [onlyHidden.id, undefined],
        [source.id, shown.id],
      ].sort(([a], [b]) => (a ?? "").localeCompare(b ?? "")),
      "a hidden target adds no extra row beside a readable one",
    );
  });
});

/**
 * @intent Every registered before-read hook runs exactly once per storage read, however many are registered, and registering the same hook twice does not run it twice.
 * @guards D3: before-read hooks run once per storage read however many sessions exist, and the aggregate fallback does not run them again.
 */
void test("each before-read hook runs once per read", async () => {
  const { A, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const reads = internalReadsOf(raw(tx));
    const calls: string[] = [];

    const first = async () => {
      calls.push("first");
    };

    reads.onBeforeRead(first);
    reads.onBeforeRead(first);
    reads.onBeforeRead(async () => {
      calls.push("second");
    });

    await tx.query([A]).count();
    assert.deepEqual(calls, ["first", "second"]);
  });
});

/**
 * @intent The row-filtered aggregate fallback, which reads rows and aggregates them in JS, runs the hooks once for the one read it makes.
 * @guards D3: the fallback re-entered the query path and ran every hook twice.
 */
void test("the aggregate fallback runs hooks once", async () => {
  const { A, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const entity = await tx.entity();
    await entity.add(A);
    raw(tx).restrictRows(async () => true);
    let calls = 0;
    internalReadsOf(raw(tx)).onBeforeRead(async () => {
      calls++;
    });

    assert.equal(await tx.query([A]).count(), 1);
    assert.equal(calls, 1);
  });
});

/**
 * @intent A hook that registers itself again from inside a read (a flush running a guard) still gets the hooks once per nested read and never loops.
 * @guards D3: the prefix write of a flush depends on hooks re-entering through reads made by guards.
 */
void test("hooks run for a read made from inside a hook", async () => {
  const { A, ecs } = fixture();
  await ecs.transaction(context(), async (tx) => {
    const reads = internalReadsOf(raw(tx));
    const depths: number[] = [];
    let depth = 0;
    reads.onBeforeRead(async () => {
      depths.push(depth);

      if (depth === 0) {
        depth++;
        await tx.query([A]).count();
        depth--;
      }
    });

    await tx.query([A]).count();
    assert.deepEqual(depths, [0, 1]);
  });
});

/**
 * @intent A Session writes what it staged before a scan so the query sees it, while a point read such as ref never writes anything.
 * @guards D3: the Session hook is scoped to scans, so batching survives reads a Session can answer from its overlay while queries still see staged writes.
 */
void test("a scan flushes staged ops and a point read never writes", async () => {
  const writes: StorageFlushBatch[] = [];
  const { A, ecs } = fixture(recording(new Double(), writes));
  const tenant = context();
  const existing = await ecs.transaction(
    tenant,
    async (tx) => (await tx.entity()).id,
  );
  writes.length = 0;

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    session.create();
    await session.ref(existing);
    assert.equal(writes.length, 0, "a point read writes nothing");

    const entity = session.create();
    entity.add(A);
    assert.equal(
      await session.query([A]).count(),
      1,
      "the scan saw the staged tag",
    );
  });
});

/**
 * @intent Reads declare their scope to hooks: searches and enumerations (query, aggregate, matchTargets, queryPairs, lookup by name, children, type) are scans, while reads of one named entity or row are points.
 * @guards D3: the Session flushes before scans only, so a misclassified search (a lookup or children listing that misses a staged create) or a misclassified point read (a write forced by a ref) is a behaviour change.
 */
void test("each read declares whether it is a scan or a point", async () => {
  const { Amount, Owns, A, registry, ecs } = fixture();
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const parent = await tx.entity("Parent");
    const child = await tx.entity("Child", parent);
    await child.add(A);
    await child.add(Owns, parent);
    await child.set(Amount, parent, 1);
    return { parent: parent.id, child: child.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const scopes: string[] = [];
    internalReadsOf(raw(tx)).onBeforeRead(async (scope) => {
      scopes.push(scope);
    });

    const scopesOf = async (work: () => Promise<unknown>) => {
      scopes.length = 0;
      await work();
      return new Set(scopes);
    };

    const parent = await tx.entityById(ids.parent);
    const child = await tx.entityById(ids.child);

    for (const [name, work] of [
      ["query", () => tx.query([A]).count()],
      ["matchTargets", () => tx.matchTargets(child.id, A, Owns)],
      ["queryPairs", () => tx.queryPairs(Amount)],
      ["lookup", () => tx.lookup("Child", parent)],
      ["children", () => parent.children(() => undefined)],
      ["type", () => child.type()],
    ] as const) {
      assert.ok((await scopesOf(work)).has("scan"), `${name} is a scan`);
    }

    for (const [name, work] of [
      ["has", () => child.has(A)],
      ["get", () => child.get(Amount, parent)],
      ["targets", () => child.targets(registry.childOf)],
      ["pairs", () => child.pairs(Amount)],
      ["entityExists", () => tx.entityExists(ids.child)],
    ] as const) {
      assert.ok(!(await scopesOf(work)).has("scan"), `${name} is a point read`);
    }
  });
});

/**
 * @intent A guard's storage query sees the ops the flush processed before it, a flush whose guards read no storage still writes one batch, and a later op that undoes a prefix write is not lost.
 * @guards D3 prefix flush: the prefix is written before the guard's read, and ops after it diff against the written state, so a remove after a prefixed add reaches storage.
 */
void test("a guard's query sees the flush prefix and later ops are not lost", async () => {
  const writes: StorageFlushBatch[] = [];
  const storage = recording(new Double(), writes);
  const seen: string[] = [];
  let reading = false;
  const registry = new Registry();
  const A = registry.tag("A");
  const B = registry.tag("B");
  const C = registry.tag("C");
  const ecs = createEcs({
    registry,
    storage,
    guards: [
      async (_context, mutation, tx) => {
        if (reading && mutation.type === "removeTag") {
          seen.push(`${mutation.tag.name}:${await tx.query([C]).count()}`);
        }
      },
    ],
  });
  const tenant = context();
  const id = await ecs.transaction(
    tenant,
    async (tx) => (await tx.entity()).id,
  );
  // Creating the entity wrote its own batch (creates go through the core, D2); count from here.
  writes.length = 0;

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const entity = await session.load(id);
    entity.add(A);
    entity.add(B);
    await session.flush();
    assert.equal(writes.length, 1, "no guard read storage: one batch");
  });

  reading = true;
  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const entity = await session.load(id, { include: [A, B] });
    entity.add(C);
    entity.remove(A);
    entity.remove(C);
    await session.flush();
  });
  assert.deepEqual(
    seen,
    ["A:1", "C:1"],
    "both guards saw C, added earlier in the same flush",
  );
  await ecs.transaction(tenant, async (tx) => {
    const entity = await tx.entityById(id);
    assert.equal(await entity.has(A), false);
    assert.equal(await entity.has(B), true);
    assert.equal(await entity.has(C), false, "the later remove was not lost");
  });
});

/**
 * @intent After the flush wrote its batch, the destruct phase's guards read storage without writing the batch a second time.
 * @guards D3 prefix flush: the written writes are forgotten, so a late guard read never replays creations or tags (a replayed create would violate uniqueness on Postgres).
 */
void test("a destruct guard that reads storage does not rewrite the flushed batch", async () => {
  const writes: StorageFlushBatch[] = [];
  const registry = new Registry();
  const A = registry.tag("A");
  let reading = false;
  const ecs = createEcs({
    registry,
    storage: recording(new Double(), writes),
    guards: [
      async (_context, mutation, tx) => {
        if (reading && mutation.type === "destruct") {
          await tx.query([A]).count();
        }
      },
    ],
  });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => ({
    keep: (await tx.entity()).id,
    drop: (await tx.entity()).id,
  }));

  writes.length = 0;
  reading = true;
  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const keep = await session.load(ids.keep);
    const drop = await session.load(ids.drop);
    keep.add(A);
    drop.destruct();
    await session.flush();
  });
  assert.equal(
    writes.reduce((total, batch) => total + (batch.addTags?.length ?? 0), 0),
    1,
    "the tag was written once, not replayed by the destruct guard's read",
  );
});

/**
 * @intent The Flecs order walk visits bases depth-first in the order given, each once, and a base that is never descended into ends its branch.
 * @guards D7 one inheritance module: the order every reader (transaction, session, memory query) shares.
 */
void test("BaseWalk is depth-first pre-order, once each, and a skipped base ends its branch", () => {
  const graph = new Map([
    ["d", ["b", "c"]],
    ["b", ["a"]],
    ["c", ["a", "d"]],
    ["a", []],
  ]);

  const order = (descendInto: (id: string) => boolean) => {
    const walk = new BaseWalk("d", graph.get("d") ?? []);
    const seen: string[] = [];

    for (let id = walk.next(); id !== undefined; id = walk.next()) {
      seen.push(id);

      if (descendInto(id)) {
        walk.descend(graph.get(id) ?? []);
      }
    }

    return seen;
  };

  assert.deepEqual(
    order(() => true),
    ["b", "a", "c"],
  );
  assert.deepEqual(
    order((id) => id !== "b"),
    ["b", "c", "a"],
    "an unreadable b ends its branch, so a is reached through c",
  );
});

/**
 * @intent With IsA edges added in reverse creation order, direct reads and queries both answer from the first base in creation order and its grand-base (Flecs pre-order), not from the first-added or the nearest base.
 * @guards D7: the memory query and the transaction walk must agree on creation order for bases, which the characterization diamond (edges added in creation order) cannot tell apart from insertion order.
 */
void test("a diamond with reversed edges resolves in creation order everywhere", async () => {
  const { Inh, Base, registry, ecs } = fixture();
  const tenant = context();
  const make = () =>
    ecs.transaction(tenant, async (tx) => (await tx.entity()).id);
  const [a, b, c, d] = [await make(), await make(), await make(), await make()];
  await ecs.transaction(tenant, async (tx) => {
    const ea = await tx.entityById(a);
    const eb = await tx.entityById(b);
    const ec = await tx.entityById(c);
    const ed = await tx.entityById(d);
    await ea.set(Inh, "fromA");
    await ec.set(Inh, "fromC");
    await eb.add(registry.isA, ea);
    await ec.add(registry.isA, ea);
    // Added newest-first: insertion order is [c, b]; creation order is [b, c].
    await ed.add(registry.isA, ec);
    await ed.add(registry.isA, eb);
    await ed.add(Base);
  });

  await ecs.transaction(tenant, async (tx) => {
    const instance = await tx.entityById(d);
    assert.equal(await instance.get(Inh), "fromA");
    const rows: unknown[] = [];
    await tx.query([Base, Inh]).each(({ entity, fields }) => {
      rows.push([entity.id, fields[1]?.value, fields[1]?.source?.id]);
    });
    assert.deepEqual(rows, [[d, "fromA", a]]);
  });
});
