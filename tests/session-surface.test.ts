import assert from "node:assert/strict";
import { test } from "node:test";
import { z } from "zod";
import { IdentifierName, OnAdd, OnRemove, OnSet } from "../src";
import { createEcs } from "../src/ecs/runtime";
import { createSessionObservers } from "../src/ecs/session-observer";
import { createSessionSchedule } from "../src/ecs/session-schedule";
import type { Guard } from "../src";
import {
  AccessError,
  EntityPathConflictError,
  ValidationError,
} from "../src/ecs/errors";
import { createReadSession, createSession } from "../src/ecs/session";
import { Double } from "./ecs-tx-double";
import {
  context,
  labelOf,
  restrictRows,
  surfaceVocabulary,
} from "./session-surface-fixture";

/* ----------------------------------------------------------------- lookup */

/**
 * @intent A path the row filter hides is not found, whether the hidden entity is the target or an ancestor on the way, and it is not found through a ReadSession either; the readable prefix still resolves.
 * @guards D7: an entity the actor cannot read is indistinguishable from a missing one, so `lookup` cannot be used to probe for hidden entities or to reach them through a readable name.
 */
void test("lookup hides a path the row filter rejects, at the leaf and through a hidden ancestor", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const leaf = await session.create({ path: "zone::alpha::leaf" });
    const alpha = await session.lookup("zone::alpha");
    const zone = await session.lookup("zone");
    return { zone: zone?.id, alpha: alpha?.id, leaf: leaf.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.alpha);
    const session = createSession(tx);
    const reader = createReadSession(tx);

    assert.equal(await session.lookup("zone::alpha"), undefined);
    assert.equal(
      await session.lookup("zone::alpha::leaf"),
      undefined,
      "the readable leaf is unreachable through the hidden ancestor",
    );
    assert.equal(await reader.lookup("zone::alpha::leaf"), undefined);
    assert.equal((await reader.lookup("zone"))?.id, ids.zone);
  });
});

/**
 * @intent A lookup resolves absolute and relative paths, an escaped separator is a literal name, a path that does not exist is `undefined`, and a malformed path is a ValidationError.
 * @guards `lookup` keeps the Transaction path grammar (`::` separators, `\\` escapes, absolute prefix) so slices can move to Session without rewriting their paths.
 */
void test("lookup resolves absolute, relative and escaped paths", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const leaf = await session.create({ path: "root::child::leaf" });
    const root = await session.lookup("root");
    const literal = await session.create({ path: "a\\\\b" });

    assert.equal((await session.lookup("::root::child::leaf"))?.id, leaf.id);
    assert.equal(
      (await session.lookup("child::leaf", { parent: root?.id }))?.id,
      leaf.id,
    );
    assert.equal((await session.lookup("a\\\\b"))?.id, literal.id);
    assert.equal(literal.name, "a\\b");
    assert.equal(await session.lookup("root::missing"), undefined);
    assert.equal(
      (await session.lookup("", { parent: root?.id }))?.id,
      root?.id,
    );
  });

  await assert.rejects(
    ecs.transaction(tenant, (tx) => createSession(tx).lookup("root::::leaf")),
    ValidationError,
  );
});

/**
 * @intent A lookup sees an entity the Session staged by name but has not flushed, without a manual flush.
 * @guards D3 prefix flush: `lookup` asks storage, so it applies the Session's staged ops first (a staged write is not invisible to the Session's own read).
 */
void test("lookup sees a staged named entity without a manual flush", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const staged = session.create({ name: "pending" });

    assert.equal((await session.lookup("pending"))?.id, staged.id);
  });
});

/**
 * @intent With `recursive`, a relative lookup that finds nothing under the parent retries under each ancestor of the parent, and without it the same lookup finds nothing.
 * @guards `lookup` keeps the Transaction's recursive scope search, so a slice can resolve a shared name from inside a nested entity.
 */
void test("lookup with recursive searches the ancestors of the parent", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const shared = await session.create({ path: "x::shared" });
    const inner = await session.create({ path: "x::deep::inner" });

    assert.equal(await session.lookup("shared", { parent: inner }), undefined);
    assert.equal(
      (await session.lookup("shared", { parent: inner, recursive: true }))?.id,
      shared.id,
    );
    assert.equal(
      await session.lookup("missing", { parent: inner, recursive: true }),
      undefined,
    );
  });
});

/* ------------------------------------------------------------ path create */

/**
 * @intent A guard that denies `create` stops a path create, every created segment is guarded, and the denied command leaves nothing behind.
 * @guards Named create goes through the same guard as any create (D2/D5): the find-or-create path cannot be used to create entities a guard would refuse.
 */
void test("create({ path }) is denied by a create guard and persists nothing", async () => {
  const { registry } = surfaceVocabulary();
  let deny = true;

  const guard: Guard = (_context, mutation) => {
    if (deny && mutation.type === "create") {
      throw new AccessError("forbidden", "creation denied");
    }
  };

  const ecs = createEcs({ registry, storage: new Double(), guards: [guard] });
  const tenant = context();

  await assert.rejects(
    ecs.transaction(tenant, (tx) =>
      createSession(tx).create({ path: "vault::door" }),
    ),
    (error: unknown) =>
      error instanceof AccessError && error.code === "forbidden",
  );

  deny = false;
  await ecs.transaction(tenant, async (tx) => {
    assert.equal(await createSession(tx).lookup("vault"), undefined);
  });
});

/**
 * @intent Creating a path twice returns the same entity, only the segments that did not exist are guarded, and a longer path guards just its new tail.
 * @guards D5 find-or-create: an existing segment is reused and not re-guarded, in the same command and across commands.
 */
void test("create({ path }) reuses an existing segment without guarding it again", async () => {
  const { registry } = surfaceVocabulary();
  const created: string[] = [];

  const guard: Guard = (_context, mutation) => {
    if (mutation.type === "create") {
      created.push(mutation.entity);
    }
  };

  const ecs = createEcs({ registry, storage: new Double(), guards: [guard] });
  const tenant = context();

  const first = await ecs.transaction(
    tenant,
    async (tx) => (await createSession(tx).create({ path: "a::b" })).id,
  );
  assert.equal(created.length, 2, "both new segments were guarded");

  created.length = 0;
  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    assert.equal((await session.create({ path: "a::b" })).id, first);
    assert.equal(created.length, 0, "nothing new, nothing guarded");

    const tail = await session.create({ path: "a::b::c" });
    assert.equal(created.length, 1, "only the new tail was guarded");
    assert.equal(tail.name, "c");
    assert.deepEqual(tail.targets(registry.childOf), [first]);
    assert.equal((await session.create({ path: "a::b::c" })).id, tail.id);
  });
});

/**
 * @intent A path that names an entity the Session staged but has not flushed finds that entity instead of creating a duplicate or failing on the unique name.
 * @guards Named create flushes the staged ops first (storage assigns creation order in staged order, and find-or-create sees the Session's own writes).
 */
void test("create({ path }) finds an entity the Session staged by name", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const staged = session.create({ name: "dup" });
    const found = await session.create({ path: "dup" });

    assert.equal(found.id, staged.id);
  });
});

/**
 * @intent A relative path create nests under its parent, an invalid name is a ValidationError, a missing parent is not_found, and a staged `create({ name, parent })` that clashes with an existing name is an EntityPathConflictError, not a raw storage error.
 * @guards The two named-create forms agree: `{ path, parent }` resolves under the parent, and the plain staged form reports a duplicate name as the typed conflict (D5/D10).
 */
void test("create({ path, parent }) nests under the parent and a duplicate staged name is a typed conflict", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const parent = session.create({ name: "parent" });
    const child = await session.create({ path: "x::y", parent });
    const middle = await session.lookup("x", { parent });

    assert.equal(child.name, "y");
    assert.deepEqual(child.targets(registry.childOf), [middle?.id]);
    assert.deepEqual(middle?.targets(registry.childOf), [parent.id]);
  });

  await assert.rejects(
    ecs.transaction(tenant, (tx) =>
      createSession(tx).create({ path: "bad::::name" }),
    ),
    ValidationError,
  );
  await assert.rejects(
    ecs.transaction(tenant, (tx) =>
      createSession(tx).create({
        path: "q",
        parent: "11111111-1111-4111-8111-111111111111",
      }),
    ),
    (error: unknown) =>
      error instanceof AccessError && error.code === "not_found",
  );

  await assert.rejects(
    ecs.transaction(tenant, async (tx) => {
      const session = createSession(tx);
      const parent = session.create({ name: "holder" });
      session.create({ name: "clash", parent });
      session.create({ name: "clash", parent });
      await session.flush();
    }),
    EntityPathConflictError,
  );
});

/* ----------------------------------------------------------- matchTargets */

/**
 * @intent matchTargets leaves out a target the row filter hides, returns nothing when the source itself is hidden, and answers the same through a ReadSession.
 * @guards D7: the Transaction's own contract says matchTargets "does not itself authorize access to the returned entities", so the Session surface must filter every id it returns.
 */
void test("matchTargets returns only the targets the row filter lets the actor read", async () => {
  const { registry, A, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create().add(A);
    const open = session.create();
    const hidden = session.create();
    source.add(Link, open).add(Link, hidden);
    await session.flush();
    return { source: source.id, open: open.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const reader = createReadSession(tx);

    assert.deepEqual(
      (await reader.matchTargets(ids.source, A, Link)).map((e) => e.id),
      [ids.open],
    );
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.source);
    assert.deepEqual(
      await createSession(tx).matchTargets(ids.source, A, Link),
      [],
    );
  });
});

/**
 * @intent matchTargets sees the tag and edge the Session staged earlier in the command, with no manual flush, honours the required tag, and returns hydrated handles.
 * @guards D3 prefix flush for matchTargets: the Transaction answers from the store or storage, so the Session must apply its staged ops before asking (a staged edge is not invisible to the Session's own read).
 */
void test("matchTargets sees staged writes without a manual flush", async () => {
  const { registry, A, B, Count, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const target = session.create().set(Count, 7);
    const source = session.create().add(A).add(Link, target);

    const found = await session.matchTargets(source.id, A, Link);
    assert.deepEqual(
      found.map((e) => e.id),
      [target.id],
    );
    assert.equal(found[0]?.get(Count), 7, "the handle is hydrated");

    assert.deepEqual(await session.matchTargets(source.id, A, Link, B), []);
    source.add(B);
    assert.equal((await session.matchTargets(source.id, A, Link, B)).length, 1);
  });
});

/* ------------------------------------------------------------- queryPairs */

/**
 * @intent queryPairs drops a row when either end is hidden by the row filter and keeps the rows whose ends are both readable.
 * @guards D7: a pair row discloses both its source and its target, so one hidden end hides the row.
 */
void test("queryPairs drops a pair whose source or target the row filter hides", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const [a, b, c] = [session.create(), session.create(), session.create()];
    a.set(Rating, b, 1);
    a.set(Rating, c, 2);
    c.set(Rating, a, 3);
    await session.flush();
    return { a: a.id, b: b.id, c: c.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.c);
    const rows = await createReadSession(tx).queryPairs(Rating);

    assert.deepEqual(
      rows.map((row) => [row.source.id, row.target.id, row.value]),
      [[ids.a, ids.b, 1]],
    );
  });
});

/**
 * @intent queryPairs sees a pair the Session staged and has not flushed, with parsed values and hydrated handles, and not one it removed.
 * @guards D3 prefix flush for queryPairs (it reads storage rows, which hold nothing of the staged ops until the Session flushes).
 */
void test("queryPairs sees staged pair writes without a manual flush", async () => {
  const { registry, Rating, Count } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const source = session.create().set(Count, 4);
    const target = session.create();
    source.set(Rating, target, 9);

    const [row] = await session.queryPairs(Rating);
    assert.equal(row?.source.id, source.id);
    assert.equal(row?.target.id, target.id);
    assert.equal(row?.value, 9);
    assert.equal(row?.source.get(Count), 4);

    source.remove(Rating, target);
    assert.deepEqual(await session.queryPairs(Rating), []);
  });
});

/* ----------------------------------------------------- target / targets */

/**
 * @intent With a row filter, `targets` leaves out a hidden target, `target(rel, i)` indexes the visible list, and `has(rel, hiddenTarget)` is false.
 * @guards D7: edge targets are subject to the row filter on the Session's synchronous reads, and a hidden target cannot be detected through an index shift or through `has`.
 */
void test("target and targets skip a target the row filter hides", async () => {
  const { registry, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const first = session.create();
    const second = session.create();
    source.add(Link, first).add(Link, second);
    await session.flush();
    return { source: source.id, first: first.id, second: second.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.first);
    const session = createSession(tx);
    const source = await session.load(ids.source);

    assert.deepEqual(source.targets(Link), [ids.second]);
    assert.equal(source.target(Link), ids.second);
    assert.equal(source.target(Link, 1), undefined);
    assert.equal(source.has(Link, ids.first), false);
    assert.equal(source.has(Link, ids.second), true);
  });
});

/**
 * @intent Installing a row filter after an entity is loaded fails closed on the undecided source (not_found), an undecided target staged onto a decided source throws until decided, and a lock re-decides both and hides the forbidden target.
 * @guards "No verdict is never readable" (D1/D7): both subject and target reads fail closed, so installing a filter late or staging an unverified target cannot leak a hidden id.
 */
void test("a target with no row-filter verdict is refused until the entity is re-read", async () => {
  const { registry, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const hidden = session.create();
    source.add(Link, hidden);
    await session.flush();
    return { source: source.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = await session.load(ids.source);
    assert.deepEqual(source.targets(Link), [ids.hidden]);

    restrictRows(tx, (id) => id !== ids.hidden);
    assert.throws(
      () => source.targets(Link),
      (err) => err instanceof AccessError && err.code === "not_found",
    );

    await session.lockEntities([source]);
    assert.deepEqual(source.targets(Link), []);

    // Source is now decided readable; staging an unverified target throws until decided.
    const freshHidden = await ecs.transaction(tenant, async (inner) => {
      const e = await inner.entity();
      return e.id;
    });
    source.add(Link, freshHidden);
    assert.throws(
      () => source.targets(Link),
      /row-filter verdict .* was not decided/,
    );
  });
});

/**
 * @intent Loading an entity again decides the row-filter verdicts of both the entity and its edge targets even though the entity is already hydrated, so a filter installed after the first load fails closed before reload and hides the target on the next load without a lock.
 * @guards D7 fail-closed: an undecided entity cannot be read after a late filter install, and a plain reload re-decides it and its targets.
 */
void test("loading an entity again decides the verdicts of its edge targets", async () => {
  const { registry, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const hidden = session.create();
    source.add(Link, hidden);
    await session.flush();
    return { source: source.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = await session.load(ids.source);
    restrictRows(tx, (id) => id !== ids.hidden);
    assert.throws(
      () => source.targets(Link),
      (err) => err instanceof AccessError && err.code === "not_found",
    );

    assert.equal(await session.load(ids.source), source, "same handle");
    assert.deepEqual(source.targets(Link), []);
    assert.equal(source.has(Link), false);
  });
});

/**
 * @intent `target(rel, index)` returns the nth target in the order `targets` lists them, sees a target staged in the same command, answers `undefined` past the end, and rejects a negative or fractional index.
 * @guards The `target` read production lines use (`entity.target(childOf)`) is read-your-writes and index-checked.
 */
void test("target returns the indexed target, including a staged one", async () => {
  const { registry, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const a = session.create();
    const b = session.create();
    source.add(Link, a);
    assert.equal(source.target(Link), a.id);
    assert.equal(source.target(Link, 1), undefined);

    source.add(Link, b);
    assert.equal(source.target(Link, 1), b.id);
    assert.equal(source.target(registry.childOf), undefined);
    assert.throws(() => source.target(Link, -1), ValidationError);
    assert.throws(() => source.target(Link, 0.5), ValidationError);
  });
});

/* ---------------------------------------------------------------- children */

/**
 * @intent `children()` leaves out a child the row filter hides.
 * @guards D7: a child list is a read of other entities, so a hidden child is indistinguishable from a missing one.
 */
void test("children omits a child the row filter hides", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const parent = session.create();
    const open = session.create({ parent });
    const hidden = session.create({ parent });
    await session.flush();
    return { parent: parent.id, open: open.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const parent = await createReadSession(tx).load(ids.parent);

    assert.deepEqual(await parent.children(), [ids.open]);
  });
});

/**
 * @intent `children()` sees a child the Session staged, no longer lists one it destructed or moved away, and rejects a destructed parent, all without a manual flush.
 * @guards D3 prefix flush for `children()` (storage holds none of the staged ops).
 */
void test("children sees staged creates, destructs and reparenting without a manual flush", async () => {
  const { registry } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const parent = session.create();
    const other = session.create();
    const kept = session.create({ parent });
    const doomed = session.create({ parent });
    const moved = session.create({ parent });

    assert.deepEqual(
      [...(await parent.children())].sort(),
      [kept.id, doomed.id, moved.id].sort(),
    );

    doomed.destruct();
    moved.add(registry.childOf, other);
    assert.deepEqual(await parent.children(), [kept.id]);
    assert.deepEqual(await other.children(), [moved.id]);

    parent.destruct();
    await assert.rejects(parent.children(), AccessError);
  });
});

/* -------------------------------------------------------------------- type */

/**
 * @intent `type()` leaves out a pair whose target the row filter hides.
 * @guards D7: a type lists pair targets, so a hidden target must not appear in it.
 */
void test("type omits a pair whose target the row filter hides", async () => {
  const { registry, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const open = session.create();
    const hidden = session.create();
    source.add(Link, open).add(Link, hidden);
    await session.flush();
    return { source: source.id, open: open.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const source = await createSession(tx).load(ids.source);
    const pairs = (await source.type()).flatMap((entry) =>
      typeof entry === "object" && entry.kind === "pair" ? [entry] : [],
    );

    assert.deepEqual(
      pairs.map((entry) =>
        typeof entry.target === "string" ? entry.target : "other",
      ),
      [ids.open],
    );
  });
});

/**
 * @intent `type()` lists the definitions an entity carries, its identifier name and its pairs in registry order, and sees tags, components and a name the Session staged in the same command.
 * @guards `Entity.type()` moved to a shared enumeration; the Session reads it after applying its staged ops (D3), so a staged tag is part of the type.
 */
void test("type lists definitions, the name and pairs, including staged ones", async () => {
  const { registry, A, Count, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const target = session.create();
    const entity = session.create({ name: "typed" }).add(A).set(Count, 1);
    entity.add(Link, target);

    const type = await entity.type();
    assert.ok(type.includes(A));
    assert.ok(type.includes(Count));
    assert.ok(type.includes(IdentifierName));
    assert.equal(
      type.filter((entry) => typeof entry === "object" && entry.kind === "pair")
        .length,
      1,
    );
  });
});

/* -------------------------------------------------------------------- owns */

/**
 * @intent `owns` is true only for what the entity itself carries, while `has` also answers true for a tag or component inherited through IsA; a relationship and a pair component answer the same for both.
 * @guards `owns` is direct membership (write-paths §1.2): it must not see through IsA the way `has` does.
 */
void test("owns ignores IsA inheritance that has honours", async () => {
  const { registry, Base, Score, Link } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const base = session.create().add(Base).set(Score, 5);
    const target = session.create();
    const child = session.create().add(registry.isA, base).add(Link, target);

    assert.equal(child.has(Base), true);
    assert.equal(child.owns(Base), false);
    assert.equal(child.has(Score), true);
    assert.equal(child.owns(Score), false);
    assert.equal(base.owns(Base), true);
    assert.equal(base.owns(Score), true);
    assert.equal(child.owns(Link), true);
    assert.equal(child.owns(Link, target), true);
    assert.equal(child.owns(Link, base), false);
  });
});

/* --------------------------------------------------------- pair components */

/**
 * @intent A pair value the row filter hides because its target is hidden reads as absent through `fetch(component, target)` and `pairs(component)`, and a pair to a readable target stays visible.
 * @guards D7: a pair component value is data of the source, but its existence discloses the target, so a hidden target hides the pair.
 */
void test("pair reads hide a pair whose target the row filter hides", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const open = session.create();
    const hidden = session.create();
    source.set(Rating, open, 1).set(Rating, hidden, 2);
    await session.flush();
    return { source: source.id, open: open.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const source = await createSession(tx).load(ids.source);

    assert.equal(await source.fetch(Rating, ids.hidden), undefined);
    assert.equal(await source.fetch(Rating, ids.open), 1);
    assert.deepEqual(await source.pairs(Rating), [
      { target: ids.open, value: 1 },
    ]);
    assert.equal(source.get(Rating, ids.hidden), undefined);
    assert.equal(source.has(Rating, ids.hidden), false);
  });
});

/**
 * @intent A pair component is set, read back synchronously from the staged value, flushed, fetched from storage, overwritten, enumerated and removed, with `has` agreeing at each step and the written value coming back detached.
 * @guards Pair components (D2 setPair/removePair) have a full Session life cycle: stage, read-your-writes, persist, replace and remove.
 */
void test("pair components can be set, read, replaced and removed", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const target = session.create();
    source.set(Rating, target, 3);

    assert.equal(source.get(Rating, target), 3, "a staged pair reads at once");
    assert.equal(source.has(Rating, target), true);
    await session.flush();
    return { source: source.id, target: target.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = await session.load(ids.source);

    assert.throws(
      () => source.get(Rating, ids.target),
      /was not hydrated/,
      "an unread pair is an error, never a guess",
    );
    assert.equal(await source.fetch(Rating, ids.target), 3);
    assert.equal(source.get(Rating, ids.target), 3);

    source.set(Rating, ids.target, 4);
    assert.equal(source.get(Rating, ids.target), 4);
    assert.deepEqual(await source.pairs(Rating), [
      { target: ids.target, value: 4 },
    ]);

    source.remove(Rating, ids.target);
    assert.equal(source.get(Rating, ids.target), undefined);
    assert.equal(source.has(Rating, ids.target), false);
    assert.deepEqual(await source.pairs(Rating), []);
    assert.equal(await source.fetch(Rating, ids.target), undefined);
  });
});

/**
 * @intent Setting the same pair twice in one flush is one OnAdd then two OnSet, a set followed by a remove ends absent with the removal observed, and history records each write with the before value it replaced.
 * @guards Pair rows have no batch field and are written once after the batch: the flush keeps one value per pair across the ops (set+set must not double OnAdd, set+remove must not no-op).
 */
void test("repeated pair writes in one flush fire one OnAdd and keep an ordered history", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const events: string[] = [];
  const ecs = createEcs({
    registry,
    storage: new Double(),
    guards: [],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1000 },
  });
  ecs
    .observer("pair-recorder")
    .event(OnAdd, OnSet, OnRemove)
    .each((observation) => {
      events.push(labelOf(observation));
    });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const target = session.create();
    await session.flush();
    events.length = 0;

    source.set(Rating, target, 1).set(Rating, target, 2);
    source.remove(Rating, target);
    source.set(Rating, target, 5);
    await session.flush();
    return { source: source.id, target: target.id };
  });

  assert.deepEqual(events, [
    "OnAdd:Rating",
    "OnSet:Rating",
    "OnSet:Rating",
    "OnRemove:Rating",
    "OnAdd:Rating",
    "OnSet:Rating",
  ]);

  await ecs.transaction(tenant, async (tx) => {
    const pairOps = (await tx.history(ids.source))
      .slice()
      .reverse()
      .flatMap((entry) => entry.ops)
      .filter((op) => op.op === "setPair" || op.op === "removePair");

    assert.deepEqual(pairOps, [
      { op: "setPair", name: "Rating", target: ids.target, after: 1 },
      {
        op: "setPair",
        name: "Rating",
        target: ids.target,
        before: 1,
        after: 2,
      },
      { op: "removePair", name: "Rating", target: ids.target, before: 2 },
      { op: "setPair", name: "Rating", target: ids.target, after: 5 },
    ]);
    const source = await createSession(tx).load(ids.source);
    assert.equal(await source.fetch(Rating, ids.target), 5);
  });
});

/**
 * @intent A guard sees a pair write as a `setComponent` mutation carrying the target, and a `removePair` mutation on removal; a guard that denies the write stops it.
 * @guards Pair writes pass the same guard as every other mutation (D2): guards cannot be bypassed by writing a component as a pair.
 */
void test("pair writes are guarded as setComponent with a target and removePair", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const seen: string[] = [];
  let deny = false;

  const guard: Guard = (_context, mutation) => {
    if (mutation.type === "setComponent" && mutation.target) {
      seen.push(`set:${mutation.value}`);

      if (deny) {
        throw new AccessError("forbidden", "pair denied");
      }
    }

    if (mutation.type === "removePair") {
      seen.push("removePair");
    }
  };

  const ecs = createEcs({ registry, storage: new Double(), guards: [guard] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const target = session.create();
    source.set(Rating, target, 8);
    await session.flush();
    source.remove(Rating, target);
    await session.flush();
    return { source: source.id, target: target.id };
  });
  assert.deepEqual(seen, ["set:8", "removePair"]);

  deny = true;
  await assert.rejects(
    ecs.transaction(tenant, async (tx) => {
      const session = createSession(tx);
      (await session.load(ids.source)).set(Rating, ids.target, 9);
      await session.flush();
    }),
    (error: unknown) =>
      error instanceof AccessError && error.code === "forbidden",
  );
});

/**
 * @intent After `lockEntities`, a pair value fetched earlier is no longer assumed current: reading it synchronously asks for a fetch again, and the fetch returns what storage now holds.
 * @guards A lock drops what was read before the wait (D1 `invalidateReads`); pair facts live outside the store, so the Session must drop them itself or hand out a stale value.
 */
void test("a lock makes a fetched pair value read as not hydrated until it is fetched again", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const target = session.create();
    source.set(Rating, target, 3);
    await session.flush();
    return { source: source.id, target: target.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = await session.load(ids.source);
    assert.equal(await source.fetch(Rating, ids.target), 3);

    await session.lockEntities([source]);
    assert.throws(() => source.get(Rating, ids.target), /was not hydrated/);
    assert.equal(await source.fetch(Rating, ids.target), 3);
  });
});

/**
 * @intent Pair facts live in the attempt's single `TxStateStore`: a flushed pair written by one Session or through the Transaction API is immediately readable by another Session on the same attempt, an entity created this attempt knows its pairs across a lock, and a pre-existing entity's unread pair still throws "not hydrated" until fetched.
 * @guards Unified `TxStateStore` (D1): no parallel per-session pair cache can diverge from Transaction writes or another Session on the same attempt.
 */
void test("pair state is unified in TxStateStore across sessions and Transaction writes", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();

  const persisted = await ecs.transaction(tenant, async (tx) => {
    const s = await tx.entity();
    const t = await tx.entity();
    await s.set(Rating, t, 9);
    return { source: s.id, target: t.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const writer = createSession(tx);
    const source = writer.create();
    const target = writer.create();
    assert.equal(source.get(Rating, target), undefined, "staged: no pairs");
    source.set(Rating, target, 3);
    await writer.flush();

    const seen = await createReadSession(tx).load(source.id);
    assert.equal(seen.has(Rating, target.id), true);
    assert.equal(seen.get(Rating, target.id), 3);

    await writer.lockEntities([source]);
    assert.equal(source.get(Rating, target.id), 3);
    source.remove(Rating, target.id);
    await writer.flush();
    assert.equal(await source.fetch(Rating, target.id), undefined);
  });

  await ecs.transaction(tenant, async (tx) => {
    const source = await tx.entity();
    const target = await tx.entity();
    await source.set(Rating, target, 5);

    const session = createSession(tx);
    const loaded = await session.load(source.id);
    assert.equal(loaded.get(Rating, target.id), 5);
    loaded.remove(Rating, target.id);
    await session.flush();
    assert.equal(await source.get(Rating, target), undefined);
  });

  await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const loaded = await session.load(persisted.source);
    assert.throws(
      () => loaded.get(Rating, persisted.target),
      /was not hydrated/,
    );
    assert.equal(await loaded.fetch(Rating, persisted.target), 9);
  });
});

/**
 * @intent A pair fetch for a hidden target and a fetch for a pair that does not exist leave the Session in the same state: a later synchronous `get` answers `undefined` for both instead of throwing for one.
 * @guards D7: a hidden entity is indistinguishable from a missing one, including in whether a read errors.
 */
void test("a fetched hidden pair and a fetched missing pair read the same", async () => {
  const { registry, Rating } = surfaceVocabulary();
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const source = session.create();
    const hidden = session.create();
    const missing = session.create();
    source.set(Rating, hidden, 2);
    await session.flush();
    return { source: source.id, hidden: hidden.id, missing: missing.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const source = await createSession(tx).load(ids.source);

    assert.equal(await source.fetch(Rating, ids.hidden), undefined);
    assert.equal(await source.fetch(Rating, ids.missing), undefined);
    assert.equal(source.get(Rating, ids.hidden), undefined);
    assert.equal(source.get(Rating, ids.missing), undefined);
  });
});

/* -------------------------------------------------------------------- emit */

/**
 * @intent A guard that denies `emit` stops the event before any observer sees it, and an emit of a built-in mutation event is a ValidationError at stage time.
 * @guards Custom events are guarded like every effect (D2), and the built-in events stay reserved for real mutations.
 */
void test("emit is guarded and refuses built-in events", async () => {
  const { registry } = surfaceVocabulary();
  const received: string[] = [];

  const guard: Guard = (_context, mutation) => {
    if (mutation.type === "emit" && mutation.payload === "blocked") {
      throw new AccessError("forbidden", "emit denied");
    }
  };

  const ecs = createEcs({ registry, storage: new Double(), guards: [guard] });
  ecs
    .observer("custom")
    .event("ping")
    .each((observation) => {
      received.push(labelOf(observation));
    });

  await assert.rejects(
    ecs.transaction(context(), async (tx) => {
      const session = createSession(tx);
      session.create().emit("ping", "blocked");
      await session.flush();
    }),
    (error: unknown) =>
      error instanceof AccessError && error.code === "forbidden",
  );
  assert.deepEqual(received, []);

  await ecs.transaction(context(), async (tx) => {
    const entity = createSession(tx).create();
    assert.throws(() => entity.emit(OnAdd), ValidationError);
    assert.throws(() => entity.emit(OnSet), ValidationError);
    assert.throws(() => entity.emit(OnRemove), ValidationError);
    assert.throws(() => entity.emit(" "), ValidationError);
  });
});

/**
 * @intent A custom event is delivered in staged order with the mutations around it, carries a detached payload, and reaches the observer once per emit.
 * @guards `emit` is an op of the log (D2 "effects are ordered with mutations"): it neither jumps ahead of earlier writes nor is lost when the flush batches them.
 */
void test("emit is ordered with the mutations staged around it", async () => {
  const { registry, A, B } = surfaceVocabulary();
  const events: string[] = [];
  const payloads: unknown[] = [];
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  ecs
    .observer("ordered")
    .event(OnAdd, "ping")
    .each((observation) => {
      events.push(labelOf(observation));

      if (observation.event === "ping") {
        payloads.push(observation.payload);
      }
    });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const payload = { n: 1 };
    const entity = session.create();
    events.length = 0;
    entity.add(A).emit("ping", payload).add(B).emit("ping", { n: 2 });
    payload.n = 99;
    await session.flush();
  });

  assert.deepEqual(events, ["OnAdd:A", "ping", "OnAdd:B", "ping"]);
  assert.deepEqual(payloads, [{ n: 1 }, { n: 2 }]);
});

/* ------------------------------------------------------ systems / pipelines */

/**
 * @intent A system's rows exclude an entity the row filter hides, and a system restricted to subjects runs only for readable ones.
 * @guards D7 holds inside systems: they read through the filtered query path, so a system cannot be used to read or rewrite hidden entities.
 */
void test("a system never sees a row the row filter hides", async () => {
  const { registry, Count } = surfaceVocabulary();
  const schedule = createSessionSchedule(registry);
  const seen: string[] = [];
  const probe = schedule.system("probe", {
    query: [Count],
    run: (_session, rows) => {
      seen.push(...rows.map((row) => row.entity.id));
    },
  });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const open = session.create().set(Count, 1);
    const hidden = session.create().set(Count, 2);
    await session.flush();
    return { open: open.id, hidden: hidden.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    restrictRows(tx, (id) => id !== ids.hidden);
    const session = createSession(tx);

    assert.equal(await probe.run(session), true);
    assert.deepEqual(seen, [ids.open]);
    seen.length = 0;
    assert.equal(
      await probe.run(session, { subjects: [ids.hidden] }),
      false,
      "a hidden subject matches no row, so the system does not run",
    );
    assert.deepEqual(seen, []);
  });
});

/**
 * @intent A system receives its matched rows with Session handles, stages writes that are flushed when it returns, and the next system's query sees them without a manual flush.
 * @guards D4: a system's writes flush at the system boundary and reads inside the staging scope see the scope's own staged writes (the Transaction schedule's deferral, expressed as staging).
 */
void test("system writes flush at the system boundary and the next system sees them", async () => {
  const { registry, Count, Rating } = surfaceVocabulary();
  const schedule = createSessionSchedule(registry);
  const totals: number[] = [];
  const lift = schedule.system("lift", {
    query: [Count],
    run: (_session, rows) => {
      for (const row of rows) {
        row.entity.set(Rating, (row.get(Count) ?? 0) * 10);
        assert.equal(row.entity.get(Rating), (row.get(Count) ?? 0) * 10);
      }
    },
  });
  const collect = schedule.system("collect", {
    query: [Rating],
    run: (_session, rows) => {
      totals.push(...rows.map((row) => row.get(Rating) ?? -1).sort());
    },
  });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    session.create().set(Count, 1);
    session.create().set(Count, 2);

    assert.equal(await lift.run(session), true);
    assert.equal(await collect.run(session), true);
  });

  assert.deepEqual(totals, [10, 20]);
});

/**
 * @intent `subjects` restricts a system to those entities, a system with a non-empty query and no rows does not run, a task system with no terms runs once with no rows, and optional terms are bound when present.
 * @guards Systems keep the Transaction schedule's run semantics (subject pinning, skip-on-empty, task systems, optional terms) that downstream module schedules depend on.
 */
void test("systems honour subjects, skip empty matches, run task systems and bind optional terms", async () => {
  const { registry, Count, Rating } = surfaceVocabulary();
  const schedule = createSessionSchedule(registry);
  const calls: string[] = [];
  const optional: (number | undefined)[] = [];
  const targeted = schedule.system("targeted", {
    query: [Count],
    optional: [Rating],
    run: (_session, rows) => {
      calls.push(`targeted:${rows.length}`);
      optional.push(...rows.map((row) => row.get(Rating)));
    },
  });
  const nothing = schedule.system("nothing", {
    query: [Rating, Count],
    run: () => {
      calls.push("nothing");
    },
  });
  const task = schedule.system("task", {
    query: [],
    run: (_session, rows) => {
      calls.push(`task:${rows.length}`);
    },
  });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    const rated = session.create().set(Count, 1).set(Rating, 0.5);
    const plain = session.create().set(Count, 2);
    await session.flush();

    assert.equal(await targeted.run(session, { subjects: [plain] }), true);
    assert.deepEqual(optional, [undefined]);
    assert.equal(await targeted.run(session, { subjects: [rated.id] }), true);
    assert.deepEqual(optional, [undefined, 0.5]);
    assert.equal(await targeted.run(session), true);
    assert.equal(await nothing.run(session, { subjects: [plain] }), false);
    assert.equal(await task.run(session), true);
  });

  assert.deepEqual(calls, ["targeted:1", "targeted:1", "targeted:2", "task:0"]);
});

/**
 * @intent A pipeline runs the systems its tags select in prerequisite order whatever order they were declared in, flushes between them, rejects a cycle when the edge is added, and refuses foreign systems and a system that starts itself.
 * @guards Pipelines over Session keep the Transaction pipeline contract (tag selection, `after` ordering, cycle and recursion errors).
 */
void test("pipelines order systems by prerequisite, flush between them and reject cycles and recursion", async () => {
  const { registry, Stage, Count, Rating } = surfaceVocabulary();
  const schedule = createSessionSchedule(registry);
  const order: string[] = [];
  const last = schedule.system("last", {
    query: [Rating],
    tags: [Stage],
    run: (_session, rows) => {
      order.push(`last:${rows.map((row) => row.get(Rating)).join(",")}`);
    },
  });
  const first = schedule.system("first", {
    query: [Count],
    tags: [Stage],
    run: (_session, rows) => {
      order.push("first");

      for (const row of rows) {
        row.entity.set(Rating, 4);
      }
    },
  });
  const unselected = schedule.system("unselected", {
    query: [],
    run: () => {
      order.push("unselected");
    },
  });
  const pipeline = schedule.pipeline("stages").select(Stage).after(last, first);
  const other = schedule.system("other", { query: [], run: () => undefined });
  assert.throws(
    () => pipeline.after(first, last),
    /cyclic pipeline dependency/,
  );
  assert.throws(
    () => pipeline.after(first, first),
    /cyclic pipeline dependency/,
  );
  assert.throws(
    () => createSessionSchedule(registry).pipeline("p").after(other, first),
    /foreign pipeline system/,
  );
  assert.throws(
    () => schedule.system("first", { query: [], run: () => undefined }),
    /duplicate schedule name/,
  );

  const loop = schedule.system("loop", {
    query: [],
    run: (session) => loop.run(session).then(() => undefined),
  });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx);
    session.create().set(Count, 1);
    await schedule.runPipeline(pipeline, session);
    await assert.rejects(loop.run(session), /recursive schedule execution/);
  });

  assert.deepEqual(order, ["first", "last:4"]);
  assert.equal(order.includes("unselected"), false);
  assert.ok(unselected);
});

/* --------------------------------------------------------------- observers */

/**
 * @intent A session observer receives the changed entity as a hydrated SessionEntity of the staging Session, plus that Session; the writes it stages are processed immediately after the op that raised the event (before the next staged op) and observed in turn, and a term filters which entities it sees.
 * @guards D3b handle model and order: observers get Session handles, not Transaction entities, their writes go through the same Session pipeline (guards, history, further observers), and they land right after the triggering op, not after the batch.
 */
void test("a session observer gets a Session handle and its staged writes are processed right after the triggering op", async () => {
  const { registry, A, B, Count } = surfaceVocabulary();
  const observers = createSessionObservers(registry);
  const log: string[] = [];
  const seen: string[] = [];

  const guard: Guard = (_context, mutation) => {
    seen.push(
      mutation.type === "addTag"
        ? `addTag:${mutation.tag.name}`
        : mutation.type === "setComponent"
          ? `set:${mutation.component.name}`
          : mutation.type,
    );
  };

  observers
    .observer("tagger", [A])
    .event(OnAdd)
    .each(({ entity, session, event }) => {
      assert.equal(event, OnAdd);
      assert.equal(entity.has(A), true, "reads the state at the event");
      log.push(`tagger:${entity.id}`);
      assert.equal(typeof session.flush, "function");
      entity.add(B);
    });

  observers
    .observer("counter", [B])
    .event(OnAdd)
    .each(({ entity }) => {
      log.push("counter");
      entity.set(Count, 7);
    });
  const ecs = createEcs({ registry, storage: new Double(), guards: [guard] });
  const tenant = context();

  const ids = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx, { observers: observers.dispatch });
    const tagged = session.create().add(A);
    const untouched = session.create();
    await session.flush();
    assert.equal(tagged.has(B), true);
    assert.equal(tagged.get(Count), 7);
    assert.equal(untouched.has(B), false);
    return tagged.id;
  });

  assert.deepEqual(log, [`tagger:${ids}`, "counter"]);
  assert.deepEqual(
    seen,
    ["create", "addTag:A", "addTag:B", "set:Count", "create"],
    "the observers' writes are processed before the create staged after the tag",
  );
  await ecs.transaction(tenant, async (tx) => {
    const entity = await createSession(tx).load(ids);
    assert.equal(entity.has(B), true);
    assert.equal(entity.get(Count), 7);
  });
});

/**
 * @intent A session observer is told of a removal before it is applied: it still reads the tag or component, the payload is the pre-removal value and a term on the removed definition still matches; a destruct announces each entity of the subtree, parent first, while it still exists; afterwards the removals and the destruct are applied.
 * @guards D3b/D6 "OnRemove: delivered before the op is applied, against the pre-removal store state", "single-subject term matching is evaluated in memory": the same order for session observers as for transaction observers.
 */
void test("a session observer is told of a removal before it is applied", async () => {
  const { registry, A, Count } = surfaceVocabulary();
  const observers = createSessionObservers(registry);
  const seen: string[] = [];

  observers
    .observer("tag", [A])
    .event(OnRemove)
    .each(({ entity }) => {
      seen.push(`tag:${entity.has(A)}`);
    });

  observers
    .observer("count", [Count])
    .event(OnRemove)
    .each(({ entity, payload }) => {
      seen.push(`count:${entity.get(Count)}:${String(payload)}`);
    });

  observers
    .observer("gone")
    .event(OnRemove)
    .each(({ entity, id }) => {
      if (!id) {
        seen.push(`gone:${entity.id}:${entity.has(A)}`);
      }
    });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });

  await ecs.transaction(context(), async (tx) => {
    const session = createSession(tx, { observers: observers.dispatch });
    const entity = session.create().add(A).set(Count, 5);
    const parent = session.create().add(A);
    const child = session.create({ parent: parent.id }).add(A);
    await session.flush();
    seen.length = 0;

    entity.remove(A).remove(Count);
    await session.flush();
    assert.deepEqual(seen, ["tag:true", "count:5:5"]);
    assert.equal(entity.has(A), false, "the removals are applied afterwards");
    assert.equal(entity.get(Count), undefined);

    seen.length = 0;
    parent.destruct();
    await session.flush();
    // A term observer sees the destruct as the removal of what it matches, like a transaction one.
    assert.deepEqual(seen, [
      "tag:true",
      `gone:${parent.id}:true`,
      "tag:true",
      `gone:${child.id}:true`,
    ]);
    assert.equal(await session.entityExists(parent.id), false);
    assert.equal(await session.entityExists(child.id), false);
  });
});

/**
 * @intent A pair an observer writes while handling an event is what the ops staged after the trigger see: the next write to that pair replaces the observer's value (history records it as the value replaced), not the value the flush had cached before the observer ran.
 * @guards D3b "writes an observer stages are processed next, so later ops see them" for pair facts the core caches per flush: a flush point that ran an observer must not leave the core with a stale first-touch value.
 */
void test("a pair an observer writes is the value the next write to it replaces", async () => {
  const { registry, Count, Rating } = surfaceVocabulary();
  const observers = createSessionObservers(registry);

  observers
    .observer("rate", [Count])
    .event(OnSet)
    .each(({ entity }) => {
      entity.set(Rating, entity.id, 9);
    });
  const ecs = createEcs({
    registry,
    storage: new Double(),
    guards: [],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1000 },
  });
  const tenant = context();

  const id = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx, { observers: observers.dispatch });
    const entity = session.create();
    await session.flush();
    entity.set(Rating, entity.id, 1);
    entity.set(Count, 1);
    entity.set(Rating, entity.id, 2);
    await session.flush();
    return entity.id;
  });

  await ecs.transaction(tenant, async (tx) => {
    const ops = (await tx.history(id))
      .slice()
      .reverse()
      .flatMap((entry) => entry.ops)
      .filter((op) => op.op === "setPair");

    assert.deepEqual(
      ops.map((op) => [op.before, op.after]),
      [
        [undefined, 1],
        [1, 9],
        [9, 2],
      ],
    );
  });
});

/**
 * @intent A pair an observer writes while handling a removal is what the ops staged after the trigger see: the next write to that pair replaces the observer's value (history records it as the value replaced), not the value the flush had cached before the observer ran, and the removal itself is still applied afterwards.
 * @guards D3b for OnRemove, which is delivered before the removal is applied rather than at a flush point: the core must still drop the pair values it cached for the flush once an observer may have written them.
 */
void test("a pair an OnRemove observer writes is the value the next write to it replaces", async () => {
  const { registry, Count, Rating } = surfaceVocabulary();
  const observers = createSessionObservers(registry);

  observers
    .observer("rate", [Count])
    .event(OnRemove)
    .each(({ entity }) => {
      entity.set(Rating, entity.id, 9);
    });
  const ecs = createEcs({
    registry,
    storage: new Double(),
    guards: [],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1000 },
  });
  const tenant = context();

  const id = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx, { observers: observers.dispatch });
    const entity = session.create().set(Count, 1);
    await session.flush();
    entity.set(Rating, entity.id, 1);
    entity.remove(Count);
    entity.set(Rating, entity.id, 2);
    await session.flush();
    assert.equal(entity.get(Count), undefined, "the removal was applied");
    return entity.id;
  });

  await ecs.transaction(tenant, async (tx) => {
    const ops = (await tx.history(id))
      .slice()
      .reverse()
      .flatMap((entry) => entry.ops)
      .filter((op) => op.op === "setPair");

    assert.deepEqual(
      ops.map((op) => [op.before, op.after]),
      [
        [undefined, 1],
        [1, 9],
        [9, 2],
      ],
    );
  });
});

/**
 * @intent A component value handed to `set` is copied when it is staged: changing the caller's object afterwards changes neither what the Session reads back at once nor what the flush stores.
 * @guards Staging copies at the call (ecs-core.md D4): a staged write must not be alterable through a retained reference before the flush.
 */
void test("a staged component value is detached from the caller's object", async () => {
  const { registry } = surfaceVocabulary();
  const Amount = registry.component(
    "Amount",
    z.object({ quantity: z.number() }),
    { description: "quantity", secondUse: "stock" },
  );
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = context();
  const id = await ecs.transaction(tenant, async (tx) => {
    const session = createSession(tx);
    const entity = session.create();
    const value = { quantity: 7 };
    entity.set(Amount, value);
    value.quantity = 11;

    assert.deepEqual(entity.get(Amount), { quantity: 7 });
    await session.flush();
    return entity.id;
  });

  await ecs.transaction(tenant, async (tx) => {
    const entity = await createSession(tx).load(id, { include: [Amount] });

    assert.deepEqual(entity.get(Amount), { quantity: 7 });
  });
});
