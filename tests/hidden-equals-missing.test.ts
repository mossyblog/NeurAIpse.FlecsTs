import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { Registry, Wildcard } from "../src";
import { createEcs } from "../src/ecs/runtime";
import type { EntityId, VerifiedTenantContext } from "../src/contracts/context";
import { createSession } from "../src/ecs/session";
import type { Session } from "../src/ecs/session";
import { unwrapCapability } from "../src/ecs/transaction-capability";
import { internalReadsOf } from "../src/ecs/transaction-internals";
import type {
  CommandTransaction,
  Entity,
  Transaction,
} from "../src/ecs/transaction";
import { Double } from "./ecs-tx-double";

const meta = { description: "test value", secondUse: "another test value" };
const context = () =>
  ({ tenantId: randomUUID(), actorId: randomUUID() }) as VerifiedTenantContext;
const eid = (id: string) => id as EntityId;

/** Registry with an inheritable score, a note, a tag and a relationship. */
function fixture(storage: Double = new Double()) {
  const registry = new Registry();
  const Score = registry.component("Score", z.number(), meta);
  registry.setInheritance(Score, "inherit");
  const Note = registry.component("Note", z.string(), meta);
  const Rate = registry.component("Rate", z.number(), meta);
  const Marker = registry.tag("Marker");
  const Owns = registry.relationship("Owns");
  const ecs = createEcs({ registry, storage, guards: [] });
  return { registry, Score, Note, Rate, Marker, Owns, ecs };
}

function raw(tx: object): Transaction {
  const unwrapped = unwrapCapability(tx);

  if (!unwrapped) {
    throw new Error("expected an unwrapped transaction");
  }

  return unwrapped;
}

/** A copy of the in-memory adapter that records every storage call a transaction makes. */
function tracing(double: Double) {
  const calls: { method: string; args: unknown[] }[] = [];
  const spy = Object.create(double) as Double;
  spy.transaction = (ctx, work) =>
    double.transaction(ctx, (storage) =>
      work(
        new Proxy(storage, {
          get(target, key, receiver) {
            const member = Reflect.get(target, key, receiver) as unknown;

            if (typeof member !== "function") {
              return member;
            }

            return (...args: unknown[]) => {
              calls.push({ method: String(key), args });
              return (member as (...rest: unknown[]) => unknown).apply(
                target,
                args,
              );
            };
          },
        }),
      ),
    );
  return { spy, calls };
}

/** What a caller can observe of one probe: its value, or the class, code and message it threw. */
type Outcome =
  | Readonly<{ value: unknown }>
  | Readonly<{
      error: Readonly<{ name: string; code?: string; message: string }>;
    }>;

async function outcomeOf(run: () => Promise<unknown>): Promise<Outcome> {
  try {
    return { value: await run() };
  } catch (error) {
    const failure = error as Error & { code?: string };
    return {
      error: {
        name: failure.name,
        ...(failure.code !== undefined ? { code: failure.code } : {}),
        message: failure.message,
      },
    };
  }
}

const notFound = {
  error: {
    name: "AccessError",
    code: "not_found",
    message: "entity not found",
  },
};

/**
 * A committed entity that holds data of every kind, and a random id nothing stores. Every probe
 * gets its own transaction, because an API that throws poisons the attempt it ran in.
 */
async function world() {
  const { ecs, Note, Score, Marker, registry, Owns } = fixture();
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const base = await tx.entity();
    const secret = await tx.entity("secret-ledger");
    await base.set(Score, 7);
    await secret.set(Note, "classified");
    await secret.add(Marker);
    await secret.add(registry.isA, base);
    await secret.add(Owns, base);
    return { secret: secret.id, base: base.id };
  });
  const missing = randomUUID();
  /**
   * Run one probe in its own transaction under a row filter that hides `ids.secret`. The handle
   * is issued before the filter exists, the way a handle handed out earlier outlives a filter.
   */
  const observe = (
    subject: string,
    probe: (tx: Transaction, handle: Entity) => Promise<unknown>,
  ) =>
    outcomeOf(() =>
      ecs.transaction(tenant, async (tx) => {
        const inner = raw(tx);
        const handle = inner.handle(eid(subject));
        inner.restrictRows(async (id) => id !== ids.secret);
        return probe(inner, handle);
      }),
    );

  return { ids, missing, observe, ecs, tenant, Note, Owns };
}

/**
 * @intent entityById, entityExists and lookup answer for an entity the row filter hides exactly as they answer for a random id nothing stores: the same value, or the same error class, code and message.
 * @guards D7: an entity the actor cannot read is indistinguishable from a missing one; resolving or probing by identity or by name must not reveal that a hidden row exists.
 */
void test("entityById, entityExists and lookup treat a hidden entity as missing", async () => {
  const { ids, missing, observe } = await world();
  const probes = {
    entityById: (tx: Transaction, subject: string) =>
      tx.entityById(eid(subject)),
    entityExists: (tx: Transaction, subject: string) =>
      tx.entityExists(eid(subject)),
  };

  for (const [label, probe] of Object.entries(probes)) {
    const hidden = await observe(ids.secret, (tx) => probe(tx, ids.secret));
    const absent = await observe(missing, (tx) => probe(tx, missing));
    assert.deepEqual(hidden, absent, `${label}: hidden answers like missing`);
  }

  assert.deepEqual(
    await observe(missing, (tx) => tx.entityById(eid(missing))),
    notFound,
    "control: a missing id throws not_found",
  );
  assert.deepEqual(
    await observe(missing, (tx) => tx.entityExists(eid(missing))),
    { value: false },
    "control: a missing id does not exist",
  );
  assert.deepEqual(
    await observe(ids.secret, (tx) => tx.lookup("secret-ledger")),
    await observe(missing, (tx) => tx.lookup("no-such-ledger")),
    "lookup by the hidden entity's name answers like a name nothing holds",
  );
});

/**
 * @intent getName, getPath, isArchived and type on a handle whose entity the filter now hides throw not_found like a handle to a missing entity, and isAlive answers false like it does for one.
 * @guards D7: the metadata reads (name, path, archived flag, type list, liveness) answer for a hidden entity as for a missing one, so they cannot distinguish them.
 */
void test("handle metadata reads treat a hidden entity as missing", async () => {
  const { ids, missing, observe } = await world();
  const probes: Record<string, (handle: Entity) => Promise<unknown>> = {
    getName: (handle) => handle.getName(),
    getPath: (handle) => handle.getPath(),
    isArchived: (handle) => handle.isArchived(),
    type: (handle) => handle.type(),
    isAlive: (handle) => handle.isAlive(),
  };

  for (const [label, probe] of Object.entries(probes)) {
    const hidden = await observe(ids.secret, (_tx, handle) => probe(handle));
    const absent = await observe(missing, (_tx, handle) => probe(handle));
    assert.deepEqual(hidden, absent, `${label}: hidden answers like missing`);
    assert.deepEqual(
      absent,
      label === "isAlive" ? { value: false } : notFound,
      `${label}: control for a missing handle`,
    );
  }
});

/**
 * @intent With a grant-style filter (the verdict is a storage grant check) a hidden id and a missing id cost the same sequence of storage reads through entityById, entityExists, isAlive and Session.tryLoad.
 * @guards D7 timing: asking storage whether the entity exists before asking the filter made a hidden id cost one more read than a missing one, which is a side channel for existence.
 */
void test("hidden and missing ids cost the same storage reads", async () => {
  const { spy, calls } = tracing(new Double());
  const { ecs } = fixture(spy);
  const tenant = context();
  const secret = await ecs.transaction(
    tenant,
    async (tx) => (await tx.entity()).id,
  );

  const readsFor = async (
    subject: string,
    probe: (tx: Transaction, id: EntityId) => Promise<unknown>,
  ) => {
    let reads: string[] = [];
    await outcomeOf(() =>
      ecs.transaction(tenant, async (tx) => {
        const inner = raw(tx);
        // The authorized-read filter: a verdict is a grant check, so no grant means no access.
        inner.restrictGrantPermission("read", (id) =>
          inner.hasResourceAccess(id, "read"),
        );
        const before = calls.length;

        try {
          return await probe(inner, eid(subject));
        } finally {
          reads = calls.slice(before).map(({ method }) => method);
        }
      }),
    );
    return reads;
  };

  const probes: Record<
    string,
    (tx: Transaction, id: EntityId) => Promise<unknown>
  > = {
    entityById: (tx, id) => tx.entityById(id),
    entityExists: (tx, id) => tx.entityExists(id),
    isAlive: (tx, id) => tx.handle(id).isAlive(),
    sessionTryLoad: (tx, id) => createSession(tx).tryLoad(id),
  };

  for (const [label, probe] of Object.entries(probes)) {
    const hidden = await readsFor(secret, probe);
    const absent = await readsFor(randomUUID(), probe);
    assert.ok(hidden.length > 0, `${label}: the probe reached storage`);
    assert.deepEqual(hidden, absent, `${label}: same reads, hidden or missing`);
  }
});

/**
 * @intent Under a row filter Session.load, tryLoad, loadMany, ref and entityExists answer for a hidden entity as for a missing one: not_found, undefined, an absent map entry, not_found and false.
 * @guards D7: a Session handed back a handle (and the hidden row's data) for an entity the filter hides, so load/ref distinguished hidden from missing.
 */
void test("Session.load, tryLoad, loadMany and ref treat a hidden entity as missing", async () => {
  const { ids, missing, ecs, tenant, Note } = await world();
  type Call = (session: Session, id: EntityId) => Promise<unknown>;
  const probe = (subject: string, call: Call) =>
    outcomeOf(() =>
      ecs.transaction(tenant, async (tx) => {
        raw(tx).restrictRows(async (id) => id !== ids.secret);
        return call(createSession(tx), eid(subject));
      }),
    );
  const calls: Record<string, Call> = {
    load: (session, id) => session.load(id),
    loadWithInclude: (session, id) => session.load(id, { include: [Note] }),
    tryLoad: (session, id) => session.tryLoad(id),
    loadMany: async (session, id) => [...(await session.loadMany([id])).keys()],
    ref: (session, id) => session.ref(id),
    entityExists: (session, id) => session.entityExists(id),
  };

  for (const [label, call] of Object.entries(calls)) {
    assert.deepEqual(
      await probe(ids.secret, call),
      await probe(missing, call),
      `${label}: hidden answers like missing`,
    );
  }

  assert.deepEqual(await probe(missing, calls.load as Call), notFound);
  assert.deepEqual(await probe(missing, calls.tryLoad as Call), {
    value: undefined,
  });
  assert.deepEqual(await probe(missing, calls.loadMany as Call), { value: [] });
});

/**
 * @intent Session hydration under a row filter decides readability before it reads, asks storage only for readable entities, and reads through the gateway so before-read hooks run for the hydration read.
 * @guards D3/D7: loadEntities bypassed the gateway (no hooks, no filter), so hidden rows were read and hydrated and a staged write was not flushed first.
 */
void test("hydration under a filter reads only readable entities, through the gateway", async () => {
  const { spy, calls } = tracing(new Double());
  const { ecs, Note, registry, Score } = fixture(spy);
  const tenant = context();
  const ids = await ecs.transaction(tenant, async (tx) => {
    const base = await tx.entity();
    const secret = await tx.entity();
    await base.set(Score, 1);
    await secret.set(Note, "classified");
    await secret.add(registry.isA, base);
    return { base: base.id, secret: secret.id };
  });

  await ecs.transaction(tenant, async (tx) => {
    const inner = raw(tx);
    const scopes: string[] = [];
    internalReadsOf(inner).onBeforeRead(async (scope) => {
      scopes.push(scope);
    });
    inner.restrictRows(async (id) => id !== ids.secret);
    const before = calls.length;
    const found = await createSession(tx).loadMany([ids.secret, ids.base], {
      include: [Note],
    });
    const loaded = calls
      .slice(before)
      .filter(({ method }) => method === "loadEntities")
      .flatMap(({ args }) => args[0] as string[]);

    assert.deepEqual([...found.keys()], [ids.base]);
    assert.ok(loaded.includes(ids.base), "the readable entity is read");
    assert.equal(
      loaded.includes(ids.secret),
      false,
      "a hidden id is never read",
    );
    assert.ok(
      scopes.includes("point"),
      "the hydration ran the before-read hooks",
    );
  });
});

/**
 * @intent A filtered wildcard page of size N returns N readable rows whenever at least N exist, on the in-memory store's JS filter path, and the cursors walk every readable row exactly once.
 * @guards D7 paging: wildcard-target hiding ran after storage applied LIMIT, so a page came back shorter than its limit and a pager that stops on a short page lost rows.
 */
void test("a filtered wildcard page is full while readable rows remain", async () => {
  const { ecs, Owns } = fixture();
  const tenant = context();
  const setup = await ecs.transaction(tenant, async (tx) => {
    const shown = await tx.entity();
    const hidden = new Set<string>();
    const owners: string[] = [];

    for (let index = 0; index < 12; index++) {
      const source = await tx.entity();
      const secret = await tx.entity();
      await source.add(Owns, secret);
      await source.add(Owns, shown);
      hidden.add(secret.id);
      owners.push(source.id);
    }

    return { shown: shown.id, hidden, owners };
  });

  const pages = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !setup.hidden.has(id));
    const query = tx.query([tx.pair(Owns, Wildcard)]).limit(5);
    const out: { rows: string[][] }[] = [];
    let cursor: string | undefined;

    do {
      const page = await (cursor ? query.after(cursor) : query).page();
      out.push({
        rows: page.rows.map(({ entity, fields }) => [
          entity.id,
          fields[0]?.target?.id ?? "",
        ]),
      });
      cursor = page.nextCursor;
    } while (cursor);

    return out;
  });

  assert.deepEqual(
    pages.slice(0, -1).map(({ rows }) => rows.length),
    pages.slice(0, -1).map(() => 5),
    "every page but the last is full",
  );
  assert.deepEqual(
    pages.flatMap(({ rows }) => rows).sort(),
    setup.owners.map((owner) => [owner, setup.shown]).sort(),
    "every readable row appears once and no hidden target appears",
  );
});

/**
 * @intent A filtered wildcard page ordered by the pair's own value, where one entity's rows interleave with other entities' rows, returns every readable row exactly once and in order across cursors, with every page but the last full.
 * @guards D7 paging: holding back "the entity the window ended on" would delete that entity's earlier rows from the middle of an ordered page and the cursor would move past them for good.
 */
void test("an ordered filtered wildcard page loses no interleaved row", async () => {
  const { ecs, Rate } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, async (tx) => {
    const low = await tx.entity();
    const high = await tx.entity();
    const hidden = new Set<string>();
    const expected: [string, string, number][] = [];

    for (let index = 0; index < 8; index++) {
      const source = await tx.entity();
      const secret = await tx.entity();
      await source.set(Rate, secret, 40 + index);
      await source.set(Rate, low, index);
      await source.set(Rate, high, 100 - index);
      hidden.add(secret.id);
      expected.push(
        [source.id, low.id, index],
        [source.id, high.id, 100 - index],
      );
    }

    return { hidden, expected };
  });

  const seen = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !built.hidden.has(id));
    const query = tx
      .query([tx.pair(Rate, Wildcard)])
      .orderBy(Rate, "asc")
      .limit(5);
    const pages: [string, string, number][][] = [];
    let cursor: string | undefined;

    do {
      const page = await (cursor ? query.after(cursor) : query).page();
      pages.push(
        page.rows.map(({ entity, fields }) => [
          entity.id,
          fields[0]?.target?.id ?? "",
          fields[0]?.value as number,
        ]),
      );
      cursor = page.nextCursor;
    } while (cursor);

    return pages;
  });

  assert.deepEqual(
    seen.slice(0, -1).map((page) => page.length),
    seen.slice(0, -1).map(() => 5),
    "every page but the last is full",
  );
  assert.deepEqual(
    seen.flat().map(([, , value]) => value),
    built.expected.map(([, , value]) => value).sort((lhs, rhs) => lhs - rhs),
    "in order, each readable row once",
  );
  assert.deepEqual(
    seen.flat().sort(),
    built.expected.sort(),
    "the same entity/target/value rows, no hidden target",
  );
});

type Layout = Readonly<{
  plain: number;
  both: number;
  side: "before" | "after";
}>;

/**
 * Sources that each own the readable `shown` target, plus (for `both` of them) a hidden `secret`
 * whose id sorts `before` or `after` `shown`, so storage lists the hidden row first or last. The
 * `plain` sources come first and own nothing else.
 * @returns The ids the tests assert on.
 */
async function ownersOf(
  tx: CommandTransaction,
  { Marker, Owns }: Pick<ReturnType<typeof fixture>, "Marker" | "Owns">,
  layout: Layout,
) {
  const shown = await tx.entity();
  const hidden = new Set<string>();
  const sources: string[] = [];

  for (let index = 0; index < layout.plain + layout.both; index++) {
    const source = await tx.entity();
    await source.add(Marker);
    sources.push(source.id);

    if (index >= layout.plain) {
      let secret = await tx.entity();

      while (secret.id < shown.id !== (layout.side === "before")) {
        secret = await tx.entity();
      }

      await source.add(Owns, secret);
      hidden.add(secret.id);
    }

    await source.add(Owns, shown);
  }

  return { shown: shown.id, hidden, sources };
}

/** Walk a paged query to its end; each row is `[entity, target or "none"]`. */
async function pagesOf(
  query: ReturnType<Transaction["query"]>,
): Promise<string[][][]> {
  const pages: string[][][] = [];
  let cursor: string | undefined;

  do {
    const page = await (cursor ? query.after(cursor) : query).page();
    pages.push(
      page.rows.map(({ entity, fields }) => [
        entity.id,
        fields[1]?.target?.id ?? "none",
      ]),
    );
    cursor = page.nextCursor;
  } while (cursor);

  return pages;
}

/**
 * @intent An optional wildcard page that ends between an entity's readable target and its hidden one, whichever the storage order, lists every entity exactly once with its readable target, never as `none`, and every page but the last stays full, under a JS row filter.
 * @guards D7: the cursor sat on the readable row and the next page re-read the entity's hidden row with no readable sibling in its window, so the entity came back a second time as `none` and broke "a hidden target never adds an extra row".
 */
void test("an optional wildcard page boundary between a readable and a hidden target lists the entity once", async () => {
  for (const side of ["after", "before"] as const) {
    const { ecs, Marker, Owns } = fixture();
    const tenant = context();
    const built = await ecs.transaction(tenant, (tx) =>
      ownersOf(tx, { Marker, Owns }, { plain: 0, both: 6, side }),
    );

    const pages = await ecs.transaction(tenant, async (tx) => {
      raw(tx).restrictRows(async (id) => !built.hidden.has(id));
      return pagesOf(
        tx.query([Marker]).optional(tx.pair(Owns, Wildcard)).limit(3),
      );
    });

    assert.deepEqual(
      pages.map((rows) => rows.length),
      [3, 3],
      `${side}: both pages are full and there is no third`,
    );
    assert.deepEqual(
      pages.flat(),
      built.sources.map((source) => [source, built.shown]),
      `${side}: each entity once, with its readable target`,
    );
  }
});

/**
 * @intent A limited read whose window ends on an entity's hidden target, with its readable target just beyond, holds that entity back and returns the readable row, never an unset `none` row, while the page stays full.
 * @guards D7: dropping the hold-back (`complete = rows`) returned the half-seen entity as a stray `none` row once earlier rows filled the limit.
 */
void test("a limited read ending on a hidden optional wildcard target waits for the entity's readable row", async () => {
  const { ecs, Marker, Owns } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, (tx) =>
    ownersOf(tx, { Marker, Owns }, { plain: 2, both: 2, side: "before" }),
  );

  const rows = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !built.hidden.has(id));
    const seen: string[][] = [];
    await tx
      .query([Marker])
      .optional(tx.pair(Owns, Wildcard))
      .limit(3)
      .each(({ entity, fields }) => {
        seen.push([entity.id, fields[1]?.target?.id ?? "none"]);
      });
    return seen;
  });

  assert.deepEqual(
    rows,
    built.sources.slice(0, 3).map((source) => [source, built.shown]),
    "three rows, the half-seen third entity with its readable target",
  );
});

/**
 * @intent An entity whose only targets are hidden is listed once as `none` across page boundaries, however many hidden targets it has, and no readable entity is lost beside it.
 * @guards D7: the fix for the repeated `none` must not drop a genuinely target-less entity or list it again for each hidden target.
 */
void test("an entity with only hidden optional wildcard targets is listed once as none across pages", async () => {
  const { ecs, Marker, Owns } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, async (tx) => {
    const shown = await tx.entity();
    const hidden = new Set<string>();
    const sources: string[] = [];

    for (let index = 0; index < 4; index++) {
      const source = await tx.entity();
      await source.add(Marker);
      sources.push(source.id);

      if (index % 2 === 0) {
        for (let secret = 0; secret < 3; secret++) {
          const target = await tx.entity();
          await source.add(Owns, target);
          hidden.add(target.id);
        }
      } else {
        await source.add(Owns, shown);
      }
    }

    return { shown: shown.id, hidden, sources };
  });

  const pages = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !built.hidden.has(id));
    return pagesOf(
      tx.query([Marker]).optional(tx.pair(Owns, Wildcard)).limit(1),
    );
  });

  assert.deepEqual(
    pages.flat(),
    built.sources.map((source, index) => [
      source,
      index % 2 === 0 ? "none" : built.shown,
    ]),
    "each entity once, target-less ones as none, in storage order",
  );
});

/**
 * @intent An optional wildcard page ordered by the pair's value, where an entity's hidden target sorts far from its readable one, lists each entity once with its readable target on every page, under a JS row filter.
 * @guards D7: with `orderBy` the window ran to the end of storage, an entity's readable row lay before the cursor, and its hidden row at the end came back as a second, `none` row.
 */
void test("an ordered optional wildcard page does not list an entity again for a hidden target", async () => {
  const { ecs, Marker, Rate } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, async (tx) => {
    const shown = await tx.entity();
    const hidden = new Set<string>();
    const sources: string[] = [];

    for (let index = 0; index < 6; index++) {
      const source = await tx.entity();
      const secret = await tx.entity();
      await source.add(Marker);
      await source.set(Rate, shown, index);
      await source.set(Rate, secret, 100 + index);
      hidden.add(secret.id);
      sources.push(source.id);
    }

    return { shown: shown.id, hidden, sources };
  });

  const pages = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !built.hidden.has(id));
    return pagesOf(
      tx
        .query([Marker])
        .optional(tx.pair(Rate, Wildcard))
        .orderBy(Rate, "asc")
        .limit(3),
    );
  });

  assert.deepEqual(
    pages.map((rows) => rows.length),
    [3, 3],
    "both pages are full and there is no third",
  );
  assert.deepEqual(
    pages.flat(),
    built.sources.map((source) => [source, built.shown]),
    "each entity once, in value order, with its readable target",
  );
});

/**
 * @intent An inherited value falls through a hidden first base to the next readable branch (depth-first, creation order), and a hidden base ends only its own branch, on the JS filter path.
 * @guards D7: the JS row filter dropped the field when the storage-chosen source was hidden, where SQL grant push-down falls through; both must give the same answer.
 */
void test("an inherited query field falls through a hidden base to the next readable branch", async () => {
  const { registry, Score, ecs } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, async (tx) => {
    const hiddenBase = await tx.entity();
    const readableBase = await tx.entity();
    const passThrough = await tx.entity();
    const deep = await tx.entity();
    const viaHidden = await tx.entity();
    const viaPassThrough = await tx.entity();
    await hiddenBase.set(Score, 100);
    await readableBase.set(Score, 1);
    await deep.set(Score, 9);
    await passThrough.add(registry.isA, deep);
    await viaHidden.add(registry.isA, hiddenBase);
    await viaHidden.add(registry.isA, readableBase);
    await viaPassThrough.add(registry.isA, passThrough);
    return {
      hidden: new Set([hiddenBase.id, passThrough.id]),
      viaHidden: viaHidden.id,
      viaPassThrough: viaPassThrough.id,
      readableBase: readableBase.id,
    };
  });

  const seen = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => !built.hidden.has(id));
    const rows: [string, number | undefined, string | undefined][] = [];
    await tx.query([Score]).each(({ entity, fields }) => {
      rows.push([
        entity.id,
        fields[0]?.value as number | undefined,
        fields[0]?.source?.id,
      ]);
    });
    return rows.filter(
      ([id]) => id === built.viaHidden || id === built.viaPassThrough,
    );
  });

  assert.deepEqual(
    seen,
    [[built.viaHidden, 1, built.readableBase]],
    "falls through the hidden first base; the hidden pass-through base ends its branch",
  );
});

/**
 * @intent A where() on an inherited component is judged on the value the actor can read: a hidden first base's value neither satisfies nor fails the predicate.
 * @guards D7: storage filtered on the hidden base's value before the JS filter saw the row, so a predicate was decided by data the actor cannot read.
 */
void test("a where on an inherited component ignores a hidden base's value", async () => {
  const { registry, Score, ecs } = fixture();
  const tenant = context();
  const built = await ecs.transaction(tenant, async (tx) => {
    const hiddenBase = await tx.entity();
    const readableBase = await tx.entity();
    const instance = await tx.entity();
    await hiddenBase.set(Score, 100);
    await readableBase.set(Score, 1);
    await instance.add(registry.isA, hiddenBase);
    await instance.add(registry.isA, readableBase);
    return { hiddenBase: hiddenBase.id, instance: instance.id };
  });

  const matched = await ecs.transaction(tenant, async (tx) => {
    raw(tx).restrictRows(async (id) => id !== built.hiddenBase);
    const ids: string[] = [];
    await tx
      .query([Score])
      .where(Score, { lte: 50 })
      .each(({ entity }) => {
        ids.push(entity.id);
      });
    return ids.includes(built.instance);
  });

  assert.equal(matched, true, "the readable base's value 1 satisfies lte 50");
});
