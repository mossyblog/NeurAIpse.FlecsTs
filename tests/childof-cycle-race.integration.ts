import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";
import { PostgresAdapter } from "../src/postgres/adapter";
import { maxChildOfDepth } from "../src/postgres/storage";
import { childOfName } from "../src/ecs/definition";
import { StorageConflict } from "../src/ecs/errors";
import type { StorageTransaction } from "../src/ecs/storage";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const actor = randomUUID();
// A distinct application name lets the test see which backend is lock-blocked.
const applicationName = `childof-race-${randomUUID()}`;
const pool = new Pool({
  connectionString: runtimeUrl,
  max: 4,
  options: `-c application_name=${applicationName}`,
});
const admin = new Pool({ connectionString: adminUrl, max: 2 });
const adapter = new PostgresAdapter(pool, async () => actor);

after(async () => {
  await pool.end();
  await admin.end();
});

/**
 * Create a promise settled from outside, used as a barrier.
 * @returns The promise and its resolver.
 */
function barrier() {
  let open!: () => void;
  const reached = new Promise<void>((resolve) => {
    open = resolve;
  });

  return { reached, open };
}

/**
 * Seed a tenant the runtime actor is a member of, with root entities.
 * @param count - Number of root entities to create.
 * @returns The tenant, its verified context and the entity ids.
 */
async function openTenant(count: number) {
  const tenant = randomUUID();
  const ids = Array.from({ length: count }, () => randomUUID());
  await admin.query("INSERT INTO jarvis.memberships VALUES ($1,$2,'{}')", [
    tenant,
    actor,
  ]);
  await admin.query(
    `INSERT INTO jarvis.entities (tenant_id, id)
     SELECT $1, u.id FROM unnest($2::uuid[]) AS u(id)`,
    [tenant, ids],
  );
  const context = await adapter.authenticate("valid", tenant);

  return { tenant, context, ids };
}

/**
 * Seed a ChildOf chain whose element i is the parent of element i+1.
 * @param tenant - Tenant owning the chain.
 * @param length - Number of entities in the chain.
 * @returns Entity ids from the root down to the deepest descendant.
 */
async function seedChain(tenant: string, length: number) {
  const ids = Array.from({ length }, () => randomUUID());
  await admin.query(
    `INSERT INTO jarvis.entities (tenant_id, id, parent_id)
     SELECT $1, u.id, u.parent_id
     FROM unnest($2::uuid[], $3::uuid[]) AS u(id, parent_id)`,
    [tenant, ids, ids.map((_, index) => (index === 0 ? null : ids[index - 1]))],
  );

  return ids;
}

/**
 * Read a tenant's parent pointers.
 * @param tenant - Tenant to read.
 * @returns A map of entity id to parent id.
 */
async function readParents(tenant: string) {
  const { rows } = await admin.query<{ id: string; parent_id: string | null }>(
    "SELECT id, parent_id FROM jarvis.entities WHERE tenant_id=$1",
    [tenant],
  );

  return new Map(rows.map((row) => [row.id, row.parent_id]));
}

/**
 * Whether following parent pointers from any entity revisits an entity.
 * @param parents - Entity id to parent id.
 * @returns True when the hierarchy contains a cycle.
 */
function hasCycle(parents: ReadonlyMap<string, string | null>): boolean {
  for (const start of parents.keys()) {
    const seen = new Set<string>();

    for (
      let node: string | null | undefined = start;
      node;
      node = parents.get(node)
    ) {
      if (seen.has(node)) {
        return true;
      }

      seen.add(node);
    }
  }

  return false;
}

/**
 * Run a reparent in its own transaction and capture the failure, if any.
 * @param context - Verified tenant context.
 * @param child - Entity to reparent.
 * @param parent - New parent.
 * @returns The thrown error, or undefined when the reparent committed.
 */
async function reparent(
  context: Awaited<ReturnType<typeof openTenant>>["context"],
  child: string,
  parent: string,
): Promise<unknown> {
  try {
    await adapter.transaction(context, (tx) =>
      tx.addEdge(child, childOfName, parent),
    );
    return undefined;
  } catch (error) {
    return error;
  }
}

/**
 * Assert an error is the ChildOf cycle rejection.
 * @param error - Captured failure.
 */
function assertCycleError(error: unknown) {
  assert.ok(error instanceof Error, "expected a cycle error");
  assert.match(error.message, /invalid ChildOf parent/);
}

/**
 * Run two reparent transactions that overlap: the first has performed its
 * write and holds its transaction open until the second is observably either
 * blocked on a row lock or already finished, and only then commits.
 * @param context - Verified tenant context.
 * @param first - The reparent that opens first.
 * @param second - The reparent that starts while the first is open.
 * @returns Each transaction's failure, undefined when it committed.
 */
async function overlap(
  context: Awaited<ReturnType<typeof openTenant>>["context"],
  first: readonly [child: string, parent: string],
  second: readonly [child: string, parent: string],
) {
  const firstWrote = barrier();
  const release = barrier();

  const run = async (tx: StorageTransaction) => {
    await tx.addEdge(first[0], childOfName, first[1]);
    firstWrote.open();
    await release.reached;
  };

  const firstOutcome = adapter.transaction(context, run).then(
    () => undefined,
    (error: unknown) => error,
  );
  await firstWrote.reached;
  let secondSettled = false;
  const secondOutcome = reparent(context, second[0], second[1]).finally(() => {
    secondSettled = true;
  });

  // Polling is bounded by the second transaction either finishing or queueing
  // behind the first one's row locks; no wall-clock wait decides the outcome.
  while (!secondSettled) {
    const { rows } = await admin.query(
      "SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'",
      [applicationName],
    );

    if (rows.length) {
      break;
    }

    await delay(5);
  }

  release.open();

  return { first: await firstOutcome, second: await secondOutcome };
}

/**
 * Settle a failed reparent: a retryable conflict is retried once.
 * @param context - Verified tenant context.
 * @param failure - The first attempt's failure.
 * @param child - Entity being reparented.
 * @param parent - Requested parent.
 * @returns The failure of the final attempt.
 */
async function settleByRetry(
  context: Awaited<ReturnType<typeof openTenant>>["context"],
  failure: unknown,
  child: string,
  parent: string,
) {
  return failure instanceof StorageConflict
    ? reparent(context, child, parent)
    : failure;
}

/**
 * @intent Two transactions that reparent A under B and B under A while both are
 * open commit at most one edge: the loser fails with the cycle error (directly
 * or after retrying a retryable conflict) and the stored hierarchy is acyclic.
 * @guards ChildOf cycle check must hold under READ COMMITTED concurrency; the
 * app-level check alone let both edges commit and form a cycle (audit S6).
 */
void test(
  "concurrent mutual reparents never commit a ChildOf cycle",
  { timeout: 20_000 },
  async () => {
    const { tenant, context, ids } = await openTenant(2);
    const [a, b] = ids;
    assert.ok(a && b);

    const outcome = await overlap(context, [a, b], [b, a]);

    assert.equal(outcome.first, undefined, "the transaction that wrote first");
    assertCycleError(await settleByRetry(context, outcome.second, b, a));
    const parents = await readParents(tenant);
    assert.equal(parents.get(a), b);
    assert.equal(parents.get(b), null);
    assert.equal(hasCycle(parents), false);
  },
);

/**
 * @intent Two reparents whose own endpoints are disjoint but whose new parents'
 * ancestor chains run through each other's child still cannot both commit.
 * @guards The ChildOf cycle guard must serialise on the whole ancestor chain,
 * not just the child and new parent; endpoint-only locking let this cycle
 * through (audit S6).
 */
void test(
  "concurrent reparents with disjoint endpoints but crossing ancestor chains never commit a cycle",
  { timeout: 20_000 },
  async () => {
    const { tenant, context, ids } = await openTenant(4);
    const [x1, y1, x2, y2] = ids;
    assert.ok(x1 && y1 && x2 && y2);
    // Y1 sits under X2 and Y2 sits under X1; X1->Y1 plus X2->Y2 would close a loop.
    await admin.query(
      "UPDATE jarvis.entities SET parent_id=$3 WHERE tenant_id=$1 AND id=$2",
      [tenant, y1, x2],
    );
    await admin.query(
      "UPDATE jarvis.entities SET parent_id=$3 WHERE tenant_id=$1 AND id=$2",
      [tenant, y2, x1],
    );

    const outcome = await overlap(context, [x1, y1], [x2, y2]);

    assert.equal(outcome.first, undefined, "the transaction that wrote first");
    assertCycleError(await settleByRetry(context, outcome.second, x2, y2));
    const parents = await readParents(tenant);
    assert.equal(parents.get(x1), y1);
    assert.equal(parents.get(x2), null);
    assert.equal(hasCycle(parents), false);
  },
);

/**
 * @intent Reparenting inside a deep ChildOf chain rejects a move under one's own
 * descendant and accepts a legitimate move, however long the chain is.
 * @guards The cycle check must stay correct when the ancestor walk is a single
 * bounded recursive query rather than a hop-per-query loop (audit S6).
 */
void test("deep ChildOf chains still reject descendant parents and accept valid moves", async () => {
  const { tenant, context, ids: spare } = await openTenant(1);
  const [other] = spare;
  assert.ok(other);
  const chain = await seedChain(tenant, 2_000);
  const root = chain[0];
  const middle = chain[1_000];
  const leaf = chain[chain.length - 1];
  assert.ok(root && middle && leaf);

  assertCycleError(await reparent(context, root, leaf));
  assertCycleError(await reparent(context, middle, leaf));
  assertCycleError(await reparent(context, leaf, leaf));
  assert.equal(await reparent(context, leaf, root), undefined);
  assert.equal(await reparent(context, middle, other), undefined);
  assert.equal(await reparent(context, other, root), undefined);
  const parents = await readParents(tenant);
  assert.equal(parents.get(leaf), root);
  assert.equal(parents.get(middle), other);
  assert.equal(parents.get(other), root);
  assert.equal(hasCycle(parents), false);
});

/**
 * @intent A parent whose ancestor chain is deeper than the walk limit is
 * refused instead of being accepted without a complete cycle check.
 * @guards The recursive ancestor walk is depth-bounded; hitting the bound must
 * fail closed, never pass an unverified reparent (audit S6).
 */
void test("a parent chain deeper than the depth limit is refused, not silently accepted", async () => {
  const { tenant, context, ids: spare } = await openTenant(1);
  const [other] = spare;
  assert.ok(other);
  const chain = await seedChain(tenant, maxChildOfDepth + 1);
  const leaf = chain[chain.length - 1];
  assert.ok(leaf);

  const error = await reparent(context, other, leaf);

  assert.ok(error instanceof Error);
  assert.match(error.message, /depth/i);
  assert.equal((await readParents(tenant)).get(other), null);
});

/**
 * @intent Creating entities with parents in one batch places each under its
 * parent, including parents created in the same batch, and rejects a batch
 * whose new entities parent each other in a loop.
 * @guards Batched creation must keep the ChildOf cycle guarantee while no
 * longer issuing one reparent round-trip per created entity (audit S6).
 */
void test("batched creation with parents builds the hierarchy and rejects an in-batch cycle", async () => {
  const { tenant, context, ids } = await openTenant(1);
  const [existing] = ids;
  assert.ok(existing);
  const [top, mid, low, loopA, loopB] = Array.from({ length: 5 }, () =>
    randomUUID(),
  );
  assert.ok(top && mid && low && loopA && loopB);

  await adapter.transaction(context, async (tx) => {
    assert.ok(tx.flushBatch);
    await tx.flushBatch({
      createEntities: [
        { id: low, name: null, parentId: mid },
        { id: mid, name: null, parentId: top },
        { id: top, name: null, parentId: existing },
      ],
    });
  });
  const parents = await readParents(tenant);
  assert.equal(parents.get(top), existing);
  assert.equal(parents.get(mid), top);
  assert.equal(parents.get(low), mid);

  await assert.rejects(
    adapter.transaction(context, async (tx) => {
      assert.ok(tx.flushBatch);
      await tx.flushBatch({
        createEntities: [
          { id: loopA, name: null, parentId: loopB },
          { id: loopB, name: null, parentId: loopA },
        ],
      });
    }),
    /invalid ChildOf parent/,
  );
  const after = await readParents(tenant);
  assert.equal(after.has(loopA), false);
  assert.equal(hasCycle(after), false);
});
