import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Pool } from "pg";
import { PostgresAdapter } from "../src/postgres/adapter";
import type {
  EntityHistoryWrite,
  StorageTransaction,
} from "../src/ecs/storage";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error("JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required");
}

const actor = randomUUID();
const pool = new Pool({ connectionString: runtimeUrl, max: 4 });
const admin = new Pool({ connectionString: adminUrl, max: 2 });
const adapter = new PostgresAdapter(pool, async () => actor);

after(async () => {
  await pool.end();
  await admin.end();
});

/**
 * Seed a tenant membership and open a verified context for it.
 * @returns The tenant id and its adapter-issued context.
 */
async function openTenant() {
  const tenant = randomUUID();
  await admin.query("INSERT INTO jarvis.memberships VALUES ($1,$2,'{}')", [
    tenant,
    actor,
  ]);
  const context = await adapter.authenticate("valid", tenant);

  return { tenant, context };
}

/**
 * Build one history write with a distinguishing op marker.
 * @param entityId - Entity the write targets.
 * @param txId - Transaction id shared by the batch.
 * @param marker - Name carried by the op so input order is observable.
 * @param extra - Optional snapshot controls.
 * @returns A history write.
 */
function write(
  entityId: string,
  txId: string,
  marker: string,
  extra: Partial<EntityHistoryWrite> = {},
): EntityHistoryWrite {
  return {
    entityId,
    txId,
    command: "test.batch",
    ops: [{ op: "addTag", name: marker }],
    checkpointEvery: 0,
    ...extra,
  };
}

/**
 * Read an entity's history in ascending sequence order.
 * @param tenant - Tenant owning the history.
 * @param entityId - Entity to read.
 * @returns Sequence, first op tag and whether a snapshot exists.
 */
async function readRows(tenant: string, entityId: string) {
  const { rows } = await admin.query<{
    sequence: number;
    marker: string;
    snapshot: boolean;
  }>(
    `SELECT sequence, ops->0->>'name' AS marker, snapshot IS NOT NULL AS snapshot
     FROM jarvis.entity_history
     WHERE tenant_id=$1 AND entity_id=$2 ORDER BY sequence`,
    [tenant, entityId],
  );

  return rows;
}

/**
 * Create entities and run a callback in one adapter transaction.
 * @param context - Verified tenant context.
 * @param count - Number of entities to create.
 * @param callback - Work receiving scoped storage and the entity ids.
 */
async function withEntities(
  context: Awaited<ReturnType<typeof openTenant>>["context"],
  count: number,
  callback: (tx: StorageTransaction, ids: string[]) => Promise<void>,
) {
  await adapter.transaction(context, async (tx) => {
    const ids: string[] = [];

    for (let i = 0; i < count; i++) {
      ids.push(await tx.createEntity());
    }

    await callback(tx, ids);
  });
}

/**
 * @intent One recordHistory batch holding several rows for the same entity
 * numbers them as contiguous sequences in input order, interleaved with other
 * entities' rows, and snapshots only each entity's first row.
 * @guards Sequence allocation must not reuse one snapshot of max(sequence) for
 * the whole batch (duplicate sequences would collide on the unique index); the
 * caller dedups per entity, so this storage-contract guarantee is pinned here.
 */
void test("one recordHistory batch with duplicate entity rows allocates contiguous input-ordered sequences", async () => {
  const { tenant, context } = await openTenant();
  const txId = randomUUID();
  let ids: string[] = [];

  await withEntities(context, 2, async (tx, created) => {
    ids = created;
    const [a, b] = created;
    assert.ok(a && b);
    await tx.recordHistory([
      write(a, txId, "a1"),
      write(b, txId, "b1"),
      write(a, txId, "a2"),
    ]);
  });

  const [a, b] = ids;
  assert.ok(a && b);
  assert.deepEqual(
    (await readRows(tenant, a)).map((r) => [r.sequence, r.marker, r.snapshot]),
    [
      [1, "a1", true],
      [2, "a2", false],
    ],
  );
  assert.deepEqual(
    (await readRows(tenant, b)).map((r) => [r.sequence, r.marker, r.snapshot]),
    [[1, "b1", true]],
  );
});

/**
 * @intent Sequences continue after history written by an earlier batch, and
 * checkpoint snapshots land on the sequences divisible by checkpointEvery,
 * computed from each row's own sequence.
 * @guards Checkpointing must use the per-row sequence, not the batch's shared
 * base, or snapshots drift off the intended cadence.
 */
void test("three rows for one entity continue after existing history and checkpoint on the expected sequences", async () => {
  const { tenant, context } = await openTenant();
  let id = "";
  let other = "";

  await withEntities(context, 2, async (tx, [first, second]) => {
    assert.ok(first && second);
    id = first;
    other = second;
    // Seed sequence 1 (snapshot) in an earlier batch.
    await tx.recordHistory([
      write(id, randomUUID(), "seed", { checkpointEvery: 3 }),
    ]);
  });

  const txId = randomUUID();
  await adapter.transaction(context, async (tx) => {
    await tx.recordHistory([
      write(id, txId, "x1", { checkpointEvery: 3 }),
      write(other, txId, "o1", { checkpointEvery: 3 }),
      write(id, txId, "x2", { checkpointEvery: 3 }),
      write(id, txId, "x3", { checkpointEvery: 3 }),
    ]);
  });

  // seed=1 (first snapshot), x1=2, x2=3 (checkpoint), x3=4.
  assert.deepEqual(
    (await readRows(tenant, id)).map((r) => [r.sequence, r.marker, r.snapshot]),
    [
      [1, "seed", true],
      [2, "x1", false],
      [3, "x2", true],
      [4, "x3", false],
    ],
  );
  assert.deepEqual(
    (await readRows(tenant, other)).map((r) => [r.sequence, r.snapshot]),
    [[1, true]],
  );
});

/**
 * @intent forceSnapshot applies to the flagged row only: among duplicate rows
 * of one entity just that sequence (plus sequence 1) carries a snapshot.
 * @guards A per-row flag must not leak onto sibling rows of the same batch.
 */
void test("a forced snapshot on a later duplicate row lands only on that sequence", async () => {
  const { tenant, context } = await openTenant();
  const txId = randomUUID();
  let id = "";

  await withEntities(context, 1, async (tx, [created]) => {
    assert.ok(created);
    id = created;
    await tx.recordHistory([
      write(id, txId, "p1"),
      write(id, txId, "p2"),
      write(id, txId, "p3", { forceSnapshot: true }),
    ]);
  });

  assert.deepEqual(
    (await readRows(tenant, id)).map((r) => [r.sequence, r.marker, r.snapshot]),
    [
      [1, "p1", true],
      [2, "p2", false],
      [3, "p3", true],
    ],
  );
});
