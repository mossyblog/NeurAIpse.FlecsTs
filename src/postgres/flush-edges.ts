import type { EntityId } from "../contracts/context";
import { childOfName } from "../ecs/definition";
import { byPair, compareUtf16, sortEdge } from "../ecs/shared";
import type { StorageFlushBatch } from "../ecs/storage";
import {
  lockTripleRows,
  scopedQuery,
  uniqueTripleKeys,
  type FlushBatchDeps,
} from "./flush-locks";
import { lockEntityRows } from "./tenant-query";

/** Edge triple written in a flush batch. */
export type EdgeRow = Readonly<{
  source: EntityId;
  relationship: string;
  target: EntityId;
}>;

/** Remove, then upsert, pair-component rows: one statement each, sorted by primary key. */
export async function writePairs(
  deps: FlushBatchDeps,
  batch: StorageFlushBatch,
): Promise<void> {
  const q = scopedQuery(deps);
  const removals = batch.removePairs?.length
    ? [...batch.removePairs].sort(byPair)
    : [];
  const sets = batch.setPairs?.length ? [...batch.setPairs].sort(byPair) : [];
  const lockedKeys = uniqueTripleKeys([
    ...removals.map(({ source, component, target }) => ({
      source,
      key: component,
      target,
    })),
    ...sets.map(({ source, component, target }) => ({
      source,
      key: component,
      target,
    })),
  ]);

  if (lockedKeys.length > 1) {
    await lockTripleRows(
      deps,
      "pair_values",
      lockedKeys,
      removals.length ? "FOR UPDATE" : "FOR NO KEY UPDATE",
    );
  }

  if (removals.length) {
    await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS component, unnest($4::uuid[]) AS target
       )
       DELETE FROM jarvis.pair_values pair USING batch
       WHERE pair.tenant_id=$1 AND pair.source = batch.source AND pair.component = batch.component AND pair.target = batch.target`,
      [
        removals.map((item) => item.source),
        removals.map((item) => item.component),
        removals.map((item) => item.target),
      ],
    );
  }

  if (sets.length) {
    await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS component, unnest($4::uuid[]) AS target, unnest($5::jsonb[]) AS value
       )
       INSERT INTO jarvis.pair_values (tenant_id, source, component, target, value)
       SELECT $1, batch.source, batch.component, batch.target, batch.value FROM batch
       ORDER BY batch.source, batch.component COLLATE "C", batch.target
       ON CONFLICT (tenant_id, source, component, target) DO UPDATE SET value = excluded.value`,
      [
        sets.map((item) => item.source),
        sets.map((item) => item.component),
        sets.map((item) => item.target),
        sets.map((item) => JSON.stringify(item.value)),
      ],
    );
  }
}

async function removeEdgeBatch(
  deps: FlushBatchDeps,
  removeEdges: readonly EdgeRow[],
): Promise<void> {
  const q = scopedQuery(deps);
  const regular = removeEdges
    .filter((edge) => edge.relationship !== childOfName)
    .sort(sortEdge);

  if (regular.length > 1) {
    const lockedEdges = uniqueTripleKeys(
      regular.map(({ source, relationship, target }) => ({
        source,
        key: relationship,
        target,
      })),
    );

    if (lockedEdges.length > 1) {
      await lockTripleRows(deps, "edges", lockedEdges, "FOR UPDATE");
    }
  }

  if (regular.length) {
    await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS relationship, unnest($4::uuid[]) AS target
       )
       DELETE FROM jarvis.edges edge USING batch
       WHERE edge.tenant_id=$1 AND edge.source = batch.source AND edge.relationship = batch.relationship AND edge.target = batch.target`,
      [
        regular.map((item) => item.source),
        regular.map((item) => item.relationship),
        regular.map((item) => item.target),
      ],
    );
  }

  const childOfRemovals = removeEdges
    .filter((edge) => edge.relationship === childOfName)
    .sort(sortEdge);

  if (childOfRemovals.length > 1) {
    const detachIds = [
      ...new Set(childOfRemovals.map((edge) => edge.source)),
    ].sort(compareUtf16);

    if (detachIds.length > 1) {
      await lockEntityRows(deps, detachIds);
    }
  }

  for (const edge of childOfRemovals) {
    await deps.detach(edge.source, edge.target);
  }
}

async function addEdgeBatch(
  deps: FlushBatchDeps,
  addEdges: readonly EdgeRow[],
): Promise<EdgeRow[]> {
  const q = scopedQuery(deps);
  const added: EdgeRow[] = [];
  const regular = addEdges
    .filter((edge) => edge.relationship !== childOfName)
    .sort(sortEdge);

  if (regular.length) {
    const { rows } = await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS relationship, unnest($4::uuid[]) AS target
       )
       INSERT INTO jarvis.edges (tenant_id, source, relationship, target)
       SELECT $1, batch.source, batch.relationship, batch.target FROM batch
       ORDER BY batch.source, batch.relationship COLLATE "C", batch.target
       ON CONFLICT DO NOTHING
       RETURNING source, relationship, target`,
      [
        regular.map((item) => item.source),
        regular.map((item) => item.relationship),
        regular.map((item) => item.target),
      ],
    );
    added.push(
      ...rows.map((row) => ({
        source: row.source as EntityId,
        relationship: row.relationship as string,
        target: row.target as EntityId,
      })),
    );
  }

  const childOfAdditions = addEdges
    .filter((edge) => edge.relationship === childOfName)
    .sort(sortEdge);

  for (const edge of childOfAdditions) {
    if (await deps.reparent(edge.source, edge.target)) {
      added.push(edge);
    }
  }

  return added;
}

/** Remove edges, then insert edges; ChildOf moves go through the lock-and-recheck path. */
export async function writeEdges(
  deps: FlushBatchDeps,
  batch: StorageFlushBatch,
): Promise<EdgeRow[]> {
  if (batch.removeEdges?.length) {
    await removeEdgeBatch(deps, batch.removeEdges);
  }

  if (!batch.addEdges?.length) {
    return [];
  }

  return addEdgeBatch(deps, batch.addEdges);
}
