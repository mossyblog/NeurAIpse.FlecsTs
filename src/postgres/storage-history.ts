import type { EntityId } from "../contracts/context";
import type { EntityHistoryOp, StorageTransaction } from "../ecs/storage";
import { compareUtf16 } from "../ecs/shared";
import {
  actorSettingSql,
  creationOrder,
  lockEntityRows,
  tenantQuery,
} from "./tenant-query";
import type { TenantScope } from "./tenant-query";

type HistoryWrites = Parameters<StorageTransaction["recordHistory"]>[0];
type HistoryReadOptions = Parameters<StorageTransaction["readHistory"]>[1];

const recordHistorySql = `WITH incoming AS (
       SELECT
         unnest($2::uuid[]) AS entity_id,
         unnest($3::uuid[]) AS tx_id,
         unnest($4::text[]) AS command,
         unnest($5::jsonb[]) AS ops,
         unnest($6::boolean[]) AS force_snapshot,
         unnest($7::integer[]) AS checkpoint_every,
         unnest($8::jsonb[]) AS snapshot_override,
         generate_series(1, cardinality($2::uuid[])) AS ordinal
     ),
     numbered AS (
       SELECT
         i.entity_id,
         i.tx_id,
         i.command,
         i.ops,
         i.force_snapshot,
         i.checkpoint_every,
         i.snapshot_override,
         i.ordinal,
         coalesce((
           SELECT max(h.sequence)
           FROM jarvis.entity_history h
           WHERE h.tenant_id=$1 AND h.entity_id=i.entity_id
         ), 0)
         + row_number() OVER (
           PARTITION BY i.entity_id ORDER BY i.ordinal
         ) AS seq
       FROM incoming i
     )
     INSERT INTO jarvis.entity_history (
       tenant_id, entity_id, tx_id, actor_id, command, sequence, ops, snapshot
     )
     SELECT
       $1,
       n.entity_id,
       n.tx_id,
       ${actorSettingSql},
       n.command,
       n.seq,
       n.ops,
       CASE
         WHEN n.snapshot_override IS NOT NULL THEN n.snapshot_override
         WHEN n.force_snapshot
           OR n.seq = 1
           OR (n.checkpoint_every > 0 AND mod(n.seq, n.checkpoint_every) = 0)
         THEN jsonb_build_object(
           'id', e.id,
           'name', e.name,
           'parentId', e.parent_id,
           'archivedAt', e.archived_at,
           'tags', coalesce((
             SELECT jsonb_agg(t.name ORDER BY t.name COLLATE "C")
             FROM jarvis.tags t
             WHERE t.tenant_id=$1 AND t.entity_id=n.entity_id
           ), '[]'::jsonb),
           'components', coalesce((
             SELECT jsonb_object_agg(comp.name, comp.value)
             FROM jarvis.components comp
             WHERE comp.tenant_id=$1 AND comp.entity_id=n.entity_id
           ), '{}'::jsonb),
           'edges', coalesce((
             SELECT jsonb_object_agg(edge_grp.relationship, edge_grp.targets)
             FROM (
               SELECT
                 ed.relationship,
                 jsonb_agg(ed.target ORDER BY ${creationOrder("target")}) AS targets
               FROM jarvis.edges ed
               JOIN jarvis.entities target
                 ON target.tenant_id=ed.tenant_id AND target.id=ed.target
               WHERE ed.tenant_id=$1 AND ed.source=n.entity_id
               GROUP BY ed.relationship
             ) edge_grp
           ), '{}'::jsonb)
         )
         ELSE NULL
       END
     FROM numbered n
     LEFT JOIN jarvis.entities e
       ON e.tenant_id=$1 AND e.id=n.entity_id
     ORDER BY n.entity_id, n.seq`;

/** Write buffered history rows, sequenced per entity under the entity row locks. */
async function recordHistory(
  scope: TenantScope,
  entries: HistoryWrites,
): Promise<void> {
  const q = tenantQuery(scope);

  if (!entries.length) {
    return;
  }

  // Stable sort keeps same-entity rows in input order; the SQL ordinal
  // preserves that order when allocating contiguous per-entity sequences.
  const sorted = [...entries].sort((a, b) =>
    compareUtf16(a.entityId, b.entityId),
  );
  const lockIds = [...new Set(sorted.map((entry) => entry.entityId))];

  await lockEntityRows(scope, lockIds);
  await q(recordHistorySql, [
    sorted.map((entry) => entry.entityId),
    sorted.map((entry) => entry.txId),
    sorted.map((entry) => entry.command ?? null),
    sorted.map((entry) => JSON.stringify(entry.ops)),
    sorted.map((entry) => Boolean(entry.forceSnapshot)),
    sorted.map((entry) => entry.checkpointEvery ?? 0),
    sorted.map((entry) =>
      entry.snapshotOverride ? JSON.stringify(entry.snapshotOverride) : null,
    ),
  ]);
}

/** Read one entity's history, newest first. */
async function readHistory(
  scope: TenantScope,
  entityId: EntityId,
  options: HistoryReadOptions,
) {
  const q = tenantQuery(scope);
  const limit = options?.limit ?? 50;
  const args: unknown[] = [entityId];
  let seqFilter = "";

  if (options?.beforeSequence !== undefined) {
    args.push(options.beforeSequence);
    seqFilter = ` AND sequence < $${args.length + 1}`;
  }

  args.push(limit);
  const { rows } = await q(
    `SELECT
       id::text,
       entity_id AS "entityId",
       tx_id AS "txId",
       actor_id AS "actorId",
       command,
       sequence,
       ops,
       snapshot,
       created_at::text AS "createdAt"
     FROM jarvis.entity_history
     WHERE tenant_id=$1 AND entity_id=$2${seqFilter}
     ORDER BY sequence DESC
     LIMIT $${args.length + 1}`,
    args,
  );
  return rows.map((row) => ({
    id: row.id as string,
    entityId: row.entityId as EntityId,
    txId: row.txId as string,
    actorId: row.actorId as EntityId,
    ...(row.command !== null ? { command: row.command as string } : {}),
    sequence: Number(row.sequence),
    ops: row.ops as EntityHistoryOp[],
    ...(row.snapshot !== null
      ? { snapshot: row.snapshot as Record<string, unknown> }
      : {}),
    createdAt: row.createdAt as string,
  }));
}

/**
 * Audit history storage: sequenced writes under an entity row lock, and the paged read.
 * @param scope - Transaction client and tenant.
 * @returns The history methods.
 */
export function historyStorage(
  scope: TenantScope,
): Pick<StorageTransaction, "recordHistory" | "readHistory"> {
  return {
    recordHistory: (entries) => recordHistory(scope, entries),
    readHistory: (entityId, options) => readHistory(scope, entityId, options),
  };
}
