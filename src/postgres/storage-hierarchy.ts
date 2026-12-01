import { StorageConflict, ValidationError } from "../ecs/errors";
import type { EntityId } from "../contracts/context";
import type { StorageTransaction } from "../ecs/storage";
import { creationOrder, lockEntityRows, tenantQuery } from "./tenant-query";
import type { TenantScope } from "./tenant-query";

/** Deepest ChildOf ancestor chain a reparent will walk before refusing. */
export const maxChildOfDepth = 10_000;
/** Lock-and-recheck passes before a reparent gives up as a retryable conflict. */
const maxLockRounds = 8;

/** ChildOf storage: the parent column, its cycle-safe writes and the children read. */
export type HierarchyStorage = Pick<StorageTransaction, "childIds"> & {
  reparent(child: EntityId, parent: EntityId): Promise<boolean>;
  detach(child: EntityId, parent: EntityId): Promise<void>;
};

/**
 * Read the ancestor chain of an entity, itself first, in one recursive query.
 * Each hop is a LATERAL primary-key probe: a plain join lets the planner
 * hash-scan the whole tenant per hop when table statistics are stale.
 * @param start - Entity whose chain to read.
 * @returns The chain ids, and whether the depth bound cut the walk short.
 */
async function ancestorChain(scope: TenantScope, start: EntityId) {
  const q = tenantQuery(scope);
  const { rows } = await q(
    `WITH RECURSIVE chain(id, parent_id, depth) AS (
         SELECT id, parent_id, 1 FROM jarvis.entities
           WHERE tenant_id=$1 AND id=$2
         UNION ALL
         SELECT e.id, e.parent_id, chain.depth + 1
           FROM chain CROSS JOIN LATERAL (
             SELECT id, parent_id FROM jarvis.entities
               WHERE tenant_id=$1 AND id=chain.parent_id LIMIT 1
           ) e
           WHERE chain.depth < $3
       )
       SELECT id, parent_id, depth FROM chain ORDER BY depth`,
    [start, maxChildOfDepth],
  );
  const last = rows[rows.length - 1];

  return {
    ids: rows.map((row) => row.id as EntityId),
    truncated:
      !!last && last.parent_id !== null && last.depth >= maxChildOfDepth,
  };
}

/**
 * Move an entity under a new parent without ever closing a ChildOf loop.
 * READ COMMITTED lets two reparents each see the other's edge as absent, so
 * the child and the whole new-parent ancestor chain are row-locked (in id
 * order, so lockers queue instead of deadlocking) and the chain is re-read
 * under those locks before the cycle check and the write.
 * @param child - Entity being reparented.
 * @param parent - Requested parent.
 * @returns A promise resolving, once the parent is set, to whether it changed.
 */
async function reparent(
  scope: TenantScope,
  child: EntityId,
  parent: EntityId,
): Promise<boolean> {
  const q = tenantQuery(scope);
  const locked = new Set<EntityId>([child]);

  for (let round = 0; round < maxLockRounds; round++) {
    const chain = await ancestorChain(scope, parent);

    if (chain.truncated) {
      throw new ValidationError("ChildOf depth limit exceeded");
    }

    if (!chain.ids.length) {
      throw new ValidationError("invalid ChildOf parent");
    }

    const unlocked = chain.ids.filter((id) => !locked.has(id));

    if (!unlocked.length) {
      if (chain.ids.includes(child) || child === parent) {
        throw new ValidationError("invalid ChildOf parent");
      }

      // The CTE locks the child row and reads its current parent, so the report of
      // whether the parent changed cannot be stale.
      const result = await q(
        `WITH current AS (
             SELECT parent_id FROM jarvis.entities
             WHERE tenant_id=$1 AND id=$2 FOR NO KEY UPDATE
           )
           UPDATE jarvis.entities e SET parent_id=$3
           FROM current
           WHERE e.tenant_id=$1 AND e.id=$2
           RETURNING current.parent_id AS previous`,
        [child, parent],
      );

      if (!result.rowCount) {
        throw new ValidationError("invalid ChildOf parent");
      }

      return result.rows[0]?.previous !== parent;
    }

    for (const id of unlocked) {
      locked.add(id);
    }

    await lockEntityRows(scope, [...locked]);
  }

  // Concurrent reparents keep extending the chain: retry as a conflict.
  throw StorageConflict.race(
    "ChildOf ancestor chain kept changing while locking",
  );
}

async function detach(scope: TenantScope, child: EntityId, parent: EntityId) {
  const q = tenantQuery(scope);
  await q(
    "UPDATE jarvis.entities SET parent_id=NULL WHERE tenant_id=$1 AND id=$2 AND parent_id=$3",
    [child, parent],
  );
}

/**
 * Bind the ChildOf storage to a tenant.
 * @param scope - Transaction client and tenant.
 * @returns The children read plus the reparent and detach writes the edge storage and the batch flush share.
 */
export function hierarchyStorage(scope: TenantScope): HierarchyStorage {
  const q = tenantQuery(scope);
  return {
    async childIds(parent) {
      const { rows } = await q(
        `SELECT e.id FROM jarvis.entities e WHERE e.tenant_id=$1 AND e.parent_id=$2 ORDER BY ${creationOrder("e")}`,
        [parent],
      );
      return rows.map((row) => row.id);
    },
    reparent: (child, parent) => reparent(scope, child, parent),
    detach: (child, parent) => detach(scope, child, parent),
  };
}
