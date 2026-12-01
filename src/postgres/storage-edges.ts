import type { EntityId } from "../contracts/context";
import { childOfName, isAName } from "../ecs/definition";
import { InvariantError } from "../ecs/errors";
import type { StorageTransaction } from "../ecs/storage";
import type { HierarchyStorage } from "./storage-hierarchy";
import { creationOrder } from "./query";
import { tenantQuery } from "./tenant-query";
import type { TenantScope } from "./tenant-query";

function assertOrderedIsATargets(
  relationship: string,
  rows: readonly { target: EntityId; creation_ordinal: unknown }[],
): EntityId[] {
  if (
    relationship === isAName &&
    rows.filter((row) => row.creation_ordinal === null).length > 1
  ) {
    throw new InvariantError("ambiguous legacy IsA ordering");
  }

  return rows.map((row) => row.target);
}

/** Targets of `relationship` from `id` whose source carries every required tag, in creation order. */
async function matchTargets(
  scope: TenantScope,
  id: EntityId,
  requiredTags: readonly string[],
  relationship: string,
): Promise<EntityId[]> {
  const q = tenantQuery(scope);
  const tags = [...new Set(requiredTags)];

  if (relationship === childOfName) {
    const { rows } = await q(
      tags.length
        ? `SELECT e.parent_id AS target
               FROM jarvis.entities AS e
               WHERE e.tenant_id=$1 AND e.id=$2 AND e.parent_id IS NOT NULL
                 AND (
                   SELECT count(DISTINCT t.name)
                   FROM jarvis.tags AS t
                   WHERE t.tenant_id=$1 AND t.entity_id=e.id AND t.name=ANY($3::text[])
                 ) = $4`
        : `SELECT parent_id AS target
               FROM jarvis.entities
               WHERE tenant_id=$1 AND id=$2 AND parent_id IS NOT NULL`,
      tags.length ? [id, tags, tags.length] : [id],
    );
    return rows.map((row) => row.target);
  }

  const { rows } = await q(
    tags.length
      ? `SELECT edge.target, target.creation_ordinal
             FROM jarvis.edges AS edge
             JOIN jarvis.entities AS target
               ON target.tenant_id=edge.tenant_id AND target.id=edge.target
             WHERE edge.tenant_id=$1 AND edge.source=$2 AND edge.relationship=$3
               AND (
                 SELECT count(DISTINCT t.name)
                 FROM jarvis.tags AS t
                 WHERE t.tenant_id=$1 AND t.entity_id=edge.source AND t.name=ANY($4::text[])
               ) = $5
             ORDER BY ${creationOrder("target")}`
      : `SELECT edge.target, target.creation_ordinal
             FROM jarvis.edges AS edge
             JOIN jarvis.entities AS target
               ON target.tenant_id=edge.tenant_id AND target.id=edge.target
             WHERE edge.tenant_id=$1 AND edge.source=$2 AND edge.relationship=$3
             ORDER BY ${creationOrder("target")}`,
    tags.length ? [id, relationship, tags, tags.length] : [id, relationship],
  );
  return assertOrderedIsATargets(relationship, rows);
}

async function hasEdgeRow(
  scope: TenantScope,
  source: EntityId,
  rel: string,
  target: EntityId,
): Promise<boolean> {
  const q = tenantQuery(scope);

  if (rel === childOfName) {
    return !!(
      await q(
        "SELECT 1 FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 AND parent_id=$3",
        [source, target],
      )
    ).rowCount;
  }

  return !!(
    await q(
      "SELECT 1 FROM jarvis.edges WHERE tenant_id=$1 AND source=$2 AND relationship=$3 AND target=$4",
      [source, rel, target],
    )
  ).rowCount;
}

async function listTargets(
  scope: TenantScope,
  source: EntityId,
  rel: string,
): Promise<EntityId[]> {
  const q = tenantQuery(scope);

  if (rel === childOfName) {
    const { rows } = await q(
      "SELECT parent_id FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 AND parent_id IS NOT NULL",
      [source],
    );
    return rows.map((row) => row.parent_id);
  }

  const { rows } = await q(
    `SELECT edge.target, target.creation_ordinal FROM jarvis.edges AS edge
     JOIN jarvis.entities AS target ON target.tenant_id=edge.tenant_id AND target.id=edge.target
     WHERE edge.tenant_id=$1 AND edge.source=$2 AND edge.relationship=$3
     ORDER BY ${creationOrder("target")}`,
    [source, rel],
  );
  return assertOrderedIsATargets(rel, rows);
}

/**
 * Relationship storage. ChildOf lives in the parent column, so its writes go through the
 * hierarchy; every other relationship is an edge row.
 * @param scope - Transaction client and tenant.
 * @param hierarchy - The ChildOf writes.
 * @returns The edge methods.
 */
export function edgeStorage(
  scope: TenantScope,
  hierarchy: Pick<HierarchyStorage, "reparent" | "detach">,
): Pick<
  StorageTransaction,
  "matchTargets" | "addEdge" | "removeEdge" | "hasEdge" | "targets"
> {
  const q = tenantQuery(scope);

  return {
    matchTargets: (id, requiredTags, relationship) =>
      matchTargets(scope, id, requiredTags, relationship),
    async addEdge(source, rel, target) {
      if (rel === childOfName) {
        await hierarchy.reparent(source, target);
        return;
      }

      await q(
        "INSERT INTO jarvis.edges (tenant_id,source,relationship,target) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        [source, rel, target],
      );
    },
    async removeEdge(source, rel, target) {
      if (rel === childOfName) {
        await hierarchy.detach(source, target);
        return;
      }

      await q(
        "DELETE FROM jarvis.edges WHERE tenant_id=$1 AND source=$2 AND relationship=$3 AND target=$4",
        [source, rel, target],
      );
    },
    hasEdge: (source, rel, target) => hasEdgeRow(scope, source, rel, target),
    targets: (source, rel) => listTargets(scope, source, rel),
  };
}
