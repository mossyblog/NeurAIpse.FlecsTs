import { randomUUID } from "node:crypto";
import type { EntityId } from "../contracts/context";
import { StorageConflict } from "../ecs/errors";
import type {
  HydratedEntitySnapshot,
  StorageTransaction,
} from "../ecs/storage";

type LoadEntitiesOptions = Parameters<StorageTransaction["loadEntities"]>[1];
import { creationOrder, tenantQuery } from "./tenant-query";
import type { TenantScope } from "./tenant-query";

async function findNamedEntity(
  scope: TenantScope,
  name: string,
  parent?: EntityId,
): Promise<EntityId | undefined> {
  const q = tenantQuery(scope);
  // Keep equality predicates indexable for both root and nested scopes.
  const byParent = parent === undefined ? "parent_id IS NULL" : "parent_id=$3";
  const { rows } = await q(
    `SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND name=$2 AND ${byParent}`,
    parent === undefined ? [name] : [name, parent],
  );
  return rows[0]?.id as EntityId | undefined;
}

async function createNamedEntityRow(
  scope: TenantScope,
  name: string,
  parent?: EntityId,
): Promise<{ id: EntityId; created: boolean }> {
  const q = tenantQuery(scope);
  const existing = await findNamedEntity(scope, name, parent);

  if (existing) {
    return { id: existing, created: false };
  }

  const id = randomUUID();
  const result = await q(
    `INSERT INTO jarvis.entities (tenant_id,id,name,parent_id)
     VALUES ($1,$2,$3,$4)
     ON CONFLICT (tenant_id,parent_id,name) WHERE name IS NOT NULL DO NOTHING`,
    [id, name, parent ?? null],
  );

  if (result.rowCount) {
    return { id, created: true };
  }

  const winner = await findNamedEntity(scope, name, parent);

  if (!winner) {
    throw StorageConflict.race(
      "named entity upsert lost its race but found no winner",
    );
  }

  return { id: winner, created: false };
}

async function deleteEntityRow(
  scope: TenantScope,
  id: EntityId,
  guarded: readonly EntityId[],
): Promise<void> {
  const q = tenantQuery(scope);
  const result = await q(
    `WITH RECURSIVE subtree(id) AS (
       SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND id=$2
       UNION
       SELECT child.id FROM jarvis.entities child JOIN subtree parent
         ON child.tenant_id=$1 AND child.parent_id=parent.id
     )
     DELETE FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 AND NOT EXISTS (
       SELECT 1 FROM subtree WHERE NOT (id=ANY($3::uuid[]))
     )`,
    [id, guarded],
  );

  if (!result.rowCount) {
    throw StorageConflict.race("entity hierarchy changed during destruction");
  }
}

/**
 * Entity row storage: identity, name, archive state, existence and deletion.
 * @param scope - Transaction client and tenant.
 * @returns The entity row methods.
 */
export function entityStorage(
  scope: TenantScope,
): Pick<
  StorageTransaction,
  | "findNamedEntity"
  | "getEntityName"
  | "setEntityName"
  | "createNamedEntity"
  | "createEntity"
  | "archiveEntity"
  | "restoreEntity"
  | "isArchived"
  | "deleteEntity"
  | "entityExists"
> {
  const q = tenantQuery(scope);
  return {
    findNamedEntity: (name, parent) => findNamedEntity(scope, name, parent),
    createNamedEntity: (name, parent) =>
      createNamedEntityRow(scope, name, parent),
    deleteEntity: (id, guarded) => deleteEntityRow(scope, id, guarded),
    async getEntityName(id) {
      const { rows } = await q(
        "SELECT name FROM jarvis.entities WHERE tenant_id=$1 AND id=$2",
        [id],
      );
      return (rows[0]?.name ?? undefined) as string | undefined;
    },
    async setEntityName(id, name) {
      await q(
        "UPDATE jarvis.entities SET name=$3 WHERE tenant_id=$1 AND id=$2",
        [id, name],
      );
    },
    async createEntity(suppliedId) {
      const id = suppliedId ?? randomUUID();
      await q("INSERT INTO jarvis.entities (tenant_id,id) VALUES ($1,$2)", [
        id,
      ]);
      return id;
    },
    async archiveEntity(id) {
      const result = await q(
        `UPDATE jarvis.entities SET archived_at = now()
         WHERE tenant_id=$1 AND id=$2 AND archived_at IS NULL`,
        [id],
      );
      return !!result.rowCount;
    },
    async restoreEntity(id) {
      const result = await q(
        `UPDATE jarvis.entities SET archived_at = NULL
         WHERE tenant_id=$1 AND id=$2 AND archived_at IS NOT NULL`,
        [id],
      );
      return !!result.rowCount;
    },
    async isArchived(id) {
      const { rows } = await q(
        `SELECT archived_at IS NOT NULL AS archived
         FROM jarvis.entities WHERE tenant_id=$1 AND id=$2`,
        [id],
      );
      return rows[0]?.archived === true;
    },
    async entityExists(id) {
      return !!(
        await q("SELECT 1 FROM jarvis.entities WHERE tenant_id=$1 AND id=$2", [
          id,
        ])
      ).rowCount;
    },
  };
}

async function readTypeEntries(scope: TenantScope, id: EntityId) {
  const q = tenantQuery(scope);
  const { rows } = await q(
    `SELECT 'tag' AS kind, name, NULL::uuid AS target FROM jarvis.tags WHERE tenant_id=$1 AND entity_id=$2
     UNION ALL SELECT 'component', name, NULL::uuid FROM jarvis.components WHERE tenant_id=$1 AND entity_id=$2
     UNION ALL SELECT 'relationship', relationship, target FROM jarvis.edges WHERE tenant_id=$1 AND source=$2
     UNION ALL SELECT 'componentPair', component, target FROM jarvis.pair_values WHERE tenant_id=$1 AND source=$2
     UNION ALL SELECT 'relationship', 'ChildOf', parent_id FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 AND parent_id IS NOT NULL
     UNION ALL SELECT 'name', NULL, NULL::uuid FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 AND name IS NOT NULL`,
    [id],
  );
  return rows.map((row) =>
    row.kind === "name"
      ? { kind: "name" as const }
      : {
          kind: row.kind,
          name: row.name,
          ...(row.target ? { target: row.target } : {}),
        },
  );
}

async function loadEntitySnapshots(
  scope: TenantScope,
  ids: readonly EntityId[],
  options?: LoadEntitiesOptions,
): Promise<HydratedEntitySnapshot[]> {
  const q = tenantQuery(scope);
  const unique = [...new Set(ids)];

  if (!unique.length) {
    return [];
  }

  const compFilter = options?.components ?? null;
  const relFilter = options?.relationships ?? null;
  const { rows } = await q(
    `SELECT
       e.id,
       e.name,
       e.parent_id AS "parentId",
       e.archived_at::text AS "archivedAt",
       coalesce((
         SELECT array_agg(t.name ORDER BY t.name COLLATE "C")
         FROM jarvis.tags t
         WHERE t.tenant_id=$1 AND t.entity_id=e.id
       ), ARRAY[]::text[]) AS tags,
       coalesce((
         SELECT jsonb_object_agg(comp.name, comp.value)
         FROM jarvis.components comp
         WHERE comp.tenant_id=$1 AND comp.entity_id=e.id
           AND ($3::text[] IS NULL OR comp.name = ANY($3::text[]))
       ), '{}'::jsonb) AS components,
       coalesce((
         SELECT jsonb_object_agg(edge_grp.relationship, edge_grp.targets)
         FROM (
           SELECT
             ed.relationship,
             jsonb_agg(ed.target ORDER BY ${creationOrder("target")}) AS targets
           FROM jarvis.edges ed
           JOIN jarvis.entities target
             ON target.tenant_id=ed.tenant_id AND target.id=ed.target
           WHERE ed.tenant_id=$1 AND ed.source=e.id
             AND ($4::text[] IS NULL OR ed.relationship = ANY($4::text[]))
           GROUP BY ed.relationship
         ) edge_grp
       ), '{}'::jsonb) AS edges
     FROM jarvis.entities e
     WHERE e.tenant_id=$1 AND e.id = ANY($2::uuid[])
     ORDER BY ${creationOrder("e")}`,
    [unique, compFilter, relFilter],
  );
  return rows.map((row) => ({
    id: row.id as EntityId,
    name: (row.name as string | null) ?? null,
    parentId: (row.parentId as EntityId | null) ?? null,
    archivedAt: (row.archivedAt as string | null) ?? null,
    tags: (row.tags as string[]) ?? [],
    components: (row.components as Record<string, unknown>) ?? {},
    edges: (row.edges as Record<string, EntityId[]>) ?? {},
  }));
}

/**
 * Entity shape reads: the stored types of one entity and bulk hydration.
 * @param scope - Transaction client and tenant.
 * @returns The shape read methods.
 */
export function entityShapeStorage(
  scope: TenantScope,
): Pick<StorageTransaction, "typeEntries" | "loadEntities"> {
  return {
    typeEntries: (id) => readTypeEntries(scope, id),
    loadEntities: (ids, options) => loadEntitySnapshots(scope, ids, options),
  };
}
