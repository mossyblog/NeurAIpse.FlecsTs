import type { EntityId } from "../contracts/context";
import { ValidationError } from "../ecs/errors";
import { byEntityThenName, compareUtf16 } from "../ecs/shared";
import type { StorageFlushBatch } from "../ecs/storage";
import {
  assertBatchAcyclic,
  lockEntityNamedRows,
  scopedQuery,
  uniqueEntityNamed,
  type FlushBatchDeps,
  type TagRow,
} from "./flush-locks";

type Created = NonNullable<StorageFlushBatch["createEntities"]>;
type ComponentWrite = NonNullable<StorageFlushBatch["setComponents"]>[number];

/** Write names for a set of entities in one statement, sorted by entity id. */
export async function setNames(
  deps: FlushBatchDeps,
  items: readonly Readonly<{ id: EntityId; name: string | null }>[],
): Promise<void> {
  const q = scopedQuery(deps);
  const sorted = [...items].sort((a, b) => compareUtf16(a.id, b.id));
  await q(
    `WITH batch AS (
       SELECT unnest($2::uuid[]) AS id, unnest($3::text[]) AS name
     )
     UPDATE jarvis.entities e SET name = batch.name
     FROM batch
     WHERE e.tenant_id=$1 AND e.id = batch.id`,
    [sorted.map((item) => item.id), sorted.map((item) => item.name)],
  );
}

/**
 * Insert new entities in creation order (D5), attach their parents in one statement, and set their
 * names. Only the updates that follow lock rows, and they run in deterministic UTF-16 id order.
 */
export async function createEntities(
  deps: FlushBatchDeps,
  items: Created,
): Promise<void> {
  const q = scopedQuery(deps);
  const sorted = [...items].sort((a, b) => compareUtf16(a.id, b.id));
  await q(
    `WITH batch AS (
       SELECT unnest($2::uuid[]) AS id, generate_subscripts($2::uuid[], 1) AS position
     )
     INSERT INTO jarvis.entities (tenant_id, id)
     SELECT $1, batch.id FROM batch ORDER BY batch.position`,
    [items.map((item) => item.id)],
  );
  const withParent = sorted.filter(
    (item): item is typeof item & { parentId: EntityId } =>
      item.parentId !== null,
  );

  if (withParent.length) {
    assertBatchAcyclic(withParent);
    const attached = await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS id, unnest($3::uuid[]) AS parent_id
       )
       UPDATE jarvis.entities e SET parent_id = batch.parent_id
       FROM batch
       WHERE e.tenant_id=$1 AND e.id = batch.id`,
      [
        withParent.map((item) => item.id),
        withParent.map((item) => item.parentId),
      ],
    );

    if (attached.rowCount !== withParent.length) {
      throw new ValidationError("invalid ChildOf parent");
    }
  }

  const named = sorted.filter((item) => item.name !== null);

  if (named.length) {
    await setNames(deps, named);
  }
}

/** Archive or restore entities, reporting only the ones that actually changed state. */
export async function transitionArchival(
  deps: FlushBatchDeps,
  ids: readonly EntityId[],
  archive: boolean,
): Promise<EntityId[]> {
  const q = scopedQuery(deps);
  const sorted = [...new Set(ids)].sort(compareUtf16);
  const { rows } = await q(
    archive
      ? `UPDATE jarvis.entities SET archived_at = now()
         WHERE tenant_id=$1 AND id = ANY($2::uuid[]) AND archived_at IS NULL
         RETURNING id`
      : `UPDATE jarvis.entities SET archived_at = NULL
         WHERE tenant_id=$1 AND id = ANY($2::uuid[]) AND archived_at IS NOT NULL
         RETURNING id`,
    [sorted],
  );
  return rows.map((row) => row.id as EntityId);
}

/** Remove or insert tags; an insert reports only the rows this statement created. */
export async function writeTags(
  deps: FlushBatchDeps,
  batch: StorageFlushBatch,
): Promise<TagRow[]> {
  const q = scopedQuery(deps);

  if (batch.removeTags?.length) {
    const removals = uniqueEntityNamed(batch.removeTags);

    if (removals.length > 1) {
      await lockEntityNamedRows(deps, "tags", removals, "FOR UPDATE");
    }

    await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name
       )
       DELETE FROM jarvis.tags t USING batch
       WHERE t.tenant_id=$1 AND t.entity_id = batch.entity_id AND t.name = batch.name`,
      [removals.map((item) => item.entityId), removals.map((i) => i.name)],
    );
  }

  if (!batch.addTags?.length) {
    return [];
  }

  const additions = [...batch.addTags].sort(byEntityThenName);
  const { rows } = await q(
    `WITH batch AS (
       SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name
     )
     INSERT INTO jarvis.tags (tenant_id, entity_id, name)
     SELECT $1, batch.entity_id, batch.name FROM batch
     ORDER BY batch.entity_id, batch.name COLLATE "C"
     ON CONFLICT DO NOTHING
     RETURNING entity_id, name`,
    [additions.map((item) => item.entityId), additions.map((i) => i.name)],
  );
  return rows.map((row) => ({
    entityId: row.entity_id as EntityId,
    name: row.name as string,
  }));
}

async function initializeComponentRows(
  deps: FlushBatchDeps,
  items: readonly ComponentWrite[],
): Promise<TagRow[]> {
  const q = scopedQuery(deps);
  const inits = [...items].sort(byEntityThenName);
  const { rows } = await q(
    `WITH batch AS (
       SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name, unnest($4::jsonb[]) AS value
     )
     INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
     SELECT $1, batch.entity_id, batch.name, batch.value FROM batch
     ORDER BY batch.entity_id, batch.name COLLATE "C"
     ON CONFLICT (tenant_id, entity_id, name) DO NOTHING
     RETURNING entity_id, name`,
    [
      inits.map((item) => item.entityId),
      inits.map((item) => item.name),
      inits.map((item) => JSON.stringify(item.value)),
    ],
  );
  return rows.map((row) => ({
    entityId: row.entity_id as EntityId,
    name: row.name as string,
  }));
}

async function upsertComponentRows(
  deps: FlushBatchDeps,
  sets: readonly ComponentWrite[],
): Promise<void> {
  const q = scopedQuery(deps);
  await q(
    `WITH batch AS (
       SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name, unnest($4::jsonb[]) AS value
     )
     INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
     SELECT $1, batch.entity_id, batch.name, batch.value FROM batch
     ORDER BY batch.entity_id, batch.name COLLATE "C"
     ON CONFLICT (tenant_id, entity_id, name) DO UPDATE SET value = excluded.value`,
    [
      sets.map((item) => item.entityId),
      sets.map((item) => item.name),
      sets.map((item) => JSON.stringify(item.value)),
    ],
  );
}

/** Remove, initialize (insert-if-absent), and upsert components in deterministic PK order. */
export async function writeComponents(
  deps: FlushBatchDeps,
  batch: StorageFlushBatch,
): Promise<TagRow[]> {
  const q = scopedQuery(deps);
  const removals = batch.removeComponents?.length
    ? uniqueEntityNamed(batch.removeComponents)
    : [];
  const sets = batch.setComponents?.length
    ? [...batch.setComponents].sort(byEntityThenName)
    : [];
  const lockedKeys = uniqueEntityNamed([
    ...removals,
    ...sets.map(({ entityId, name }) => ({ entityId, name })),
  ]);

  if (lockedKeys.length > 1) {
    await lockEntityNamedRows(
      deps,
      "components",
      lockedKeys,
      removals.length ? "FOR UPDATE" : "FOR NO KEY UPDATE",
    );
  }

  if (removals.length) {
    await q(
      `WITH batch AS (
         SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name
       )
       DELETE FROM jarvis.components comp USING batch
       WHERE comp.tenant_id=$1 AND comp.entity_id = batch.entity_id AND comp.name = batch.name`,
      [removals.map((item) => item.entityId), removals.map((i) => i.name)],
    );
  }

  const initialized = batch.initializeComponents?.length
    ? await initializeComponentRows(deps, batch.initializeComponents)
    : [];

  if (sets.length) {
    await upsertComponentRows(deps, sets);
  }

  return initialized;
}
