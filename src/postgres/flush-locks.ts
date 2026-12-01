import type { PoolClient } from "pg";
import type { EntityId } from "../contracts/context";
import { ValidationError } from "../ecs/errors";
import { byEntityThenName, compareUtf16 } from "../ecs/shared";

/** What a flush batch needs from its transaction: tenant-scoped SQL and ChildOf moves. */
export type FlushBatchDeps = Readonly<{
  /** Transaction client; every statement runs with the tenant as `$1`. */
  client: PoolClient;
  tenant: string;
  /** Move `child` under `parent`; resolves to whether its parent really changed. */
  reparent: (child: EntityId, parent: EntityId) => Promise<boolean>;
  /** Clear `child`'s parent only if it is currently `parent`. */
  detach: (child: EntityId, parent: EntityId) => Promise<void>;
}>;

/** Entity-scoped named key for tags and components. */
export type TagRow = Readonly<{ entityId: EntityId; name: string }>;

/** Source-key-target triple key for edges and pair values. */
export type TripleKey = Readonly<{
  source: EntityId;
  key: string;
  target: EntityId;
}>;

/** Bind SQL statements to the transaction's tenant as `$1`. */
export const scopedQuery =
  (deps: FlushBatchDeps) => (sql: string, args: unknown[]) =>
    deps.client.query(sql, [deps.tenant, ...args]);

/**
 * Reject a batch of new entities whose parents form a loop among themselves.
 * @param items - New entities with their parents.
 */
export function assertBatchAcyclic(
  items: readonly Readonly<{ id: EntityId; parentId: EntityId }>[],
): void {
  const parentOf = new Map(items.map((item) => [item.id, item.parentId]));
  const settled = new Set<EntityId>();

  for (const item of items) {
    const path = new Set<EntityId>();

    for (
      let node: EntityId | undefined = item.id;
      node !== undefined && !settled.has(node);
      node = parentOf.get(node)
    ) {
      if (path.has(node)) {
        throw new ValidationError("invalid ChildOf parent");
      }

      path.add(node);
    }

    for (const node of path) {
      settled.add(node);
    }
  }
}

/** Deduplicate sorted `(entityId, name)` rows while preserving deterministic UTF-16 order. */
export function uniqueEntityNamed(items: readonly TagRow[]): TagRow[] {
  const sorted = [...items].sort(byEntityThenName);
  const result: TagRow[] = [];

  for (const item of sorted) {
    const prev = result.at(-1);

    if (!prev || prev.entityId !== item.entityId || prev.name !== item.name) {
      result.push(item);
    }
  }

  return result;
}

/** Pre-lock existing `(entity_id, name)` rows in deterministic PK order before multi-row writes. */
export async function lockEntityNamedRows(
  deps: FlushBatchDeps,
  table: "tags" | "components",
  items: readonly TagRow[],
  lockMode: "FOR UPDATE" | "FOR NO KEY UPDATE",
): Promise<void> {
  const q = scopedQuery(deps);
  const sql =
    table === "tags"
      ? `WITH batch AS (
           SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name
         )
         SELECT t.entity_id, t.name
         FROM jarvis.tags t
         JOIN batch
           ON t.tenant_id=$1
           AND t.entity_id = batch.entity_id
           AND t.name = batch.name
         ORDER BY t.entity_id, t.name COLLATE "C"
         ${lockMode}`
      : `WITH batch AS (
           SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS name
         )
         SELECT comp.entity_id, comp.name
         FROM jarvis.components comp
         JOIN batch
           ON comp.tenant_id=$1
           AND comp.entity_id = batch.entity_id
           AND comp.name = batch.name
         ORDER BY comp.entity_id, comp.name COLLATE "C"
         ${lockMode}`;
  await q(sql, [
    items.map((item) => item.entityId),
    items.map((item) => item.name),
  ]);
}

/** Deduplicate and sort `(source, key, target)` rows in deterministic UTF-16 order. */
export function uniqueTripleKeys(items: readonly TripleKey[]): TripleKey[] {
  const sorted = [...items].sort(
    (a, b) =>
      compareUtf16(a.source, b.source) ||
      compareUtf16(a.key, b.key) ||
      compareUtf16(a.target, b.target),
  );
  const result: TripleKey[] = [];

  for (const item of sorted) {
    const prev = result.at(-1);

    if (
      !prev ||
      prev.source !== item.source ||
      prev.key !== item.key ||
      prev.target !== item.target
    ) {
      result.push(item);
    }
  }

  return result;
}

/** Pre-lock existing `(source, key, target)` rows in deterministic PK order before multi-row writes. */
export async function lockTripleRows(
  deps: FlushBatchDeps,
  table: "pair_values" | "edges",
  items: readonly TripleKey[],
  lockMode: "FOR UPDATE" | "FOR NO KEY UPDATE",
): Promise<void> {
  const q = scopedQuery(deps);
  const sql =
    table === "pair_values"
      ? `WITH batch AS (
           SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS key_val, unnest($4::uuid[]) AS target
         )
         SELECT pair.source, pair.component, pair.target
         FROM jarvis.pair_values pair
         JOIN batch
           ON pair.tenant_id=$1
           AND pair.source = batch.source
           AND pair.component = batch.key_val
           AND pair.target = batch.target
         ORDER BY pair.source, pair.component COLLATE "C", pair.target
         ${lockMode}`
      : `WITH batch AS (
           SELECT unnest($2::uuid[]) AS source, unnest($3::text[]) AS key_val, unnest($4::uuid[]) AS target
         )
         SELECT edge.source, edge.relationship, edge.target
         FROM jarvis.edges edge
         JOIN batch
           ON edge.tenant_id=$1
           AND edge.source = batch.source
           AND edge.relationship = batch.key_val
           AND edge.target = batch.target
         ORDER BY edge.source, edge.relationship COLLATE "C", edge.target
         ${lockMode}`;
  await q(sql, [
    items.map((item) => item.source),
    items.map((item) => item.key),
    items.map((item) => item.target),
  ]);
}
