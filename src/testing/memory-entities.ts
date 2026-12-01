import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../contracts/context";
import { EntityPathConflictError, StorageConflict } from "../ecs/errors";
import type {
  EntityHistoryEntry,
  HydratedEntitySnapshot,
  StorageTransaction,
} from "../ecs/storage";
import { applyMemoryBatch } from "./memory-batch";
import type { MemoryRow as Row } from "./memory-query";
import { markDeletedReceipts, type Receipt } from "./memory-receipts";

export type Rows = Map<string, Row>;
export type RowOf = (id: string) => Row;
export type GrantCheck = (id: string, permission: string) => boolean;

/** Materialize a cloned `HydratedEntitySnapshot` for one entity row, optionally filtered. */
function hydrateMemoryRow(
  rows: Rows,
  id: string,
  item: Row,
  compSet?: ReadonlySet<string>,
  relSet?: ReadonlySet<string>,
): HydratedEntitySnapshot {
  const components: Record<string, unknown> = {};

  for (const [key, value] of item.values) {
    if (!key.startsWith("[") && (!compSet || compSet.has(key))) {
      components[key] = structuredClone(value);
    }
  }

  const edges: Record<string, string[]> = {};

  for (const [rel, targets] of item.edges) {
    if (!relSet || relSet.has(rel)) {
      edges[rel] = [...rows.keys()].filter((candidate) =>
        targets.has(candidate),
      );
    }
  }

  return {
    id,
    name: item.name ?? null,
    parentId: item.parent ?? null,
    archivedAt: item.archivedAt ?? null,
    tags: [...item.tags].sort(),
    components,
    edges,
  };
}

/** Named entity resolution, entity creation, child listing, and resource grant checks. */
export function namedEntityMethods(
  rows: Rows,
  row: RowOf,
  granted: GrantCheck,
  nextOrdinal: () => number,
) {
  return {
    async createNamedEntity(name, parent) {
      if (parent !== undefined) {
        row(parent);
      }

      const existing = await this.findNamedEntity(name, parent);

      if (existing) {
        return { id: existing, created: false };
      }

      const id = await this.createEntity();
      Object.assign(row(id), { name, parent });
      return { id, created: true };
    },
    async findNamedEntity(name, parent) {
      return [...rows].find(
        ([, data]) => data.name === name && data.parent === parent,
      )?.[0];
    },
    async getEntityName(id) {
      return rows.get(id)?.name;
    },
    async setEntityName(id, name) {
      const entity = row(id);
      const duplicate =
        name === null
          ? undefined
          : await this.findNamedEntity(name, entity.parent);

      if (duplicate && duplicate !== id) {
        throw new EntityPathConflictError();
      }

      if (name === null) {
        delete entity.name;
      } else {
        entity.name = name;
      }
    },
    async childIds(parent) {
      return [...rows]
        .filter(([, data]) => data.parent === parent)
        .map(([id]) => id);
    },
    hasResourceAccess: async (id, permission) =>
      rows.has(id) && granted(id, permission),
    async createEntity(suppliedId) {
      const id = suppliedId ?? randomUUID();

      if (rows.has(id)) {
        throw StorageConflict.race("entity already exists");
      }

      rows.set(id, {
        ordinal: nextOrdinal(),
        tags: new Set(),
        values: new Map(),
        edges: new Map(),
      });
      return id;
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

/** Bulk hydration, flush batch execution, and archival state transitions. */
export function snapshotMethods(rows: Rows, row: RowOf) {
  return {
    async loadEntities(ids, options) {
      const compSet = options?.components
        ? new Set(options.components)
        : undefined;
      const relSet = options?.relationships
        ? new Set(options.relationships)
        : undefined;
      const snapshots: HydratedEntitySnapshot[] = [];

      for (const id of [...new Set(ids)]) {
        const item = rows.get(id);

        if (item) {
          snapshots.push(hydrateMemoryRow(rows, id, item, compSet, relSet));
        }
      }

      return snapshots;
    },
    flushBatch: applyMemoryBatch,
    async archiveEntity(id) {
      const entity = row(id);

      if (entity.archivedAt !== undefined) {
        return false;
      }

      entity.archivedAt = new Date().toISOString();
      return true;
    },
    async restoreEntity(id) {
      const entity = row(id);

      if (entity.archivedAt === undefined) {
        return false;
      }

      delete entity.archivedAt;
      return true;
    },
    async isArchived(id) {
      return rows.get(id)?.archivedAt !== undefined;
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

/** Entity audit history recording with periodic snapshots and reverse-sequence pagination. */
export function historyMethods(
  rows: Rows,
  historyMap: Map<string, EntityHistoryEntry[]>,
  ctx: VerifiedTenantContext,
  nextHistoryId: () => string,
) {
  return {
    async recordHistory(entries) {
      for (const entry of entries) {
        const list = historyMap.get(entry.entityId) ?? [];
        const sequence = (list.at(-1)?.sequence ?? 0) + 1;
        const every = entry.checkpointEvery ?? 0;
        const shouldSnapshot =
          Boolean(entry.snapshotOverride) ||
          Boolean(entry.forceSnapshot) ||
          sequence === 1 ||
          (every > 0 && sequence % every === 0);
        let snapshot = entry.snapshotOverride
          ? structuredClone(entry.snapshotOverride)
          : undefined;

        if (!snapshot && shouldSnapshot) {
          const current = rows.get(entry.entityId);

          if (current) {
            snapshot = hydrateMemoryRow(rows, entry.entityId, current);
          }
        }

        list.push({
          id: nextHistoryId(),
          entityId: entry.entityId,
          txId: entry.txId,
          actorId: ctx.actorId,
          ...(entry.command !== undefined ? { command: entry.command } : {}),
          sequence,
          ops: structuredClone(entry.ops),
          ...(snapshot !== undefined ? { snapshot } : {}),
          createdAt: new Date().toISOString(),
        });
        historyMap.set(entry.entityId, list);
      }
    },
    async readHistory(entityId, options) {
      const list = historyMap.get(entityId) ?? [];
      const limit = options?.limit ?? 50;
      return [...list]
        .reverse()
        .filter(
          (entry) =>
            options?.beforeSequence === undefined ||
            entry.sequence < options.beforeSequence,
        )
        .slice(0, limit)
        .map((entry) => structuredClone(entry));
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

async function deleteEntitySubtree(
  rows: Rows,
  receipts: Map<string, Receipt>,
  childIds: (parent: string) => Promise<string[]>,
  id: string,
  guarded: readonly string[],
): Promise<void> {
  if (!rows.has(id)) {
    throw StorageConflict.race("entity hierarchy changed during destruction");
  }

  const subtree = new Set([id]);

  for (const entity of subtree) {
    if (!guarded.includes(entity)) {
      throw StorageConflict.race("entity hierarchy changed during destruction");
    }

    for (const child of await childIds(entity)) {
      subtree.add(child);
    }
  }

  for (const entity of subtree) {
    rows.delete(entity);
  }

  markDeletedReceipts(receipts, subtree);

  for (const data of rows.values()) {
    for (const targets of data.edges.values()) {
      for (const entity of subtree) {
        targets.delete(entity);
      }
    }

    for (const key of data.values.keys()) {
      if (
        key.startsWith("[") &&
        subtree.has((JSON.parse(key) as [string, string])[1])
      ) {
        data.values.delete(key);
      }
    }
  }
}

/** Entity destruction, existence checks, and tag membership reads/writes. */
export function entityMethods(
  rows: Rows,
  receipts: Map<string, Receipt>,
  row: RowOf,
) {
  return {
    async deleteEntity(id, guarded) {
      await deleteEntitySubtree(
        rows,
        receipts,
        (parent) => this.childIds(parent),
        id,
        guarded,
      );
    },
    async entityExists(id) {
      return rows.has(id);
    },
    async addTag(id, tag) {
      const tags = row(id).tags;
      const added = !tags.has(tag);
      tags.add(tag);
      return added;
    },
    async hasTag(id, tag) {
      return rows.get(id)?.tags.has(tag) ?? false;
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}
