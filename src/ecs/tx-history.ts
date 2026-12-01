import { filterHistoryEntries, planHistoryRead } from "./history-read";
import type {
  EntityHistoryReadOptions,
  HistoryComponentFilter,
} from "./history-read";
import { resourceAccess } from "./tx-access";
import { internals } from "./transaction-internals";
import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type {
  EntityHistoryEntry,
  EntityHistoryOp,
  EntityHistoryWrite,
} from "./storage";
import type { Transaction } from "./transaction";

export type SnapshotConfig = Readonly<{
  mode: "diff-and-checkpoint" | "diff-only" | "off";
  checkpointEvery?: number;
}>;

type HistoryEntry = {
  ops: EntityHistoryOp[];
  forceSnapshot: boolean;
  snapshotOverride?: Readonly<Record<string, unknown>>;
};

/**
 * The history one attempt buffers until it finishes: ops per entity, and the identity (`txId`,
 * `command`, snapshot policy) the rows are written under. A read-only attempt records nothing.
 */
export class HistoryBuffer {
  readonly #entries = new Map<EntityId, HistoryEntry>();
  readonly #txId: string;
  readonly #command?: string;
  readonly #snapshots: SnapshotConfig;
  readonly #readOnly: boolean;

  constructor(
    txId: string,
    readOnly: boolean,
    command?: string,
    snapshots?: SnapshotConfig,
  ) {
    this.#txId = txId;
    this.#readOnly = readOnly;
    this.#command = command;
    this.#snapshots = snapshots ?? { mode: "off" };
  }

  /** Whether this attempt records history at all. */
  get enabled(): boolean {
    return !this.#readOnly && this.#snapshots.mode !== "off";
  }

  record(
    entityId: EntityId,
    op: EntityHistoryOp,
    options?: Readonly<{
      forceSnapshot?: boolean;
      snapshotOverride?: Readonly<Record<string, unknown>>;
    }>,
  ): void {
    if (!this.enabled) {
      return;
    }

    let entry = this.#entries.get(entityId);

    if (!entry) {
      entry = { ops: [], forceSnapshot: false };
      this.#entries.set(entityId, entry);
    }

    entry.ops.push(op);

    if (options?.forceSnapshot) {
      entry.forceSnapshot = true;
    }

    if (options?.snapshotOverride) {
      entry.snapshotOverride = options.snapshotOverride;
    }
  }

  /** The buffered entries as storage writes, or `undefined` when there is nothing to write. */
  pendingWrites(): EntityHistoryWrite[] | undefined {
    if (!this.enabled || this.#entries.size === 0) {
      return undefined;
    }

    const checkpointEvery =
      this.#snapshots.mode === "diff-and-checkpoint"
        ? (this.#snapshots.checkpointEvery ?? 10)
        : 0;
    return [...this.#entries.entries()].map(([entityId, entry]) => ({
      entityId,
      txId: this.#txId,
      ...(this.#command !== undefined ? { command: this.#command } : {}),
      ops: Object.freeze([...entry.ops]),
      ...(entry.forceSnapshot ? { forceSnapshot: true } : {}),
      checkpointEvery,
      ...(entry.snapshotOverride
        ? { snapshotOverride: entry.snapshotOverride }
        : {}),
    }));
  }

  clear(): void {
    this.#entries.clear();
  }
}

/**
 * Read immutable audit history entries for an entity (even after destruction), newest first.
 * @param tx - Transaction reading, inside one of its tracked operations.
 * @param filter - The component filter `restrictHistoryComponents` installed, if any.
 * @param target - Entity or identity whose history is read.
 * @param options - Page, field and permission options.
 * @returns Entries the actor may read; `[]` when the entity or its grant is hidden.
 */
export async function readEntityHistory(
  tx: Transaction,
  filter: HistoryComponentFilter | undefined,
  target: Parameters<Transaction["history"]>[0],
  options?: EntityHistoryReadOptions,
): Promise<EntityHistoryEntry[]> {
  let id: EntityId;

  if (typeof target === "string") {
    id = entityIdSchema.parse(target);
  } else {
    tx.valid(target);
    id = target.id;
  }

  const read = planHistoryRead(options, (item) =>
    tx.assertDefinition(item, "component"),
  );

  if (!(await tx.mayReadSource(id))) {
    return [];
  }

  if (
    read.permission !== undefined &&
    !(await resourceAccess(tx, id, read.permission))
  ) {
    return [];
  }

  return filterHistoryEntries(
    await tx[internals].reads.readHistory(id, read.page),
    id,
    read,
    filter,
    tx.hasRowFilter() ? (targetId) => tx.mayReadSource(targetId) : undefined,
  );
}

/**
 * Capture each entity's stored shape before a delete, for the history snapshot.
 * @param tx - Transaction whose gateway reads the entities.
 * @param ids - Entities about to be deleted.
 * @returns Their snapshots by id; missing entities are left out.
 */
export async function capturePreDeleteSnapshots(
  tx: Transaction,
  ids: readonly EntityId[],
): Promise<Map<EntityId, Readonly<Record<string, unknown>>>> {
  const snapshots = new Map<EntityId, Readonly<Record<string, unknown>>>();

  if (!ids.length) {
    return snapshots;
  }

  const hydrated = await tx[internals].reads.loadEntities(ids);

  for (const item of hydrated) {
    snapshots.set(item.id, {
      id: item.id,
      name: item.name,
      parentId: item.parentId,
      archivedAt: item.archivedAt,
      tags: [...item.tags],
      components: structuredClone(item.components),
      edges: structuredClone(item.edges),
    });
  }

  return snapshots;
}
