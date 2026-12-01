import { compareUtf16 } from "../ecs/shared";
import type { StorageFlushBatch, StorageFlushResult } from "../ecs/storage";
import { writeEdges, writePairs } from "./flush-edges";
import type { FlushBatchDeps } from "./flush-locks";
import {
  createEntities,
  setNames,
  transitionArchival,
  writeComponents,
  writeTags,
} from "./flush-writers";
import { lockEntityRows } from "./tenant-query";

export type { FlushBatchDeps } from "./flush-locks";

/**
 * Apply a flush batch in a fixed, deterministic order (creates, renames, archival, tags,
 * components, pairs, edges), pre-locking multi-row targets in deterministic primary-key UTF-16
 * order so concurrent batches acquire row locks in one sequence.
 * @param deps - Tenant-scoped SQL and ChildOf moves for this transaction.
 * @param batch - Dirty writes to apply.
 * @returns The inserts and archive/restore transitions that actually changed state.
 */
export async function flushBatch(
  deps: FlushBatchDeps,
  batch: StorageFlushBatch,
): Promise<StorageFlushResult> {
  if (batch.createEntities?.length) {
    await createEntities(deps, batch.createEntities);
  }

  const entityMutationIds = [
    ...new Set([
      ...(batch.renames?.map((item) => item.id) ?? []),
      ...(batch.archives ?? []),
      ...(batch.restores ?? []),
    ]),
  ].sort(compareUtf16);

  if (entityMutationIds.length > 1) {
    await lockEntityRows(deps, entityMutationIds);
  }

  if (batch.renames?.length) {
    await setNames(deps, batch.renames);
  }

  const archived = batch.archives?.length
    ? await transitionArchival(deps, batch.archives, true)
    : [];
  const restored = batch.restores?.length
    ? await transitionArchival(deps, batch.restores, false)
    : [];
  const addedTags = await writeTags(deps, batch);
  const initializedComponents = await writeComponents(deps, batch);
  await writePairs(deps, batch);
  const addedEdges = await writeEdges(deps, batch);
  return {
    addedTags,
    initializedComponents,
    addedEdges,
    archived,
    restored,
  };
}
