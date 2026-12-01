import { childOfName } from "../ecs/definition";
import type {
  StorageFlushBatch,
  StorageFlushResult,
  StorageTransaction,
} from "../ecs/storage";

async function applyEntityMutations(
  tx: StorageTransaction,
  batch: StorageFlushBatch,
): Promise<{ archived: string[]; restored: string[] }> {
  const created = batch.createEntities ?? [];
  const archived: string[] = [];
  const restored: string[] = [];

  for (const entity of created) {
    await tx.createEntity(entity.id);
  }

  for (const entity of created) {
    if (entity.parentId !== null) {
      await tx.addEdge(entity.id, childOfName, entity.parentId);
    }
  }

  for (const entity of created) {
    if (entity.name !== null) {
      await tx.setEntityName(entity.id, entity.name);
    }
  }

  for (const rename of batch.renames ?? []) {
    await tx.setEntityName(rename.id, rename.name);
  }

  for (const id of batch.archives ?? []) {
    if (await tx.archiveEntity(id)) {
      archived.push(id);
    }
  }

  for (const id of batch.restores ?? []) {
    if (await tx.restoreEntity(id)) {
      restored.push(id);
    }
  }

  return { archived, restored };
}

async function applyTagAndComponentMutations(
  tx: StorageTransaction,
  batch: StorageFlushBatch,
): Promise<{
  addedTags: { entityId: string; name: string }[];
  initializedComponents: { entityId: string; name: string }[];
}> {
  const addedTags: { entityId: string; name: string }[] = [];
  const initializedComponents: { entityId: string; name: string }[] = [];

  for (const tag of batch.removeTags ?? []) {
    await tx.removeTag(tag.entityId, tag.name);
  }

  for (const tag of batch.addTags ?? []) {
    if (await tx.addTag(tag.entityId, tag.name)) {
      addedTags.push({ entityId: tag.entityId, name: tag.name });
    }
  }

  for (const comp of batch.removeComponents ?? []) {
    await tx.removeComponent(comp.entityId, comp.name);
  }

  for (const comp of batch.initializeComponents ?? []) {
    if (await tx.initializeComponent(comp.entityId, comp.name, comp.value)) {
      initializedComponents.push({
        entityId: comp.entityId,
        name: comp.name,
      });
    }
  }

  for (const comp of batch.setComponents ?? []) {
    await tx.setComponent(comp.entityId, comp.name, comp.value);
  }

  return { addedTags, initializedComponents };
}

async function applyPairAndEdgeMutations(
  tx: StorageTransaction,
  batch: StorageFlushBatch,
): Promise<{ source: string; relationship: string; target: string }[]> {
  const addedEdges: {
    source: string;
    relationship: string;
    target: string;
  }[] = [];

  for (const pair of batch.removePairs ?? []) {
    await tx.removePair(pair.source, pair.component, pair.target);
  }

  for (const pair of batch.setPairs ?? []) {
    await tx.setPair(pair.source, pair.component, pair.target, pair.value);
  }

  for (const edge of batch.removeEdges ?? []) {
    await tx.removeEdge(edge.source, edge.relationship, edge.target);
  }

  for (const edge of batch.addEdges ?? []) {
    const existed = await tx.hasEdge(
      edge.source,
      edge.relationship,
      edge.target,
    );
    await tx.addEdge(edge.source, edge.relationship, edge.target);

    if (!existed) {
      addedEdges.push({ ...edge });
    }
  }

  return addedEdges;
}

/** Apply a staged `StorageFlushBatch` sequentially against an in-memory `StorageTransaction`. */
export async function applyMemoryBatch(
  this: StorageTransaction,
  batch: StorageFlushBatch,
): Promise<StorageFlushResult> {
  const { archived, restored } = await applyEntityMutations(this, batch);
  const { addedTags, initializedComponents } =
    await applyTagAndComponentMutations(this, batch);
  const addedEdges = await applyPairAndEdgeMutations(this, batch);
  return {
    addedTags,
    initializedComponents,
    addedEdges,
    archived,
    restored,
  };
}
