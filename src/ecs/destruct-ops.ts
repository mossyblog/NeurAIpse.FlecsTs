import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type { CoreContext } from "./core-context";
import type { Definition } from "./definition";
import { InvariantError } from "./errors";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import { observerDepthLimit } from "./observer";
import type { StorageTypeEntry } from "./storage";
import { internalReadsOf, internalStorageOf } from "./transaction-internals";

/** The removal one direct type entry of an entity stands for, in the core's own form. */
function removalOf(
  entity: EntityId,
  entry: StorageTypeEntry,
  definitions: readonly Definition[],
): CoreMutation {
  if (entry.kind === "name") {
    return { type: "setName", entity, name: null };
  }

  const logicalKind = entry.kind === "componentPair" ? "component" : entry.kind;
  const definition = definitions.find(
    ({ name, kind }) => name === entry.name && kind === logicalKind,
  );

  if (definition?.kind === "tag" && !entry.target) {
    return { type: "removeTag", entity, tag: definition };
  }

  if (
    definition?.kind === "component" &&
    entry.kind === "component" &&
    !entry.target
  ) {
    return { type: "removeComponent", entity, component: definition };
  }

  if (entry.target) {
    const target = entityIdSchema.parse(entry.target);

    if (definition?.kind === "component" && entry.kind === "componentPair") {
      return { type: "removePair", entity, component: definition, target };
    }

    if (definition?.kind === "relationship") {
      return { type: "removeEdge", entity, relationship: definition, target };
    }
  }

  throw new InvariantError("invalid direct entity type entry");
}

/**
 * The destruct cascade of the mutation core (ecs-core.md D2/D6, step 4c): one implementation for
 * both front-ends, ordered where the op sits. Every entity of every subtree is guarded before
 * anything changes, so a denial writes nothing. Then each removal is announced to the observers
 * (pre-delete), component and pair destructors run, history gets a `destruct` entry with a forced
 * snapshot of the pre-delete state, the rows go, and the store forgets them.
 */
export class DestructOps {
  readonly #ctx: CoreContext;
  readonly #apply: (mutation: CoreMutation) => Promise<void>;

  /**
   * @param ctx - The core's shared context.
   * @param apply - The core's own entry point, which `clear` applies its removals through.
   */
  constructor(
    ctx: CoreContext,
    apply: (mutation: CoreMutation) => Promise<void>,
  ) {
    this.#ctx = ctx;
    this.#apply = apply;
  }

  /**
   * Remove an entity's own name, tags, components, pairs and edges while keeping its identity.
   * Every removal is guarded first, then one OnRemove announces them all (before anything is
   * removed), then each removal is applied through the core.
   * @param entity - The entity to clear.
   */
  async clear(entity: EntityId): Promise<void> {
    const { tx } = this.#ctx;
    this.#ctx.assertLive(entity);
    const entries = await internalReadsOf(tx).typeEntries(entity);
    const definitions = tx.tenantDefinitions();
    const removals = [
      ...entries.filter((entry) => entry.kind === "name"),
      ...entries.filter((entry) => entry.kind !== "name"),
    ].map((entry) => removalOf(entity, entry, definitions));

    for (const removal of removals) {
      await this.#ctx.guard(guardMutationOf(removal));
    }

    if (removals.length) {
      await this.#ctx.removing(undefined, entity);
      this.#ctx.assertLive(entity);
    }

    this.#ctx.bulk = true;

    try {
      for (const removal of removals) {
        await this.#apply(removal);
      }
    } finally {
      this.#ctx.bulk = false;
    }
  }

  /**
   * Destruct an entity with its subtree, or (`children`) each of its children with theirs. A
   * destruct of an entity that is already gone has no effect. Re-walks after `OnRemove` observers
   * run so newly attached children are guarded and announced, and entities already destructed or
   * detached by an observer are not double-deleted.
   * @param mutation - The destruct.
   */
  async destruct(
    mutation: Extract<CoreMutation, { type: "destruct" }>,
  ): Promise<void> {
    const { tx } = this.#ctx;
    const guarded = new Set<EntityId>();
    const announced = new Set<EntityId>();
    let trees = new Map<EntityId, Set<EntityId>>();
    let removed = new Set<EntityId>();
    let passes = 0;

    for (;;) {
      // What the earlier ops of the flush changed is written first: the subtree walk, the
      // destructors and the snapshots read storage, and the delete must not overtake a pending row.
      await this.#ctx.writePending();
      const roots = mutation.children
        ? (await tx.txEntityExists(mutation.entity))
          ? await internalReadsOf(tx).childIds(mutation.entity)
          : []
        : (await tx.txEntityExists(mutation.entity))
          ? [mutation.entity]
          : [];
      trees = await this.#guardTrees(roots, guarded);
      removed = new Set([...trees.values()].flatMap((ids) => [...ids]));
      const unannounced = [...removed].filter((id) => !announced.has(id));

      if (!unannounced.length) {
        break;
      }

      if (++passes > observerDepthLimit) {
        throw new InvariantError("observer recursion limit exceeded");
      }

      let delivered = false;

      for (const id of unannounced) {
        announced.add(id);

        if (
          !this.#ctx.store.isDestructed(id) &&
          (await tx.txEntityExists(id))
        ) {
          if (await this.#ctx.removing(undefined, id)) {
            delivered = true;
          }
        }
      }

      if (!delivered) {
        break;
      }
    }

    if (!removed.size) {
      return;
    }

    await this.#runDestructors(removed);
    await this.#recordHistory(removed);

    for (const [root, ids] of trees) {
      await internalStorageOf(tx).deleteEntity(root, [...ids]);
    }

    this.#ctx.store.markDestructed(removed);

    for (const id of removed) {
      this.#ctx.destructed.add(id);
    }

    this.#ctx.removed(removed);
  }

  /** Guard every entity of every subtree, parent before children, before anything is changed. */
  async #guardTrees(
    roots: readonly EntityId[],
    guarded: Set<EntityId>,
  ): Promise<Map<EntityId, Set<EntityId>>> {
    const { tx } = this.#ctx;
    const trees = new Map<EntityId, Set<EntityId>>();

    for (const root of roots) {
      const entities = new Set([root]);

      for (const id of entities) {
        if (!guarded.has(id)) {
          await this.#ctx.guard({ type: "destruct", entity: id });
          guarded.add(id);
        }

        for (const child of await internalReadsOf(tx).childIds(id)) {
          entities.add(child);
        }
      }

      trees.set(root, entities);
    }

    return trees;
  }

  /** Component and pair destructors, for the removed entities and for pairs that point at them. */
  async #runDestructors(removed: ReadonlySet<EntityId>): Promise<void> {
    const { tx } = this.#ctx;

    for (const [component, destroy] of tx.definitions.destructors()) {
      for (const id of removed) {
        const value = await this.#ctx.componentValue(id, component.name);

        if (value !== undefined) {
          destroy(value);
        }
      }

      // A target deletion also removes pair values owned by surviving sources.
      if (removed.size) {
        for (const pair of await internalReadsOf(tx).queryPairs(
          component.name,
          [...removed],
        )) {
          if (removed.has(pair.source) || removed.has(pair.target)) {
            destroy(pair.value);
          }
        }
      }
    }
  }

  /** A `destruct` history op per entity, with the snapshot of what it held before the delete. */
  async #recordHistory(removed: ReadonlySet<EntityId>): Promise<void> {
    const { tx, journal } = this.#ctx;

    if (!tx.isHistoryEnabled() || !removed.size) {
      return;
    }

    const snapshots = await tx.capturePreDeleteSnapshots([...removed]);

    for (const id of removed) {
      const snapshotOverride = snapshots.get(id);
      journal.history(id, { op: "destruct" }, undefined, {
        forceSnapshot: true,
        ...(snapshotOverride ? { snapshotOverride } : {}),
      });
    }
  }
}
