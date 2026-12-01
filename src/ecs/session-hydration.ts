import type { EntityId } from "../contracts/context";
import { childOfName, isAName } from "./definition";
import type { StagedOp } from "./session-flush";
import type { StagedView } from "./staged-view";
import type { HydrationProfile, TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";

/**
 * Reading entities into the attempt's `TxStateStore` on behalf of one `Session`: loads, the
 * IsA ancestors an inherited read walks, the parts a flush needs before it applies an op, and
 * the re-read after a lock. Every hydration decides the row-filter verdict of what it read,
 * so an entity the Session can walk always has one, readable or not.
 */
export class SessionHydration {
  readonly #tx: Transaction;
  readonly #store: TxStateStore;
  readonly #view: StagedView;

  constructor(tx: Transaction, store: TxStateStore, view: StagedView) {
    this.#tx = tx;
    this.#store = store;
    this.#view = view;
  }

  /**
   * Read entities from storage into the store and decide, once per entity, whether the row
   * filter lets it be read as an inherited source.
   * @param ids - Entities to read.
   * @param requestedComponents - Components to read; `undefined` for all.
   * @param requestedRelationships - Relationships to read; `undefined` for all.
   */
  async hydrate(
    ids: readonly EntityId[],
    requestedComponents?: readonly string[],
    requestedRelationships?: readonly string[],
  ): Promise<void> {
    if (!ids.length) {
      return;
    }

    await this.#tx.run(async () => {
      const readable: EntityId[] = [];

      for (const id of ids) {
        if (await this.#decideReadable(id)) {
          readable.push(id);
        }
      }

      if (!readable.length) {
        return;
      }

      const snapshots = await internalReadsOf(this.#tx).loadEntities(
        readable,
        requestedComponents !== undefined ||
          requestedRelationships !== undefined
          ? {
              components: requestedComponents ?? [],
              relationships: requestedRelationships ?? [],
            }
          : undefined,
      );

      for (const snapshot of snapshots) {
        this.#store.hydrate(
          snapshot,
          requestedComponents,
          requestedRelationships,
        );
      }

      await this.decideEdgeTargets(snapshots.map(({ id }) => id));
    });
  }

  /**
   * Whether the actor may see an entity at all, deciding (and recording) the verdict when nobody
   * has. Always `true` without a row filter.
   * @param id - The entity asked about.
   * @returns Whether the entity is readable.
   */
  mayRead(id: EntityId): Promise<boolean> {
    return this.#tx.run(() => this.#decideReadable(id));
  }

  /**
   * Whether the row filter hides the entity (fail closed: under an active row filter, an entity
   * without a recorded `true` verdict is treated as hidden).
   * @param id - The entity asked about.
   * @returns Whether the entity is hidden or unverified under an active row filter.
   */
  isHidden(id: EntityId): boolean {
    return this.#tx.hasRowFilter() && this.#store.knownReadable(id) !== true;
  }

  /**
   * The ids the row filter lets this Session read: all of them without a filter, and the ones
   * the filter accepts with one, each decided at most once.
   * @param ids - Entities a read is about to return.
   * @returns The readable ones, in the order given.
   */
  async readable(ids: readonly EntityId[]): Promise<EntityId[]> {
    if (!this.#tx.hasRowFilter()) {
      return [...ids];
    }

    const kept: EntityId[] = [];

    for (const id of ids) {
      if (await this.#tx.run(() => this.#decideReadable(id))) {
        kept.push(id);
      }
    }

    return kept;
  }

  /**
   * Under a row filter, decide every entity the given entities' known edges point at, so the
   * synchronous target reads can leave out the hidden ones without asking again. Entities
   * already hydrated are covered too: a filter installed (or a verdict cleared) after they were
   * read is answered by loading them again.
   * @param ids - Entities whose edge targets need a verdict.
   */
  async decideEdgeTargets(ids: readonly EntityId[]): Promise<void> {
    if (!this.#tx.hasRowFilter()) {
      return;
    }

    for (const id of ids) {
      for (const target of this.#view.edgeTargets(id)) {
        await this.#tx.run(() => this.#decideReadable(target));
      }
    }
  }

  /**
   * The row-filter verdict for an entity, asked of the transaction at most once. Without a
   * filter everything is readable and nothing is recorded; with one, every entity is asked,
   * including entities this attempt created.
   */
  async #decideReadable(id: EntityId): Promise<boolean> {
    if (!this.#tx.hasRowFilter()) {
      return true;
    }

    const known = this.#store.knownReadable(id);

    if (known !== undefined) {
      return known;
    }

    const readable = await this.#tx.mayReadSource(id);
    this.#store.setReadable(id, readable);
    return readable;
  }

  /**
   * Read the IsA ancestors an inherited read may walk, level by level, skipping every branch
   * the row filter hides.
   * @param roots - Entities whose ancestors are read.
   * @param requestedComponents - Components to read on each ancestor; `undefined` for all.
   * @param requestedRelationships - Relationships to read on each ancestor; `undefined` for all.
   */
  async hydrateAncestors(
    roots: readonly EntityId[],
    requestedComponents?: readonly string[],
    requestedRelationships?: readonly string[],
  ): Promise<void> {
    const visited = new Set<EntityId>();
    let frontier: EntityId[] = [...roots];

    while (frontier.length) {
      const candidates = this.#baseCandidates(frontier, visited);

      if (!candidates.length) {
        break;
      }

      const readableToInspect: EntityId[] = [];

      for (const candidateId of new Set(candidates)) {
        if (await this.#tx.run(() => this.#decideReadable(candidateId))) {
          readableToInspect.push(candidateId);
        } else {
          visited.add(candidateId);
        }
      }

      if (!readableToInspect.length) {
        break;
      }

      await this.hydrate(
        readableToInspect.filter(
          (id) =>
            !this.#view.isPending(id) &&
            !this.#view.isDestructed(id) &&
            !this.#store.isHydrated(
              id,
              requestedComponents,
              requestedRelationships,
            ),
        ),
        requestedComponents,
        requestedRelationships,
      );
      frontier = readableToInspect;
    }
  }

  /** The not yet visited, not hidden IsA bases of the entities in one level. */
  #baseCandidates(
    frontier: readonly EntityId[],
    visited: Set<EntityId>,
  ): EntityId[] {
    const candidates: EntityId[] = [];

    for (const id of frontier) {
      if (visited.has(id)) {
        continue;
      }

      visited.add(id);

      if (!this.#view.isAlive(id) || this.isHidden(id)) {
        continue;
      }

      for (const baseId of this.#view.edges(id, isAName) ?? []) {
        if (
          !visited.has(baseId) &&
          this.#store.knownReadable(baseId) !== false
        ) {
          candidates.push(baseId);
        }
      }
    }

    return candidates;
  }

  /**
   * Load whatever part of an entity an op reads before it is applied, so the flush never guesses.
   * @param ops - The staged ops about to be flushed.
   */
  async prehydrate(ops: readonly StagedOp[]): Promise<void> {
    const missing = new Set<EntityId>();
    const components = new Set<string>();
    const relationships = new Set<string>();

    for (const op of ops) {
      if (
        !("entity" in op) ||
        op.type === "create" ||
        this.#view.isPending(op.entity) ||
        this.#store.isFresh(op.entity)
      ) {
        continue;
      }

      if (this.#isUnknown(op, components, relationships)) {
        missing.add(op.entity);
      }
    }

    await this.hydrate([...missing], [...components], [...relationships]);
  }

  /** Whether the part of the entity an op reads is not hydrated yet; records the names to read. */
  #isUnknown(
    op: Extract<StagedOp, { entity: EntityId }> &
      Exclude<StagedOp, { type: "create" }>,
    components: Set<string>,
    relationships: Set<string>,
  ): boolean {
    const store = this.#store;
    const id = op.entity;

    switch (op.type) {
      case "setName":
        return store.knownName(id) === undefined;
      case "archive":
      case "restore":
        return store.knownArchived(id) === undefined;
      case "addTag":
      case "removeTag":
        return store.knownTag(id, op.tag.name) === undefined;
      case "setComponent":
      case "removeComponent":
        if (store.isComponentKnown(id, op.component.name)) {
          return false;
        }

        components.add(op.component.name);
        return true;
      case "addEdge":
      case "removeEdge":
        if (store.knownEdges(id, op.relationship.name) !== undefined) {
          return false;
        }

        if (op.relationship.name !== childOfName) {
          relationships.add(op.relationship.name);
        }

        return true;
      case "setPair":
      case "removePair":
      case "emit":
      case "destruct":
        return false;
    }
  }

  /**
   * Restore each entity's hydration after the store was invalidated, in as few reads as possible.
   * @param profiles - What each entity had hydrated before the invalidation.
   * @param loadWhole - Loads entities the way `Session.loadMany` does, ancestors included.
   */
  async rehydrate(
    profiles: ReadonlyMap<EntityId, HydrationProfile>,
    loadWhole: (ids: readonly EntityId[]) => Promise<unknown>,
  ): Promise<void> {
    const full: EntityId[] = [];
    const groups = new Map<
      string,
      { ids: EntityId[]; components: string[]; relationships: string[] }
    >();

    for (const [id, profile] of profiles) {
      if (profile.kind === "full") {
        full.push(id);
      } else if (profile.kind === "partial") {
        const components = [...new Set(profile.components)].sort();
        const relationships = [...new Set(profile.relationships)].sort();
        const signature = `${components.join("\0")}\u0001${relationships.join("\0")}`;
        const group = groups.get(signature) ?? {
          ids: [],
          components,
          relationships,
        };
        group.ids.push(id);
        groups.set(signature, group);
      } else if ((await this.mayRead(id)) && !this.#view.isAlive(id)) {
        await this.#tx.run(() => this.#tx.txEntityExists(id));
      }
    }

    if (full.length) {
      await loadWhole(full);
    }

    for (const group of groups.values()) {
      await this.hydrate(group.ids, group.components, group.relationships);
      await this.hydrateAncestors(group.ids, group.components, [
        ...new Set([...group.relationships, isAName]),
      ]);
    }
  }
}
