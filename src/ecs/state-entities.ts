import type { EntityId } from "../contracts/context";
import { childOfName } from "./definition";

/**
 * Per-entity lifecycle, metadata and edge facts owned by a single `TxStateStore` attempt.
 * Keeps `fresh`/`authoritative`, `created`, `destructed`, archived flag, name, and edge lists
 * consistent across `invalidateReads()` and `markDestructed()`.
 */
export class EntityStateFacet {
  readonly #exists = new Set<EntityId>();
  /** Entities created during this attempt; cleared only on destruct or reset. */
  readonly #created = new Set<EntityId>();
  /** Entities whose unrecorded facts are known empty; cleared when a fact is forgotten. */
  readonly #authoritative = new Set<EntityId>();
  readonly #destructed = new Set<EntityId>();
  readonly #archived = new Map<EntityId, boolean>();
  readonly #names = new Map<EntityId, string | null>();
  /** Hydrated edge lists by source then relationship; a present list is the hydration flag. */
  readonly #edges = new Map<EntityId, Map<string, EntityId[]>>();
  /** Entities whose whole edge set was loaded in one read. */
  readonly #edgesAll = new Set<EntityId>();

  /** Clear every lifecycle, metadata and edge fact for a new attempt. */
  reset(): void {
    this.#exists.clear();
    this.#created.clear();
    this.#authoritative.clear();
    this.#destructed.clear();
    this.#archived.clear();
    this.#names.clear();
    this.#edges.clear();
    this.#edgesAll.clear();
  }

  /**
   * Drop hydrated reads for entities not created in this attempt while preserving `created`,
   * `destructed`, and every fact of attempt-created entities.
   */
  invalidateReads(): void {
    for (const id of [...this.#exists]) {
      if (!this.#created.has(id)) {
        this.#exists.delete(id);
      }
    }

    for (const facts of [this.#archived, this.#names, this.#edges]) {
      for (const id of [...facts.keys()]) {
        if (!this.#created.has(id)) {
          facts.delete(id);
        }
      }
    }

    for (const id of [...this.#edgesAll]) {
      if (!this.#created.has(id)) {
        this.#edgesAll.delete(id);
      }
    }
  }

  /** Whether the attempt already knows the entity exists. Only existence is ever cached. */
  knownExists(id: EntityId): boolean {
    return this.#exists.has(id);
  }

  /** Record that the entity exists. */
  markExists(id: EntityId): void {
    this.#exists.add(id);
  }

  /**
   * Record an entity this attempt resolved or created. A `fresh` entity starts empty (active,
   * unnamed, authoritative for unrecorded facts).
   */
  markCreated(id: EntityId, fresh: boolean): void {
    this.#exists.add(id);

    if (fresh) {
      this.#created.add(id);
      this.#authoritative.add(id);
      this.#archived.set(id, false);
      this.#names.set(id, null);
    }
  }

  /** Whether the attempt created the entity (survives fact invalidation; cleared on destruct/reset). */
  isCreated(id: EntityId): boolean {
    return this.#created.has(id);
  }

  /** Whether the entity is still authoritative for unrecorded facts. */
  isFresh(id: EntityId): boolean {
    return this.#authoritative.has(id);
  }

  /** End authoritativeness so unrecorded facts go to storage instead of reading as empty. */
  dropAuthoritative(id: EntityId): void {
    this.#authoritative.delete(id);
  }

  /** Whether the attempt deleted the entity. */
  isDestructed(id: EntityId): boolean {
    return this.#destructed.has(id);
  }

  /** Every entity the attempt deleted (live view; copy before storing). */
  destructedIds(): ReadonlySet<EntityId> {
    return this.#destructed;
  }

  /**
   * Forget deleted entities' lifecycle/metadata/edge facts, strip edges pointing at them in place,
   * and record them as destructed.
   */
  markDestructed(removed: ReadonlySet<EntityId>): void {
    for (const id of removed) {
      this.#exists.delete(id);
      this.#created.delete(id);
      this.#authoritative.delete(id);
      this.#archived.delete(id);
      this.#names.delete(id);
      this.#edges.delete(id);
      this.#edgesAll.delete(id);
    }

    for (const lists of this.#edges.values()) {
      for (const [relationship, targets] of [...lists]) {
        if (targets.some((target) => removed.has(target))) {
          lists.set(
            relationship,
            targets.filter((target) => !removed.has(target)),
          );
        }
      }
    }

    for (const id of removed) {
      this.#destructed.add(id);
    }
  }

  /** The archived flag; `undefined` when it must be read from storage. */
  knownArchived(id: EntityId): boolean | undefined {
    return (
      this.#archived.get(id) ??
      (this.#authoritative.has(id) ? false : undefined)
    );
  }

  /** Record the archived flag. */
  setArchived(id: EntityId, archived: boolean): void {
    this.#archived.set(id, archived);
  }

  /** The name, `null` for no name; `undefined` when it must be read from storage. */
  knownName(id: EntityId): string | null | undefined {
    const name = this.#names.get(id);

    if (name !== undefined) {
      return name;
    }

    return this.#authoritative.has(id) ? null : undefined;
  }

  /** Record the name (`null` for none). */
  setName(id: EntityId, name: string | null): void {
    this.#names.set(id, name);
  }

  /**
   * The hydrated targets of a relationship; `undefined` when they must be read from storage.
   * ChildOf is never answered by the whole-part flag: it is hydrated with the entity's parent.
   */
  knownEdges(
    source: EntityId,
    relationship: string,
  ): readonly EntityId[] | undefined {
    return (
      this.#edges.get(source)?.get(relationship) ??
      (this.#authoritative.has(source) ||
      (relationship !== childOfName && this.#edgesAll.has(source))
        ? []
        : undefined)
    );
  }

  /** Every hydrated relationship entry for an entity. */
  knownEdgeEntries(
    source: EntityId,
  ): Iterable<readonly [string, readonly EntityId[]]> {
    return this.#edges.get(source)?.entries() ?? [];
  }

  /** Every target in every edge list known for an entity, each once. */
  knownEdgeTargets(source: EntityId): EntityId[] {
    return [...new Set([...(this.#edges.get(source)?.values() ?? [])].flat())];
  }

  /** Record the complete target list of a relationship (copied). */
  setEdges(
    source: EntityId,
    relationship: string,
    targets: readonly EntityId[],
  ): void {
    this.#edgeLists(source).set(relationship, [...targets]);
  }

  /**
   * Fold a written edge into the hydrated list. Exclusive relationships replace the list; others
   * extend only a known-empty list and otherwise drop the list and authoritativeness.
   */
  addEdgeTarget(
    source: EntityId,
    relationship: string,
    target: EntityId,
    exclusive: boolean,
  ): void {
    if (exclusive) {
      this.#edgeLists(source).set(relationship, [target]);
      return;
    }

    const existing = this.#edges.get(source)?.get(relationship);

    if (
      existing
        ? existing.length === 0
        : this.#authoritative.has(source) || this.#edgesAll.has(source)
    ) {
      this.#edgeLists(source).set(relationship, [target]);
    } else {
      this.#authoritative.delete(source);
      this.#edgesAll.delete(source);
      this.#edges.get(source)?.delete(relationship);
    }
  }

  /** Fold a removed edge into the hydrated list; an unhydrated list loses authoritativeness. */
  removeEdgeTarget(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): void {
    const existing = this.#edges.get(source)?.get(relationship);

    if (existing) {
      this.#edgeLists(source).set(
        relationship,
        existing.filter((id) => id !== target),
      );
    } else {
      this.#authoritative.delete(source);
      this.#edgesAll.delete(source);
    }
  }

  /** Mark every non-ChildOf edge list of `id` as hydrated. */
  markEdgesAll(id: EntityId): void {
    this.#edgesAll.add(id);
  }

  /** Whether every non-ChildOf edge list of `id` was hydrated. */
  hasEdgesAll(id: EntityId): boolean {
    return this.#edgesAll.has(id);
  }

  /** Every entity whose parent (ChildOf list) is hydrated. */
  parentedIds(): EntityId[] {
    return [...this.#edges]
      .filter(([, lists]) => lists.has(childOfName))
      .map(([id]) => id);
  }

  /** Relationship names currently hydrated for `id`. */
  hydratedEdgeKeys(id: EntityId): string[] {
    return [...(this.#edges.get(id)?.keys() ?? [])];
  }

  /** Whether `name` or `archived` metadata has been recorded for `id`. */
  hasMetadata(id: EntityId): boolean {
    return this.#names.has(id) || this.#archived.has(id);
  }

  #edgeLists(source: EntityId): Map<string, EntityId[]> {
    let lists = this.#edges.get(source);

    if (!lists) {
      lists = new Map();
      this.#edges.set(source, lists);
    }

    return lists;
  }
}
