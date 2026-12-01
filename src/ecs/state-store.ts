import type { EntityId } from "../contracts/context";
import { childOfName } from "./definition";
import { absent } from "./shared";
import { AccessStateFacet } from "./state-access";
import { ComponentStateFacet } from "./state-components";
import { EntityStateFacet } from "./state-entities";
import type { HydratedEntitySnapshot } from "./storage";

/** How much of an entity the attempt has hydrated, as far as a re-read after a lock must restore. */
export type HydrationProfile =
  | Readonly<{ kind: "full" }>
  | Readonly<{
      kind: "partial";
      components: readonly string[];
      relationships: readonly string[];
    }>
  | Readonly<{ kind: "ref" }>;

/**
 * Per-entity state for ONE transaction attempt (ecs-core.md D1).
 *
 * Coordinates three private facets (`EntityStateFacet`, `ComponentStateFacet`, `AccessStateFacet`)
 * behind one authoritative applied view. Never touches storage: callers read storage on a miss and
 * record the answer back. Staged, not yet applied Session writes live in a per-Session
 * `StagedView`, never here.
 */
export class TxStateStore {
  readonly #entities = new EntityStateFacet();
  readonly #components = new ComponentStateFacet(this.#entities);
  readonly #access = new AccessStateFacet();

  /** Forget everything, including attempt-lifetime facts (`created`, `destructed`). */
  reset(): void {
    this.#entities.reset();
    this.#components.reset();
    this.#access.reset();
  }

  /**
   * Drop hydrated reads after row locks while keeping `destructed` ids and attempt-created
   * entities together with their facts.
   */
  invalidateReads(): void {
    this.#components.invalidateReads();
    this.#entities.invalidateReads();
    this.#access.invalidateReads();
  }

  /** Forget memoised grant and operation-access answers after mutations or locks. */
  invalidateAccess(): void {
    this.#access.invalidateAccess();
  }

  /** Whether the attempt already knows the entity exists. Only existence is ever cached. */
  knownExists(id: EntityId): boolean {
    return this.#entities.knownExists(id);
  }

  /** Record that the entity exists. */
  markExists(id: EntityId): void {
    this.#entities.markExists(id);
  }

  /**
   * Record an entity this attempt resolved or created. A `fresh` entity starts empty; an entity
   * that already existed is only marked as existing.
   */
  markCreated(id: EntityId, fresh: boolean): void {
    this.#entities.markCreated(id, fresh);

    if (fresh) {
      this.#components.markCreated(id);
    }
  }

  /** Whether the attempt created the entity (survives fact invalidation; cleared on destruct/reset). */
  isCreated(id: EntityId): boolean {
    return this.#entities.isCreated(id);
  }

  /** Whether the entity is still authoritative for unrecorded facts (created and no fact forgotten). */
  isFresh(id: EntityId): boolean {
    return this.#entities.isFresh(id);
  }

  /** Whether the attempt deleted the entity. */
  isDestructed(id: EntityId): boolean {
    return this.#entities.isDestructed(id);
  }

  /** Every entity the attempt deleted (live view; copy before storing). */
  destructedIds(): ReadonlySet<EntityId> {
    return this.#entities.destructedIds();
  }

  /**
   * Record entities the attempt deleted: forget their facts, remove every edge and pair pointing
   * at one of them from surviving hydrated lists, and drop memoised access answers.
   */
  markDestructed(removed: ReadonlySet<EntityId>): void {
    this.#components.markDestructed(removed);
    this.#entities.markDestructed(removed);
    this.#access.markDestructed(removed);
  }

  /** The archived flag; `undefined` when it must be read from storage. */
  knownArchived(id: EntityId): boolean | undefined {
    return this.#entities.knownArchived(id);
  }

  /** Record the archived flag. */
  setArchived(id: EntityId, archived: boolean): void {
    this.#entities.setArchived(id, archived);
  }

  /** The name, `null` for no name; `undefined` when it must be read from storage. */
  knownName(id: EntityId): string | null | undefined {
    return this.#entities.knownName(id);
  }

  /** Record the name (`null` for none). */
  setName(id: EntityId, name: string | null): void {
    this.#entities.setName(id, name);
  }

  /** Whether the entity carries the tag; `undefined` when it must be read from storage. */
  knownTag(id: EntityId, name: string): boolean | undefined {
    return this.#components.knownTag(id, name);
  }

  /** Record that the tag is present or absent. */
  setTag(id: EntityId, name: string, present: boolean): void {
    this.#components.setTag(id, name, present);
  }

  /** Drop a tag fact that storage contradicted and end authoritativeness. */
  forgetTag(id: EntityId, name: string): void {
    this.#components.forgetTag(id, name);
  }

  /** Copy of the component value, `absent` when known missing, `undefined` when unhydrated. */
  knownComponent(id: EntityId, name: string): unknown {
    return this.#components.knownComponent(id, name);
  }

  /** Record a component value (copied) or mark it absent. */
  setComponent(id: EntityId, name: string, value: unknown): void {
    this.#components.setComponent(id, name, value);
  }

  /** Drop a component fact that storage contradicted; see {@link forgetTag}. */
  forgetComponent(id: EntityId, name: string): void {
    this.#components.forgetComponent(id, name);
  }

  /** Copy of a pair-component value, `absent` when known missing, `undefined` when unhydrated. */
  knownPair(source: EntityId, component: string, target: EntityId): unknown {
    return this.#components.knownPair(source, component, target);
  }

  /** Known pair targets for `(source, component)` when complete; `undefined` when unhydrated. */
  knownPairTargets(
    source: EntityId,
    component: string,
  ): readonly EntityId[] | undefined {
    return this.#components.knownPairTargets(source, component);
  }

  /** Record the complete pair-target list for one source and component. */
  setPairTargets(
    source: EntityId,
    component: string,
    targets: readonly EntityId[],
  ): void {
    this.#components.setPairTargets(source, component, targets);
  }

  /** Record a pair-component value (copied) or mark it absent. */
  setPair(
    source: EntityId,
    component: string,
    target: EntityId,
    value: unknown,
  ): void {
    this.#components.setPair(source, component, target, value);
  }

  /** Record the complete pair set of one source and component. */
  setPairs(
    source: EntityId,
    component: string,
    entries: ReadonlyMap<EntityId, unknown>,
  ): void {
    this.#components.setPairs(source, component, entries);
  }

  /** Drop a pair fact that storage contradicted; ends authoritativeness like {@link forgetComponent}. */
  forgetPair(source: EntityId, component: string, target: EntityId): void {
    this.#components.forgetPair(source, component, target);
  }

  /** The hydrated targets of a relationship; `undefined` when they must be read from storage. */
  knownEdges(
    source: EntityId,
    relationship: string,
  ): readonly EntityId[] | undefined {
    return this.#entities.knownEdges(source, relationship);
  }

  /** Every hydrated relationship entry for an entity. */
  knownEdgeEntries(
    source: EntityId,
  ): Iterable<readonly [string, readonly EntityId[]]> {
    return this.#entities.knownEdgeEntries(source);
  }

  /** Every target in every edge list known for an entity, each once. */
  knownEdgeTargets(source: EntityId): EntityId[] {
    return this.#entities.knownEdgeTargets(source);
  }

  /** Record the complete target list of a relationship (copied). */
  setEdges(
    source: EntityId,
    relationship: string,
    targets: readonly EntityId[],
  ): void {
    this.#entities.setEdges(source, relationship, targets);
  }

  /** Fold a written edge into the hydrated list. */
  addEdgeTarget(
    source: EntityId,
    relationship: string,
    target: EntityId,
    exclusive: boolean,
  ): void {
    this.#entities.addEdgeTarget(source, relationship, target, exclusive);
  }

  /** Fold a removed edge into the hydrated list; an unhydrated list loses authoritativeness. */
  removeEdgeTarget(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): void {
    this.#entities.removeEdgeTarget(source, relationship, target);
  }

  /**
   * Targets of `relationship` when every required tag is known and the edge list is hydrated,
   * `[]` when a required tag is known absent; `undefined` when storage must answer.
   */
  knownMatchTargets(
    id: EntityId,
    requiredTags: readonly string[],
    relationship: string,
  ): readonly EntityId[] | undefined {
    if (!this.#entities.knownExists(id)) {
      return undefined;
    }

    for (const name of requiredTags) {
      const present = this.#components.knownTag(id, name);

      if (present === undefined) {
        return undefined;
      }

      if (!present) {
        return [];
      }
    }

    return this.#entities.knownEdges(id, relationship);
  }

  /** A memoised resource-access answer. */
  knownGrant(id: EntityId, permission: string): boolean | undefined {
    return this.#access.knownGrant(id, permission);
  }

  /** Memoise a resource-access answer until the next lock or delete. */
  setGrant(id: EntityId, permission: string, allowed: boolean): void {
    this.#access.setGrant(id, permission, allowed);
  }

  /** A memoised operation-access answer. */
  knownOperationAccess(
    permission: string,
    feature: string,
  ): boolean | undefined {
    return this.#access.knownOperationAccess(permission, feature);
  }

  /** Memoise an operation-access answer until the next lock. */
  setOperationAccess(
    permission: string,
    feature: string,
    allowed: boolean,
  ): void {
    this.#access.setOperationAccess(permission, feature, allowed);
  }

  /** The row-filter verdict recorded for an entity (`undefined` when undecided). */
  knownReadable(id: EntityId): boolean | undefined {
    return this.#access.knownReadable(id);
  }

  /** Record the row-filter verdict for an entity (both outcomes). */
  setReadable(id: EntityId, readable: boolean): void {
    this.#access.setReadable(id, readable);
  }

  /** Forget every verdict; a new row filter makes them stale. */
  forgetReadability(): void {
    this.#access.forgetReadability();
  }

  /**
   * Record a storage snapshot. Facts the attempt already knows win over the snapshot so hydrating
   * twice never overwrites an applied write.
   */
  hydrate(
    snapshot: HydratedEntitySnapshot,
    requestedComponents?: readonly string[],
    requestedRelationships?: readonly string[],
  ): void {
    const id = snapshot.id;
    this.#entities.markExists(id);

    if (this.knownArchived(id) === undefined) {
      this.setArchived(id, snapshot.archivedAt !== null);
    }

    if (this.knownName(id) === undefined) {
      this.setName(id, snapshot.name);
    }

    if (this.knownEdges(id, childOfName) === undefined) {
      this.setEdges(
        id,
        childOfName,
        snapshot.parentId ? [snapshot.parentId] : [],
      );
    }

    for (const tag of snapshot.tags) {
      if (this.knownTag(id, tag) === undefined) {
        this.setTag(id, tag, true);
      }
    }

    this.#components.markTagsAll(id);

    for (const name of requestedComponents ??
      Object.keys(snapshot.components)) {
      if (!this.isComponentKnown(id, name)) {
        this.setComponent(
          id,
          name,
          Object.prototype.hasOwnProperty.call(snapshot.components, name)
            ? snapshot.components[name]
            : absent,
        );
      }
    }

    if (!requestedComponents) {
      this.#components.markComponentsAll(id);
    }

    for (const name of requestedRelationships ?? Object.keys(snapshot.edges)) {
      if (name !== childOfName && this.knownEdges(id, name) === undefined) {
        this.setEdges(id, name, snapshot.edges[name] ?? []);
      }
    }

    if (!requestedRelationships) {
      this.#entities.markEdgesAll(id);
    }
  }

  /** Whether the attempt has hydrated the requested parts of `id`. */
  isHydrated(
    id: EntityId,
    components?: readonly string[],
    relationships?: readonly string[],
  ): boolean {
    if (this.#entities.isFresh(id)) {
      return true;
    }

    return (
      this.knownName(id) !== undefined &&
      this.knownArchived(id) !== undefined &&
      this.knownEdges(id, childOfName) !== undefined &&
      this.#components.hasTagsAll(id) &&
      (components === undefined
        ? this.#components.hasComponentsAll(id)
        : components.every((name) => this.isComponentKnown(id, name))) &&
      (relationships === undefined
        ? this.#entities.hasEdgesAll(id)
        : relationships.every(
            (name) => this.knownEdges(id, name) !== undefined,
          ))
    );
  }

  /** Every entity whose parent (ChildOf list) is hydrated. */
  parentedIds(): EntityId[] {
    return this.#entities.parentedIds();
  }

  /** What a re-read after a lock must restore for each non-created entity. */
  hydrationProfiles(ids: Iterable<EntityId>): Map<EntityId, HydrationProfile> {
    const profiles = new Map<EntityId, HydrationProfile>();

    for (const id of ids) {
      if (this.#entities.isCreated(id)) {
        continue;
      }

      if (this.isHydrated(id)) {
        profiles.set(id, { kind: "full" });
        continue;
      }

      const components = this.#components.hydratedComponentKeys(id);
      const relationships = this.#entities.hydratedEdgeKeys(id);
      const known =
        this.#entities.hasMetadata(id) ||
        this.#components.hasTagsAll(id) ||
        components.length > 0 ||
        relationships.length > 0;
      profiles.set(
        id,
        known
          ? { kind: "partial", components, relationships }
          : { kind: "ref" },
      );
    }

    return profiles;
  }

  /** Whether a component fact (present or absent) is known, without copying the value. */
  isComponentKnown(id: EntityId, name: string): boolean {
    return this.#components.isComponentKnown(id, name);
  }
}
