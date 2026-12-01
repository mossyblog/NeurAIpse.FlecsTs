import type { EntityId } from "../contracts/context";
import { absent } from "./shared";
import type { EntityStateFacet } from "./state-entities";

/**
 * Per-entity tag, component and pair-component facts owned by a single `TxStateStore` attempt.
 * Consults `EntityStateFacet` for freshness/creation status so all parts follow one freshness rule.
 */
export class ComponentStateFacet {
  readonly #entities: EntityStateFacet;
  readonly #tags = new Map<EntityId, Map<string, boolean>>();
  readonly #components = new Map<EntityId, Map<string, unknown>>();
  /** Hydrated pair-component values by source, component name, then target (`absent` = missing). */
  readonly #pairs = new Map<EntityId, Map<string, Map<EntityId, unknown>>>();
  /** Hydrated pair-target lists by source then component name. */
  readonly #pairTargets = new Map<EntityId, Map<string, EntityId[]>>();
  /** (source -> set of component names) whose whole pair set was loaded in one read. */
  readonly #pairsComplete = new Map<EntityId, Set<string>>();
  /** Entities whose whole tag / component set was loaded in one read. */
  readonly #tagsAll = new Set<EntityId>();
  readonly #componentsAll = new Set<EntityId>();

  constructor(entities: EntityStateFacet) {
    this.#entities = entities;
  }

  /** Clear every tag, component and pair fact for a new attempt. */
  reset(): void {
    this.#tags.clear();
    this.#components.clear();
    this.#pairs.clear();
    this.#pairTargets.clear();
    this.#pairsComplete.clear();
    this.#tagsAll.clear();
    this.#componentsAll.clear();
  }

  /** Drop hydrated facts for entities not created during this attempt. */
  invalidateReads(): void {
    for (const facts of [
      this.#tags,
      this.#components,
      this.#pairs,
      this.#pairTargets,
      this.#pairsComplete,
    ]) {
      for (const id of [...facts.keys()]) {
        if (!this.#entities.isCreated(id)) {
          facts.delete(id);
        }
      }
    }

    for (const flags of [this.#tagsAll, this.#componentsAll]) {
      for (const id of [...flags]) {
        if (!this.#entities.isCreated(id)) {
          flags.delete(id);
        }
      }
    }
  }

  /** Seed empty tag and component maps for a freshly created entity. */
  markCreated(id: EntityId): void {
    this.#tags.set(id, new Map());
    this.#components.set(id, new Map());
  }

  /** Forget deleted entities' tag/component/pair facts and strip deleted targets from surviving pairs. */
  markDestructed(removed: ReadonlySet<EntityId>): void {
    for (const id of removed) {
      this.#tags.delete(id);
      this.#components.delete(id);
      this.#pairs.delete(id);
      this.#pairTargets.delete(id);
      this.#pairsComplete.delete(id);
      this.#tagsAll.delete(id);
      this.#componentsAll.delete(id);
    }

    for (const components of this.#pairs.values()) {
      for (const targets of components.values()) {
        for (const id of removed) {
          targets.delete(id);
        }
      }
    }

    for (const components of this.#pairTargets.values()) {
      for (const [component, targets] of [...components]) {
        if (targets.some((target) => removed.has(target))) {
          components.set(
            component,
            targets.filter((target) => !removed.has(target)),
          );
        }
      }
    }
  }

  /** Whether the entity carries the tag; `undefined` when it must be read from storage. */
  knownTag(id: EntityId, name: string): boolean | undefined {
    return (
      this.#tags.get(id)?.get(name) ??
      (this.#entities.isFresh(id) || this.#tagsAll.has(id) ? false : undefined)
    );
  }

  /** Record that the tag is present or absent. */
  setTag(id: EntityId, name: string, present: boolean): void {
    let tags = this.#tags.get(id);

    if (!tags) {
      tags = new Map();
      this.#tags.set(id, tags);
    }

    tags.set(name, present);
  }

  /** Drop a tag fact that storage contradicted and end authoritativeness. */
  forgetTag(id: EntityId, name: string): void {
    this.#entities.dropAuthoritative(id);
    this.#tagsAll.delete(id);
    this.#tags.get(id)?.delete(name);
  }

  /** Copy of the component value, `absent` when known missing, or `undefined` when unhydrated. */
  knownComponent(id: EntityId, name: string): unknown {
    const facts = this.#components.get(id);

    if (facts?.has(name)) {
      const value = facts.get(name);
      return value === absent ? absent : structuredClone(value);
    }

    return this.#entities.isFresh(id) || this.#componentsAll.has(id)
      ? absent
      : undefined;
  }

  /** Record a component value (copied) or mark it absent. */
  setComponent(id: EntityId, name: string, value: unknown): void {
    let facts = this.#components.get(id);

    if (!facts) {
      facts = new Map();
      this.#components.set(id, facts);
    }

    facts.set(
      name,
      value === absent || value === undefined ? absent : structuredClone(value),
    );
  }

  /** Drop a component fact that storage contradicted and end authoritativeness. */
  forgetComponent(id: EntityId, name: string): void {
    this.#entities.dropAuthoritative(id);
    this.#componentsAll.delete(id);
    this.#components.get(id)?.delete(name);
  }

  /** Whether a component fact (present or absent) is known, without copying the value. */
  isComponentKnown(id: EntityId, name: string): boolean {
    return (
      this.#components.get(id)?.has(name) === true ||
      this.#entities.isFresh(id) ||
      this.#componentsAll.has(id)
    );
  }

  /** Copy of a pair-component value, `absent` when known missing, or `undefined` when unhydrated. */
  knownPair(source: EntityId, component: string, target: EntityId): unknown {
    const targets = this.#pairs.get(source)?.get(component);

    if (targets?.has(target)) {
      const value = targets.get(target);
      return value === absent ? absent : structuredClone(value);
    }

    return this.#entities.isFresh(source) ||
      this.#pairsComplete.get(source)?.has(component)
      ? absent
      : undefined;
  }

  /** Known pair targets for `(source, component)` when complete; `undefined` when storage must answer. */
  knownPairTargets(
    source: EntityId,
    component: string,
  ): readonly EntityId[] | undefined {
    const cached = this.#pairTargets.get(source)?.get(component);

    if (cached !== undefined) {
      return [...cached];
    }

    if (
      !this.#entities.isFresh(source) &&
      !this.#pairsComplete.get(source)?.has(component)
    ) {
      return undefined;
    }

    const targets = this.#pairs.get(source)?.get(component);

    if (!targets) {
      return [];
    }

    const out: EntityId[] = [];

    for (const [target, value] of targets) {
      if (value !== absent) {
        out.push(target);
      }
    }

    // Multiple targets must come from storage for allocation order.
    return out.length <= 1 ? out : undefined;
  }

  /** Record the complete pair-target list for one source and component. */
  setPairTargets(
    source: EntityId,
    component: string,
    targets: readonly EntityId[],
  ): void {
    this.#ensurePairTargetLists(source).set(component, [...targets]);

    if (targets.length === 0) {
      this.setPairs(source, component, new Map());
    }
  }

  /** Record a pair-component value (copied) or mark it absent. */
  setPair(
    source: EntityId,
    component: string,
    target: EntityId,
    value: unknown,
  ): void {
    const components = this.#ensurePairComponents(source);
    let targets = components.get(component);

    if (!targets) {
      targets = new Map();
      components.set(component, targets);
    }

    const missing = value === absent || value === undefined;
    targets.set(target, missing ? absent : structuredClone(value));
    this.#updatePairTargetList(source, component, target, missing);
  }

  /** Record the complete pair set of one source and component. */
  setPairs(
    source: EntityId,
    component: string,
    entries: ReadonlyMap<EntityId, unknown>,
  ): void {
    const targets = new Map<EntityId, unknown>();

    for (const [target, value] of entries) {
      targets.set(target, structuredClone(value));
    }

    this.#ensurePairComponents(source).set(component, targets);
    this.#ensurePairTargetLists(source).set(component, [...entries.keys()]);
    let complete = this.#pairsComplete.get(source);

    if (!complete) {
      complete = new Set();
      this.#pairsComplete.set(source, complete);
    }

    complete.add(component);
  }

  /** Drop a pair fact that storage contradicted and end authoritativeness. */
  forgetPair(source: EntityId, component: string, target: EntityId): void {
    this.#entities.dropAuthoritative(source);
    this.#pairsComplete.get(source)?.delete(component);
    this.#pairTargets.get(source)?.delete(component);
    this.#pairs.get(source)?.get(component)?.delete(target);
  }

  /** Mark every tag of `id` as hydrated. */
  markTagsAll(id: EntityId): void {
    this.#tagsAll.add(id);
  }

  /** Whether every tag of `id` was hydrated. */
  hasTagsAll(id: EntityId): boolean {
    return this.#tagsAll.has(id);
  }

  /** Mark every component of `id` as hydrated. */
  markComponentsAll(id: EntityId): void {
    this.#componentsAll.add(id);
  }

  /** Whether every component of `id` was hydrated. */
  hasComponentsAll(id: EntityId): boolean {
    return this.#componentsAll.has(id);
  }

  /** Component names currently hydrated for `id`. */
  hydratedComponentKeys(id: EntityId): string[] {
    return [...(this.#components.get(id)?.keys() ?? [])];
  }

  #ensurePairComponents(source: EntityId): Map<string, Map<EntityId, unknown>> {
    let components = this.#pairs.get(source);

    if (!components) {
      components = new Map();
      this.#pairs.set(source, components);
    }

    return components;
  }

  #ensurePairTargetLists(source: EntityId): Map<string, EntityId[]> {
    let targetLists = this.#pairTargets.get(source);

    if (!targetLists) {
      targetLists = new Map();
      this.#pairTargets.set(source, targetLists);
    }

    return targetLists;
  }

  #updatePairTargetList(
    source: EntityId,
    component: string,
    target: EntityId,
    missing: boolean,
  ): void {
    const list = this.#pairTargets.get(source)?.get(component);

    if (!list) {
      return;
    }

    if (missing) {
      this.#pairTargets.get(source)?.set(
        component,
        list.filter((id) => id !== target),
      );
    } else if (!list.includes(target)) {
      if (list.length === 0) {
        list.push(target);
      } else {
        // Adding a second target loses storage allocation order.
        this.#pairTargets.get(source)?.delete(component);
      }
    }
  }
}
