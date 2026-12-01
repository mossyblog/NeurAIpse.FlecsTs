import type { EntityId } from "../contracts/context";
import { childOfName } from "./definition";
import { absent } from "./shared";
import type { TxStateStore } from "./state-store";

/** What one Session staged for one entity and has not flushed yet. */
type StagedEntity = {
  /** The entity is created by a staged op: unrecorded facts are empty, it is not in the store. */
  created: boolean;
  name?: string | null;
  archived?: boolean;
  tags: Map<string, boolean>;
  /** Staged values; `absent` is a staged removal. */
  components: Map<string, unknown>;
  /** Staged pair-component values (`component -> target -> value | absent`). */
  pairs: Map<string, Map<EntityId, unknown>>;
  /** Staged complete target lists. */
  edges: Map<string, EntityId[]>;
};

/**
 * A Session's synchronous view of its entities: the attempt's `TxStateStore` (the applied
 * view, one copy of every fact) with the ops this Session staged but has not flushed laid on
 * top ("baseline + staged-op overlay", ecs-core.md D1).
 *
 * The overlay holds only what staging changed; every other read falls through to the store, so
 * nothing is stored twice. It belongs to the staging Session: guards, observers and read-only
 * Sessions read the store directly and never see an op the flush has not processed yet. The
 * flush drops the overlay once it has applied the ops to the store.
 */
export class StagedView {
  readonly #store: TxStateStore;
  readonly #entities = new Map<EntityId, StagedEntity>();
  readonly #destructed = new Set<EntityId>();

  constructor(store: TxStateStore) {
    this.#store = store;
  }

  /** Forget every staged fact; the flush has applied them to the store. */
  settle(): void {
    this.#entities.clear();
    this.#destructed.clear();
  }

  /** Stage a new entity: it reads as empty apart from its name and parent. */
  create(id: EntityId, name: string | null, parent: EntityId | null): void {
    this.#entities.set(id, {
      created: true,
      name,
      tags: new Map(),
      components: new Map(),
      pairs: new Map(),
      edges: new Map([[childOfName, parent ? [parent] : []]]),
    });
  }

  /** Stage a name (`null` clears it). */
  setName(id: EntityId, name: string | null): void {
    this.#entry(id).name = name;
  }

  /** Stage the archived flag. */
  setArchived(id: EntityId, archived: boolean): void {
    this.#entry(id).archived = archived;
  }

  /** Stage a tag as present or removed. */
  setTag(id: EntityId, name: string, present: boolean): void {
    this.#entry(id).tags.set(name, present);
  }

  /** Stage a component value, or a removal with the `absent` sentinel. */
  setComponent(id: EntityId, name: string, value: unknown): void {
    this.#entry(id).components.set(name, value);
  }

  /** Stage a pair-component value, or a removal with the `absent` sentinel. */
  setPair(
    id: EntityId,
    component: string,
    target: EntityId,
    value: unknown,
  ): void {
    const pairs = this.#entry(id).pairs;
    let targets = pairs.get(component);

    if (!targets) {
      targets = new Map();
      pairs.set(component, targets);
    }

    targets.set(target, value);
  }

  /** Stage the complete target list of a relationship. */
  setEdges(
    id: EntityId,
    relationship: string,
    targets: readonly EntityId[],
  ): void {
    this.#entry(id).edges.set(relationship, [...targets]);
  }

  /**
   * Stage the destruct of an entity and, through the parents this view knows, of its subtree.
   * Storage cascades further at flush time; the store learns the full set then.
   * @param root - Entity being destructed.
   * @returns The staged entity and every known descendant.
   */
  destruct(root: EntityId): ReadonlySet<EntityId> {
    const doomed = new Set<EntityId>([root]);
    const candidates = this.#parentedIds();
    let grew = true;

    while (grew) {
      grew = false;

      for (const id of candidates) {
        if (doomed.has(id) || this.#destructed.has(id)) {
          continue;
        }

        const parent = this.edges(id, childOfName)?.[0];

        if (parent !== undefined && doomed.has(parent)) {
          doomed.add(id);
          grew = true;
        }
      }
    }

    for (const id of doomed) {
      this.#destructed.add(id);
    }

    return doomed;
  }

  /** Whether a staged op creates the entity and has not been flushed. */
  isPending(id: EntityId): boolean {
    return this.#entities.get(id)?.created === true;
  }

  /** Whether the entity was destructed, staged or applied. */
  isDestructed(id: EntityId): boolean {
    return this.#destructed.has(id) || this.#store.isDestructed(id);
  }

  /** Whether the entity exists as far as this Session knows (staged create or known to exist). */
  isAlive(id: EntityId): boolean {
    return (
      !this.isDestructed(id) &&
      (this.isPending(id) || this.#store.knownExists(id))
    );
  }

  /** The name; `undefined` when it was not hydrated. */
  name(id: EntityId): string | null | undefined {
    const staged = this.#entities.get(id);

    if (staged?.name !== undefined) {
      return staged.name;
    }

    return staged?.created ? null : this.#store.knownName(id);
  }

  /** The archived flag; `undefined` when it was not hydrated. */
  archived(id: EntityId): boolean | undefined {
    const staged = this.#entities.get(id);

    if (staged?.archived !== undefined) {
      return staged.archived;
    }

    return staged?.created ? false : this.#store.knownArchived(id);
  }

  /** Whether the tag is present; `undefined` when tags were not hydrated. */
  tag(id: EntityId, name: string): boolean | undefined {
    const staged = this.#entities.get(id);
    const own = staged?.tags.get(name);

    if (own !== undefined) {
      return own;
    }

    return staged?.created ? false : this.#store.knownTag(id, name);
  }

  /**
   * The component value, `absent` when it is known missing, `undefined` when it was not
   * hydrated. The value is the staged or stored copy; callers parse and clone it.
   */
  component(id: EntityId, name: string): unknown {
    const staged = this.#entities.get(id);

    if (staged?.components.has(name)) {
      return staged.components.get(name);
    }

    return staged?.created ? absent : this.#store.knownComponent(id, name);
  }

  /**
   * The pair-component value, `absent` when known missing (or target destructed), `undefined`
   * when it was not hydrated.
   */
  pair(id: EntityId, component: string, target: EntityId): unknown {
    if (this.isDestructed(target)) {
      return absent;
    }

    const staged = this.#entities.get(id);
    const targets = staged?.pairs.get(component);

    if (targets?.has(target)) {
      return targets.get(target);
    }

    return staged?.created
      ? absent
      : this.#store.knownPair(id, component, target);
  }

  /**
   * The targets of a relationship without any staged-destructed entity; `undefined` when the
   * list was not hydrated.
   */
  edges(id: EntityId, relationship: string): readonly EntityId[] | undefined {
    const staged = this.#entities.get(id);
    const list =
      staged?.edges.get(relationship) ??
      (staged?.created ? [] : this.#store.knownEdges(id, relationship));

    if (list === undefined || this.#destructed.size === 0) {
      return list;
    }

    return list.filter((target) => !this.#destructed.has(target));
  }

  /** Every non-destructed target in every edge list known or staged for an entity, each once. */
  edgeTargets(id: EntityId): EntityId[] {
    if (this.isDestructed(id)) {
      return [];
    }

    const staged = this.#entities.get(id);
    const targets = new Set<EntityId>();

    if (!staged?.created) {
      for (const [relationship, list] of this.#store.knownEdgeEntries(id)) {
        if (!staged?.edges.has(relationship)) {
          for (const target of list) {
            if (!this.isDestructed(target)) {
              targets.add(target);
            }
          }
        }
      }
    }

    if (staged) {
      for (const list of staged.edges.values()) {
        for (const target of list) {
          if (!this.isDestructed(target)) {
            targets.add(target);
          }
        }
      }
    }

    return [...targets];
  }

  #entry(id: EntityId): StagedEntity {
    let staged = this.#entities.get(id);

    if (!staged) {
      staged = {
        created: false,
        tags: new Map(),
        components: new Map(),
        pairs: new Map(),
        edges: new Map(),
      };
      this.#entities.set(id, staged);
    }

    return staged;
  }

  /** Every entity with a known or staged parent, the candidates of a subtree walk. */
  #parentedIds(): EntityId[] {
    return [
      ...new Set([
        ...this.#store.parentedIds(),
        ...[...this.#entities]
          .filter(([, staged]) => staged.edges.has(childOfName))
          .map(([id]) => id),
      ]),
    ];
  }
}
