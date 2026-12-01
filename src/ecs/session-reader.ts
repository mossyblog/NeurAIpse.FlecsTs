import type { EntityId } from "../contracts/context";
import { isAName } from "./definition";
import type { Component, Relationship, Tag } from "./definition";
import { BaseWalk } from "./inheritance";
import { AccessError, InvariantError, ValidationError } from "./errors";
import { endpointToId } from "./session-entity";
import type { SessionQueries } from "./session-queries";
import type { SessionEndpoint } from "./session-entity";
import type { SessionHydration } from "./session-hydration";
import { absent } from "./shared";
import type { StagedView } from "./staged-view";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { assertValue } from "./value";

/**
 * A Session's synchronous reads: handle properties and `get` / `has` / `targets` answered from
 * the staged view over the attempt's store, the IsA walk for inherited values, and `fetch`,
 * which hydrates what a read needs first. A read never touches storage on its own: what is not
 * hydrated is an error, never a guess.
 */
export class SessionReader {
  readonly #tx: Transaction;
  readonly #store: TxStateStore;
  readonly #view: StagedView;
  readonly #hydration: SessionHydration;
  readonly #queries: SessionQueries;
  readonly #load: (
    id: EntityId,
    options: { include: readonly (Tag | Component | Relationship)[] },
  ) => Promise<unknown>;

  constructor(
    tx: Transaction,
    store: TxStateStore,
    view: StagedView,
    hydration: SessionHydration,
    queries: SessionQueries,
    load: (
      id: EntityId,
      options: { include: readonly (Tag | Component | Relationship)[] },
    ) => Promise<unknown>,
  ) {
    this.#tx = tx;
    this.#store = store;
    this.#view = view;
    this.#hydration = hydration;
    this.#queries = queries;
    this.#load = load;
  }

  #requireAlive(id: EntityId): void {
    if (!this.#view.isAlive(id) || this.#hydration.isHidden(id)) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /**
   * The entities an inherited (IsA) read may consult, in Flecs order: depth-first pre-order,
   * first match wins. A base nobody has decided the row filter for is not "readable by
   * default": the walk refuses it until it is loaded.
   */
  #findInheritedMatch<R>(
    id: EntityId,
    kind: Tag | Component,
    checkDirect: (baseId: EntityId) => R | undefined,
  ): R | undefined {
    const walk = new BaseWalk(id, this.#directBases(id));

    for (let baseId = walk.next(); baseId !== undefined; baseId = walk.next()) {
      if (this.#view.isDestructed(baseId)) {
        continue;
      }

      const readable = this.#tx.hasRowFilter()
        ? this.#store.knownReadable(baseId)
        : true;

      if (readable === false) {
        continue;
      }

      if (readable === undefined || !this.#view.isAlive(baseId)) {
        throw new InvariantError(
          `inherited ${kind.kind} ${kind.name} requires loading IsA ancestor ${baseId}; use session.load() or await fetch()`,
        );
      }

      const found = checkDirect(baseId);

      if (found !== undefined) {
        return found;
      }

      walk.descend(this.#directBases(baseId));
    }

    return undefined;
  }

  #directBases(id: EntityId): readonly EntityId[] {
    const bases = this.#view.edges(id, isAName);

    if (!bases) {
      throw new InvariantError(
        `relationship ${isAName} was not hydrated on ${id}; include it in session.load()`,
      );
    }

    return bases;
  }

  #readInheritedComponent<T>(id: EntityId, component: Component<T>): unknown {
    return this.#findInheritedMatch(id, component, (baseId) => {
      const value = this.#view.component(baseId, component.name);

      if (value === undefined) {
        throw new InvariantError(
          `component ${component.name} was not hydrated on IsA ancestor ${baseId}; include it in session.load() or await fetch()`,
        );
      }

      return value === absent ? undefined : value;
    });
  }

  #readInheritedHasTag(id: EntityId, tag: Tag): boolean {
    return (
      this.#findInheritedMatch(id, tag, (baseId) => {
        const explicit = this.#view.tag(baseId, tag.name);

        if (explicit === undefined) {
          throw new InvariantError(
            `tags were not hydrated on IsA ancestor ${baseId}; use session.load() first`,
          );
        }

        return explicit ? true : undefined;
      }) ?? false
    );
  }

  readName(id: EntityId): string | null {
    this.#tx.check();
    this.#requireAlive(id);
    const name = this.#view.name(id);

    if (name === undefined) {
      throw new InvariantError(
        `entity name was not hydrated for ${id}; load the entity first`,
      );
    }

    return name;
  }

  readArchived(id: EntityId): boolean {
    this.#tx.check();
    this.#requireAlive(id);
    const archived = this.#view.archived(id);

    if (archived === undefined) {
      throw new InvariantError(
        `entity archived state was not hydrated for ${id}; load the entity first`,
      );
    }

    return archived;
  }

  readComponent<T>(
    id: EntityId,
    component: Component<T>,
    target?: SessionEndpoint,
  ): T | undefined {
    this.#tx.check();
    this.#tx.assertDefinition(component, "component");
    this.#requireAlive(id);

    if (target !== undefined) {
      return this.#readPair(id, component, endpointToId(target));
    }

    let raw = this.#view.component(id, component.name);

    if (raw === undefined) {
      throw new InvariantError(
        `component ${component.name} was not hydrated on ${id}; include it in session.load() or await fetch()`,
      );
    }

    if (raw === absent) {
      if (!this.#tx.definitions.isInheritable(component)) {
        return undefined;
      }

      raw = this.#readInheritedComponent(id, component);

      if (raw === undefined) {
        return undefined;
      }
    }

    const parsed = component.schema.parse(raw);
    assertValue(parsed, component.schema);
    return structuredClone(parsed);
  }

  readHas(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): boolean {
    return this.#has(id, kind, target, true);
  }

  /** Direct membership: like `readHas`, but an IsA base never answers. */
  readOwns(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): boolean {
    return this.#has(id, kind, target, false);
  }

  #has(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target: SessionEndpoint | undefined,
    inherit: boolean,
  ): boolean {
    this.#tx.check();
    this.#tx.assertDefinition(kind, kind.kind);
    this.#requireAlive(id);

    if (kind.kind === "tag") {
      if (target !== undefined) {
        throw new ValidationError("tag cannot have a target");
      }

      const explicit = this.#view.tag(id, kind.name);

      if (explicit === undefined) {
        throw new InvariantError(
          `tags were not hydrated on ${id}; use session.load() first`,
        );
      }

      if (explicit) {
        return true;
      }

      return inherit && this.#tx.definitions.isInheritable(kind)
        ? this.#readInheritedHasTag(id, kind)
        : false;
    }

    if (kind.kind === "component") {
      if (target !== undefined) {
        return this.#readPair(id, kind, endpointToId(target)) !== undefined;
      }

      const direct = this.#view.component(id, kind.name);

      if (direct === undefined) {
        throw new InvariantError(
          `component ${kind.name} was not hydrated on ${id}; include it in session.load()`,
        );
      }

      if (direct !== absent) {
        return true;
      }

      return inherit && this.#tx.definitions.isInheritable(kind)
        ? this.#readInheritedComponent(id, kind) !== undefined
        : false;
    }

    const list = this.#targetsOf(id, kind.name);

    if (target === undefined) {
      return list.length > 0;
    }

    return list.includes(endpointToId(target));
  }

  /**
   * Whether the row filter hides an entity, by the verdict recorded when the entity that points
   * at it was hydrated. No verdict is never "readable": it is an error, like the IsA walk's.
   */
  #hidden(id: EntityId): boolean {
    if (!this.#tx.hasRowFilter()) {
      return false;
    }

    const verdict = this.#store.knownReadable(id);

    if (verdict === undefined) {
      throw new InvariantError(
        `row-filter verdict for ${id} was not decided; load the entity that refers to it again`,
      );
    }

    return !verdict;
  }

  /** A pair value the Session staged or hydrated in the store; an unread pair is an error, never a guess. */
  #readPair<T>(
    id: EntityId,
    component: Component<T>,
    target: EntityId,
  ): T | undefined {
    if (this.#view.isDestructed(target)) {
      return undefined;
    }

    if (this.#hidden(target)) {
      return undefined;
    }

    const raw = this.#view.pair(id, component.name, target);

    if (raw === undefined) {
      throw new InvariantError(
        `pair ${component.name} for ${target} was not hydrated on ${id}; await fetch(component, target) or pairs(component) first`,
      );
    }

    if (raw === absent) {
      return undefined;
    }

    const parsed = component.schema.parse(raw);
    assertValue(parsed, component.schema);
    return structuredClone(parsed);
  }

  readTargets(id: EntityId, relationship: Relationship): readonly EntityId[] {
    this.#tx.check();
    this.#tx.assertDefinition(relationship, "relationship");
    this.#requireAlive(id);
    return Object.freeze([...this.#targetsOf(id, relationship.name)]);
  }

  readTarget(
    id: EntityId,
    relationship: Relationship,
    index: number,
  ): EntityId | undefined {
    if (!Number.isSafeInteger(index) || index < 0) {
      throw new ValidationError("invalid target index");
    }

    return this.readTargets(id, relationship)[index];
  }

  /** The targets of a relationship, without the ones the row filter hides. */
  #targetsOf(id: EntityId, relationship: string): readonly EntityId[] {
    const list = this.#view.edges(id, relationship);

    if (!list) {
      throw new InvariantError(
        `relationship ${relationship} was not hydrated on ${id}; include it in session.load()`,
      );
    }

    return this.#tx.hasRowFilter()
      ? list.filter((target) => !this.#hidden(target))
      : list;
  }

  async fetchComponent<T>(
    id: EntityId,
    component: Component<T>,
    target?: SessionEndpoint,
  ): Promise<T | undefined> {
    if (target !== undefined) {
      return this.#queries.fetchPair(id, component, endpointToId(target));
    }

    this.#tx.check();
    this.#tx.assertDefinition(component, "component");
    this.#requireAlive(id);
    const direct = this.#view.component(id, component.name);

    if (direct !== undefined && direct !== absent) {
      return this.readComponent(id, component);
    }

    const inheritable = this.#tx.definitions.isInheritable(component);

    if (direct !== undefined && !inheritable) {
      return undefined;
    }

    const bases = this.#view.edges(id, isAName);

    if (direct !== undefined && bases !== undefined) {
      if (!bases.length) {
        return undefined;
      }

      await this.#hydration.hydrateAncestors([id], [component.name], [isAName]);
      return this.readComponent(id, component);
    }

    await this.#load(id, { include: [component] });
    return this.readComponent(id, component);
  }
}
