import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import type { EntityTypeEntry } from "./entity-type";
import type { EcsEvent } from "./observer";
import type { EntityHistoryEntry } from "./storage";
import type { EntityHistoryReadOptions } from "./transaction";

/** The synchronous reads, and the pair fetch, a handle answers from its Session's hydrated view. */
export interface SessionEntityReads {
  readName(id: EntityId): string | null;
  readArchived(id: EntityId): boolean;
  readComponent<T>(
    id: EntityId,
    component: Component<T>,
    target?: SessionEndpoint,
  ): T | undefined;
  readHas(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): boolean;
  readOwns(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): boolean;
  readTargets(id: EntityId, relationship: Relationship): readonly EntityId[];
  readTarget(
    id: EntityId,
    relationship: Relationship,
    index: number,
  ): EntityId | undefined;
  fetchComponent<T>(
    id: EntityId,
    component: Component<T>,
    target?: SessionEndpoint,
  ): Promise<T | undefined>;
}

/** The reads a handle answers from storage, after its Session applied what it staged. */
export interface SessionEntityFetches {
  fetchPairs<T>(
    id: EntityId,
    component: Component<T>,
  ): Promise<{ target: EntityId; value: T }[]>;
  fetchChildren(id: EntityId): Promise<readonly EntityId[]>;
  fetchType(id: EntityId): Promise<readonly EntityTypeEntry[]>;
}

/** The writes a handle stages on its Session. */
export interface SessionEntityStage {
  add(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): void;
  set<T>(
    id: EntityId,
    component: Component<T>,
    value: T,
    target?: SessionEndpoint,
  ): void;
  remove(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): void;
  emit(id: EntityId, event: EcsEvent, payload: unknown): void;
  setName(id: EntityId, name: string | null): void;
  archive(id: EntityId): void;
  restore(id: EntityId): void;
  destruct(id: EntityId): void;
}

/** What an entity handle needs from the `Session` that issued it. */
export interface SessionEntityHost {
  readonly reads: SessionEntityReads;
  readonly fetches: SessionEntityFetches;
  readonly stage: SessionEntityStage;
  history(
    target: SessionEndpoint,
    options?: EntityHistoryReadOptions,
  ): Promise<EntityHistoryEntry[]>;
}

export type SessionEndpoint = SessionEntity | ReadSessionEntity | EntityId;

/**
 * An entity as a `Session` reads it. Reads are synchronous over what the entity's load
 * hydrated (and what the Session staged); `fetch`, `pairs`, `children` and `type` read
 * storage, after the Session's staged writes were applied, and cannot be answered
 * synchronously. An entity the row filter hides is never returned from a target, child or
 * pair list.
 */
export interface ReadSessionEntity {
  readonly id: EntityId;
  readonly name: string | null;
  readonly isArchived: boolean;
  get<T>(component: Component<T>): T | undefined;
  /** The value of a pair component for `target`; the pair must be staged or fetched first. */
  get<T>(component: Component<T>, target: SessionEndpoint): T | undefined;
  has(kind: Tag | Component | Relationship, target?: SessionEndpoint): boolean;
  /** Direct membership only: an inherited (IsA) tag or component does not count. */
  owns(kind: Tag | Component | Relationship, target?: SessionEndpoint): boolean;
  targets(relationship: Relationship): readonly EntityId[];
  /** The zero-based `index`th target of a relationship, in the order `targets` lists them. */
  target(relationship: Relationship, index?: number): EntityId | undefined;
  fetch<T>(component: Component<T>): Promise<T | undefined>;
  fetch<T>(
    component: Component<T>,
    target: SessionEndpoint,
  ): Promise<T | undefined>;
  /** Every pair of a component this entity is the source of, with its target and value. */
  pairs<T>(component: Component<T>): Promise<{ target: EntityId; value: T }[]>;
  /** The ids of the entity's immediate ChildOf children. */
  children(): Promise<readonly EntityId[]>;
  /** The entity's direct type IDs in registry definition order. */
  type(): Promise<readonly EntityTypeEntry[]>;
  history(options?: EntityHistoryReadOptions): Promise<EntityHistoryEntry[]>;
}

export interface SessionEntity extends ReadSessionEntity {
  add(kind: Tag | Component): this;
  add(relationship: Relationship, target: SessionEndpoint): this;
  set<T>(component: Component<T>, value: T): this;
  set<T>(component: Component<T>, target: SessionEndpoint, value: T): this;
  remove(kind: Tag | Component): this;
  remove(relationship: Relationship, target: SessionEndpoint): this;
  remove<T>(component: Component<T>, target: SessionEndpoint): this;
  /** Stage a custom event for observers; built-in mutation events cannot be emitted. */
  emit(event: EcsEvent, payload?: unknown): this;
  setName(name: string | null): this;
  archive(): this;
  restore(): this;
  destruct(): this;
}

export class ReadSessionEntityImpl implements ReadSessionEntity {
  readonly #id: EntityId;
  protected readonly host: SessionEntityHost;

  constructor(id: EntityId, session: SessionEntityHost) {
    this.#id = id;
    this.host = session;
    Object.freeze(this);
  }

  get id(): EntityId {
    return this.#id;
  }

  get name(): string | null {
    return this.host.reads.readName(this.#id);
  }

  get isArchived(): boolean {
    return this.host.reads.readArchived(this.#id);
  }

  get<T>(component: Component<T>, target?: SessionEndpoint): T | undefined {
    return this.host.reads.readComponent(this.#id, component, target);
  }

  has(kind: Tag | Component | Relationship, target?: SessionEndpoint): boolean {
    return this.host.reads.readHas(this.#id, kind, target);
  }

  owns(
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): boolean {
    return this.host.reads.readOwns(this.#id, kind, target);
  }

  targets(relationship: Relationship): readonly EntityId[] {
    return this.host.reads.readTargets(this.#id, relationship);
  }

  target(relationship: Relationship, index = 0): EntityId | undefined {
    return this.host.reads.readTarget(this.#id, relationship, index);
  }

  fetch<T>(
    component: Component<T>,
    target?: SessionEndpoint,
  ): Promise<T | undefined> {
    return this.host.reads.fetchComponent(this.#id, component, target);
  }

  pairs<T>(component: Component<T>): Promise<{ target: EntityId; value: T }[]> {
    return this.host.fetches.fetchPairs(this.#id, component);
  }

  children(): Promise<readonly EntityId[]> {
    return this.host.fetches.fetchChildren(this.#id);
  }

  type(): Promise<readonly EntityTypeEntry[]> {
    return this.host.fetches.fetchType(this.#id);
  }

  history(options?: EntityHistoryReadOptions): Promise<EntityHistoryEntry[]> {
    return this.host.history(this.#id, options);
  }
}

/** The writable handle; the Session hands it out as a `SessionEntity`. */
export class SessionEntityImpl extends ReadSessionEntityImpl {
  add(kind: Tag | Component | Relationship, target?: SessionEndpoint): this {
    this.host.stage.add(this.id, kind, target);
    return this;
  }

  set<T>(component: Component<T>, value: T): this;
  set<T>(component: Component<T>, target: SessionEndpoint, value: T): this;
  set<T>(
    component: Component<T>,
    valueOrTarget: T | SessionEndpoint,
    pairValue?: T,
  ): this {
    if (arguments.length === 3) {
      this.host.stage.set(
        this.id,
        component,
        pairValue as T,
        valueOrTarget as SessionEndpoint,
      );
    } else {
      this.host.stage.set(this.id, component, valueOrTarget as T);
    }

    return this;
  }

  remove(kind: Tag | Component | Relationship, target?: SessionEndpoint): this {
    this.host.stage.remove(this.id, kind, target);
    return this;
  }

  emit(event: EcsEvent, payload?: unknown): this {
    this.host.stage.emit(this.id, event, payload);
    return this;
  }

  setName(name: string | null): this {
    this.host.stage.setName(this.id, name);
    return this;
  }

  archive(): this {
    this.host.stage.archive(this.id);
    return this;
  }

  restore(): this {
    this.host.stage.restore(this.id);
    return this;
  }

  destruct(): this {
    this.host.stage.destruct(this.id);
    return this;
  }
}

/** The canonical id an endpoint (handle or id) names. */
export function endpointToId(target: SessionEndpoint): EntityId {
  if (typeof target === "string") {
    return entityIdSchema.parse(target);
  }

  return entityIdSchema.parse(target.id);
}
