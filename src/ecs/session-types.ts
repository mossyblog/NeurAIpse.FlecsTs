import type { EntityId } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import type { Pair, Query, QueryId } from "./query";
import type {
  ReadSessionEntity,
  SessionEndpoint,
  SessionEntity,
} from "./session-entity";
import type { SessionObserverDispatch } from "./session-observer";
import type { SessionLookupOptions, SessionPathFormat } from "./session-paths";
import type { SessionCreateOptions } from "./session-stage";
import type { EntityHistoryEntry } from "./storage";
import type { EntityHistoryReadOptions, Transaction } from "./transaction";

export type {
  ReadSessionEntity,
  SessionEndpoint,
  SessionEntity,
} from "./session-entity";
export type { SessionCreateOptions } from "./session-stage";

export type SessionLoadOptions = Readonly<{
  include?: readonly (Tag | Component | Relationship)[];
}>;

/** Find or create the entity a path names (D5); `parent` makes the path relative to it. */
export type SessionCreatePathOptions = SessionPathFormat &
  Readonly<{ path: string; parent?: SessionEndpoint }>;

export type SessionLookupRequest = SessionLookupOptions;

/** What a `Session` can be created with. */
export type SessionOptions = Readonly<{
  /** Observers of this Session's changes; they receive the Session (ecs-core.md D3b). */
  observers?: SessionObserverDispatch;
}>;

export interface ReadSession {
  load(id: EntityId, options?: SessionLoadOptions): Promise<ReadSessionEntity>;
  tryLoad(
    id: EntityId,
    options?: SessionLoadOptions,
  ): Promise<ReadSessionEntity | undefined>;
  loadMany(
    ids: readonly EntityId[],
    options?: SessionLoadOptions,
  ): Promise<Map<EntityId, ReadSessionEntity>>;
  ref(id: EntityId): Promise<ReadSessionEntity>;
  query(terms?: readonly QueryId[]): Query;
  pair(definition: Component | Relationship, target: SessionEndpoint): Pair;
  history(
    target: SessionEndpoint,
    options?: EntityHistoryReadOptions,
  ): Promise<EntityHistoryEntry[]>;
  entityExists(id: EntityId): Promise<boolean>;
  hasResourceAccess(id: EntityId, permission: string): Promise<boolean>;
  hasOperationAccess(permission: string, feature: string): Promise<boolean>;
  projectionRevision(
    cacheFlag: string,
    view?: string,
  ): ReturnType<Transaction["projectionRevision"]>;
  /** Resolve a path to its entity; `undefined` when it does not exist or the actor cannot read it. */
  lookup(
    path: string,
    options?: SessionLookupRequest,
  ): Promise<ReadSessionEntity | undefined>;
  /** Follow `relationship` from `id` when it carries the tag(s); only readable targets are returned. */
  matchTargets(
    id: EntityId,
    tag: Tag,
    relationship: Relationship,
    requiredTag?: Tag,
  ): Promise<ReadSessionEntity[]>;
  /** Every pair of `component`, as source/target entities with the value; hidden ends drop the row. */
  queryPairs<T>(
    component: Component<T>,
  ): Promise<
    { source: ReadSessionEntity; target: ReadSessionEntity; value: T }[]
  >;
}

export interface Session
  extends Omit<
    ReadSession,
    | "load"
    | "tryLoad"
    | "loadMany"
    | "ref"
    | "lookup"
    | "matchTargets"
    | "queryPairs"
  > {
  create(options?: SessionCreateOptions): SessionEntity;
  /** Find or create the entity a path names: an immediate, guarded write (existing segments are reused, not re-guarded). */
  create(options: SessionCreatePathOptions): Promise<SessionEntity>;
  lookup(
    path: string,
    options?: SessionLookupRequest,
  ): Promise<SessionEntity | undefined>;
  matchTargets(
    id: EntityId,
    tag: Tag,
    relationship: Relationship,
    requiredTag?: Tag,
  ): Promise<SessionEntity[]>;
  queryPairs<T>(
    component: Component<T>,
  ): Promise<{ source: SessionEntity; target: SessionEntity; value: T }[]>;
  load(id: EntityId, options?: SessionLoadOptions): Promise<SessionEntity>;
  tryLoad(
    id: EntityId,
    options?: SessionLoadOptions,
  ): Promise<SessionEntity | undefined>;
  loadMany(
    ids: readonly EntityId[],
    options?: SessionLoadOptions,
  ): Promise<Map<EntityId, SessionEntity>>;
  ref(id: EntityId): Promise<SessionEntity>;
  flush(): Promise<void>;
  lockEntities(entities: readonly SessionEndpoint[]): Promise<boolean>;
  enqueue(event: Readonly<{ name: string; payload: unknown }>): Promise<string>;
  publishView(view: string, value: unknown): Promise<void>;
  invalidateVisibility(): Promise<void>;
}
