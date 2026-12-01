import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import type { CoreObservers } from "./core-context";
import type { Component, Definition, Relationship, Tag } from "./definition";
import { AccessError, InvariantError, ValidationError } from "./errors";
import { matchSubject } from "./observer-match";
import type { Pair, Query, QueryId, QueryRow, QueryTerm } from "./query";
import type { Registry } from "./registry";
import {
  endpointToId,
  ReadSessionEntityImpl,
  SessionEntityImpl,
  type ReadSessionEntity,
  type SessionEndpoint,
  type SessionEntity,
  type SessionEntityHost,
} from "./session-entity";
import { flushStagedOps } from "./session-flush";
import { SessionHydration } from "./session-hydration";
import { loadSessionEntities, lockSessionEntities } from "./session-load";
import type {
  ObservedEvent,
  SessionObserverDispatch,
} from "./session-observer";
import { SessionPaths } from "./session-paths";
import { SessionQueries } from "./session-queries";
import { SessionReader } from "./session-reader";
import { SessionStager } from "./session-stage";
import type {
  Session,
  SessionCreateOptions,
  SessionCreatePathOptions,
  SessionLoadOptions,
  SessionLookupRequest,
} from "./session-types";
import { StagedView } from "./staged-view";
import type { TxStateStore } from "./state-store";
import type { EntityHistoryEntry } from "./storage";
import type { EntityHistoryReadOptions, Transaction } from "./transaction";
import { internalReadsOf, internalStateOf } from "./transaction-internals";

/**
 * Session state is one copy: the attempt's `TxStateStore` holds every hydrated fact, and the
 * `StagedView` lays this Session's unflushed ops over it.
 */
export class SessionImpl {
  readonly #tx: Transaction;
  readonly #readOnly: boolean;
  readonly #store: TxStateStore;
  readonly #view: StagedView;
  readonly #hydration: SessionHydration;
  readonly #queries: SessionQueries;
  readonly #paths: SessionPaths;
  readonly #reader: SessionReader;
  readonly #stager: SessionStager;
  readonly #host: SessionEntityHost;
  readonly #observers: SessionObserverDispatch | undefined;
  readonly #entities = new Map<EntityId, SessionEntityImpl>();
  readonly #readEntities = new Map<EntityId, ReadSessionEntityImpl>();
  #flushing = false;
  #facade: Session | undefined;

  constructor(
    tx: Transaction,
    readOnly: boolean,
    observers?: SessionObserverDispatch,
  ) {
    this.#observers = observers;
    this.#tx = tx;
    this.#readOnly = readOnly;
    this.#store = internalStateOf(tx);
    this.#view = new StagedView(this.#store);
    this.#hydration = new SessionHydration(tx, this.#store, this.#view);
    this.#queries = new SessionQueries(
      tx,
      this.#store,
      this.#view,
      this.#hydration,
      () => this.#flushPending(),
    );
    this.#paths = new SessionPaths(tx, this.#store, this.#hydration);
    this.#reader = new SessionReader(
      tx,
      this.#store,
      this.#view,
      this.#hydration,
      this.#queries,
      (id, options) => this.load(id, options),
    );
    this.#stager = new SessionStager(tx, this.#view, () =>
      this.#assertWritable(),
    );
    this.#host = {
      reads: this.#reader,
      fetches: this.#queries,
      stage: this.#stager,
      history: (target, options) => this.history(target, options),
    };

    if (!readOnly) {
      internalReadsOf(tx).onBeforeRead(async (scope) => {
        if (scope === "scan") {
          await this.#flushPending();
        }
      });
    }
  }

  async #flushPending(): Promise<void> {
    if (!this.#flushing && this.#stager.pending) {
      await this.flush();
    }
  }

  #assertOpen(): void {
    this.#tx.check();
  }

  #assertWritable(): void {
    this.#assertOpen();

    if (this.#readOnly) {
      throw new InvariantError("read-only ECS session");
    }

    if (this.#flushing) {
      throw new InvariantError("cannot queue session mutations during flush");
    }
  }

  #handle(id: EntityId): SessionEntityImpl {
    let handle = this.#entities.get(id);

    if (!handle) {
      handle = new SessionEntityImpl(id, this.#host);
      this.#entities.set(id, handle);
    }

    return handle;
  }

  /** Stable read-only handle for an entity id in this session. */
  readHandle(id: EntityId): ReadSessionEntity {
    let handle = this.#readEntities.get(id);

    if (!handle) {
      handle = new ReadSessionEntityImpl(id, this.#host);
      this.#readEntities.set(id, handle);
    }

    return handle;
  }

  #evictHandles(ids: Iterable<EntityId>): void {
    for (const id of ids) {
      this.#entities.delete(id);
      this.#readEntities.delete(id);
    }
  }

  create(options?: SessionCreateOptions): SessionEntity;
  create(options: SessionCreatePathOptions): Promise<SessionEntity>;
  create(
    options?: SessionCreateOptions | SessionCreatePathOptions,
  ): SessionEntity | Promise<SessionEntity> {
    if (options && "path" in options) {
      return this.#createPath(options);
    }

    return this.#handle(this.#stager.create(options));
  }

  async #createPath(options: SessionCreatePathOptions): Promise<SessionEntity> {
    this.#assertWritable();
    await this.#flushPending();
    return this.load(await this.#paths.create(options.path, options));
  }

  async lookup(
    path: string,
    options: SessionLookupRequest = {},
  ): Promise<SessionEntity | undefined> {
    this.#assertOpen();
    await this.#flushPending();
    const id = await this.#paths.lookup(path, options);
    return id === undefined ? undefined : this.tryLoad(id);
  }

  async matchTargets(
    id: EntityId,
    tag: Tag,
    relationship: Relationship,
    requiredTag?: Tag,
  ): Promise<SessionEntity[]> {
    this.#assertOpen();
    const ids = await this.#queries.matchTargets(
      id,
      tag,
      relationship,
      requiredTag,
    );
    const loaded = await this.loadMany(ids);
    return ids.flatMap((target) => loaded.get(target) ?? []);
  }

  async queryPairs<T>(
    component: Component<T>,
  ): Promise<{ source: SessionEntity; target: SessionEntity; value: T }[]> {
    this.#assertOpen();
    const rows = await this.#queries.queryPairs(component);
    const handles = await this.loadMany(
      rows.flatMap((row) => [row.source, row.target]),
    );
    return rows.flatMap((row) => {
      const source = handles.get(row.source);
      const target = handles.get(row.target);
      return source && target ? [{ source, target, value: row.value }] : [];
    });
  }

  async load(
    id: EntityId,
    options?: SessionLoadOptions,
  ): Promise<SessionEntity> {
    const entity = await this.tryLoad(id, options);

    if (!entity) {
      throw new AccessError("not_found", "entity not found");
    }

    return entity;
  }

  async tryLoad(
    id: EntityId,
    options?: SessionLoadOptions,
  ): Promise<SessionEntity | undefined> {
    const checked = entityIdSchema.parse(id);
    const map = await this.loadMany([checked], options);
    return map.get(checked);
  }

  async loadMany(
    ids: readonly EntityId[],
    options?: SessionLoadOptions,
  ): Promise<Map<EntityId, SessionEntity>> {
    this.#assertOpen();
    return loadSessionEntities({
      tx: this.#tx,
      store: this.#store,
      view: this.#view,
      hydration: this.#hydration,
      ids,
      options,
      handle: (id) => this.#handle(id),
    });
  }

  async ref(id: EntityId): Promise<SessionEntity> {
    this.#assertOpen();
    const checked = entityIdSchema.parse(id);

    if (
      !(await this.#hydration.mayRead(checked)) ||
      (!this.#view.isAlive(checked) &&
        (this.#view.isDestructed(checked) ||
          !(await this.#tx.run(() => this.#tx.txEntityExists(checked)))))
    ) {
      throw new AccessError("not_found", "entity not found");
    }

    return this.#handle(checked);
  }

  async flush(): Promise<void> {
    this.#assertWritable();

    if (!this.#stager.pending) {
      return;
    }

    this.#flushing = true;

    try {
      const ops = this.#stager.drain();
      await this.#hydration.prehydrate(ops.map(({ op }) => op));
      this.#view.settle();
      await flushStagedOps(this.#tx, ops, this.#coreObservers());
    } finally {
      this.#flushing = false;
    }
  }

  #coreObservers(): CoreObservers {
    const dispatch = this.#observers;
    return {
      interested: (event, id) => dispatch?.interested(event, id) ?? false,
      deliver: (observed) => this.#deliverObserved(observed),
      removed: (ids) => {
        this.#evictHandles(ids);
      },
    };
  }

  async #deliverObserved(observed: ObservedEvent): Promise<void> {
    const dispatch = this.#observers;
    const session = this.#facade;

    if (!dispatch || !session) {
      return;
    }

    this.#flushing = false;

    try {
      await dispatch.deliver(session, observed);
      await this.#flushPending();
    } finally {
      this.#flushing = true;
    }
  }

  /** Attach the public facade handed to session observers. */
  bind(facade: Session): void {
    this.#facade = facade;
  }

  query(terms?: readonly QueryId[]): Query {
    this.#assertOpen();
    return this.#tx.readOnlyView().query(terms);
  }

  pair(definition: Definition, target: SessionEndpoint): Pair {
    this.#assertOpen();

    if (definition.kind !== "component" && definition.kind !== "relationship") {
      throw new ValidationError("pair requires a component or relationship");
    }

    return this.#tx.pair(definition, endpointToId(target));
  }

  history(
    target: SessionEndpoint,
    options?: EntityHistoryReadOptions,
  ): Promise<EntityHistoryEntry[]> {
    this.#assertOpen();
    return this.#tx.history(endpointToId(target), options);
  }

  async entityExists(id: EntityId): Promise<boolean> {
    this.#assertOpen();
    const checked = entityIdSchema.parse(id);

    if (this.#view.isDestructed(checked)) {
      return false;
    }

    if (this.#view.isPending(checked)) {
      return this.#hydration.mayRead(checked);
    }

    return this.#tx.entityExists(checked);
  }

  async hasResourceAccess(id: EntityId, permission: string): Promise<boolean> {
    this.#assertOpen();
    await this.#flushPending();
    return this.#tx.hasResourceAccess(id, permission);
  }

  async hasOperationAccess(
    permission: string,
    feature: string,
  ): Promise<boolean> {
    this.#assertOpen();
    await this.#flushPending();
    return this.#tx.hasOperationAccess(permission, feature);
  }

  projectionRevision(cacheFlag: string, view?: string) {
    this.#assertOpen();
    return this.#tx.projectionRevision(cacheFlag, view);
  }

  async lockEntities(entities: readonly SessionEndpoint[]): Promise<boolean> {
    this.#assertWritable();

    if (this.#stager.pending) {
      await this.flush();
    }

    return lockSessionEntities({
      tx: this.#tx,
      store: this.#store,
      view: this.#view,
      hydration: this.#hydration,
      entities,
      trackedIds: [...this.#entities.keys(), ...this.#readEntities.keys()],
      loadMany: (batch) => this.loadMany(batch),
      evict: (ids) => this.#evictHandles(ids),
    });
  }

  async enqueue(
    event: Readonly<{ name: string; payload: unknown }>,
  ): Promise<string> {
    this.#assertWritable();
    const id = this.#stager.enqueue(event);
    await this.flush();
    return id;
  }

  async publishView(view: string, value: unknown): Promise<void> {
    this.#assertWritable();
    this.#stager.publishView(view, value);
    await this.flush();
  }

  async invalidateVisibility(): Promise<void> {
    this.#assertWritable();
    this.#stager.invalidateVisibility();
    await this.flush();
  }

  match(terms: readonly QueryId[], subject: EntityId): Promise<QueryRow[]> {
    this.#assertOpen();
    return matchSubject(this.#tx, terms, subject);
  }

  async rows(
    registry: Registry,
    terms: readonly QueryTerm[],
    subject?: EntityId,
  ): Promise<readonly QueryRow[]> {
    this.#assertOpen();
    const entity = subject === undefined ? undefined : this.#tx.handle(subject);
    const rows = await this.#tx.queryRows(registry, terms, false, entity);
    return rows.flatMap(({ row }) => (row ? [row] : []));
  }
}
