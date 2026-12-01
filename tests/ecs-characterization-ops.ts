import type {
  Component,
  EntityHistoryEntry,
  Relationship,
  Session,
  SessionEntity,
  Tag,
} from "../src";
import type { QueryId } from "../src/ecs/query";
import type { Transaction } from "../src/ecs/transaction";
import type { Id, Ops, Reader } from "./ecs-characterization-fronts";
/* -------------------------------------------------------------------------- */
/* Shared read-side shapes (structural, so Transaction and Session both fit)   */
/* -------------------------------------------------------------------------- */

type EntityLike = {
  id: Id;
  has(kind: Tag | Relationship | Component, target?: unknown): Promise<boolean>;
  get<T>(component: Component<T>, target?: unknown): Promise<T | undefined>;
  targets(relationship: Relationship): Promise<{ id: Id }[]>;
  getName(): Promise<string | undefined>;
  isArchived(): Promise<boolean>;
};

type QueryLike = {
  count(): Promise<number>;
  page(): Promise<{
    rows: readonly {
      entity: { id: Id };
      get<T>(component: Component<T>): T | undefined;
    }[];
  }>;
};

export type TxLike = {
  entityById(id: Id): Promise<EntityLike>;
  entityExists(id: Id): Promise<boolean>;
  history(id: Id): Promise<EntityHistoryEntry[]>;
  query(terms?: readonly QueryId[]): QueryLike;
  lookup(path: string): Promise<{ id: Id } | undefined>;
  matchTargets(
    id: Id,
    tag: Tag,
    rel: Relationship,
    required?: Tag,
  ): Promise<{ id: Id }[]>;
};

export class TxReader implements Reader {
  constructor(protected readonly tx: TxLike) {}

  protected entity(id: Id): Promise<EntityLike> {
    return this.tx.entityById(id);
  }

  exists(id: Id) {
    return this.tx.entityExists(id);
  }

  async hasTag(id: Id, tag: Tag) {
    return (await this.entity(id)).has(tag);
  }

  async hasEdge(id: Id, rel: Relationship, target: Id) {
    const targetEntity = await this.entity(target);
    return (await this.entity(id)).has(rel, targetEntity);
  }

  async get(id: Id, component: Component) {
    return (await this.entity(id)).get(component);
  }

  async getPair(id: Id, component: Component, target: Id) {
    const targetEntity = await this.entity(target);
    return (await this.entity(id)).get(component, targetEntity);
  }

  async targets(id: Id, rel: Relationship) {
    return (await (await this.entity(id)).targets(rel)).map(({ id: t }) => t);
  }

  async name(id: Id) {
    return (await (await this.entity(id)).getName()) ?? null;
  }

  async isArchived(id: Id) {
    return (await this.entity(id)).isArchived();
  }

  history(id: Id) {
    return this.tx.history(id);
  }

  async lookup(path: string) {
    return (await this.tx.lookup(path))?.id;
  }

  count(terms: readonly QueryId[]) {
    return this.tx.query(terms).count();
  }

  async queryValues(terms: readonly QueryId[], component: Component) {
    const page = await this.tx.query(terms).page();
    return page.rows.map((row) => ({
      id: row.entity.id,
      value: row.get(component),
    }));
  }

  async matchTargets(id: Id, tag: Tag, rel: Relationship, required?: Tag) {
    return (await this.tx.matchTargets(id, tag, rel, required)).map(
      ({ id: t }) => t,
    );
  }
}

export class TxOps extends TxReader implements Ops {
  readonly #raw: Transaction;

  constructor(raw: Transaction) {
    super(raw as unknown as TxLike);
    this.#raw = raw;
  }

  async #h(id: Id) {
    return this.#raw.entityById(id);
  }

  async create(options?: { name?: string; parent?: Id }) {
    const parent = options?.parent ? await this.#h(options.parent) : undefined;
    return (await this.#raw.entity(options?.name, parent)).id;
  }

  async createPath(path: string) {
    return (await this.#raw.entity(path)).id;
  }

  async setName(id: Id, name: string | null) {
    await (await this.#h(id)).setName(name);
  }

  async addTag(id: Id, tag: Tag) {
    await (await this.#h(id)).add(tag);
  }

  async removeTag(id: Id, tag: Tag) {
    await (await this.#h(id)).remove(tag);
  }

  async addComponent(id: Id, component: Component) {
    await (await this.#h(id)).add(component);
  }

  async setComponent(id: Id, component: Component, value: unknown) {
    await (await this.#h(id)).set(component, value);
  }

  async removeComponent(id: Id, component: Component) {
    await (await this.#h(id)).remove(component);
  }

  async setPair(id: Id, component: Component, target: Id, value: unknown) {
    await (await this.#h(id)).set(component, await this.#h(target), value);
  }

  async removePair(id: Id, component: Component, target: Id) {
    await (await this.#h(id)).remove(component, await this.#h(target));
  }

  async addEdge(id: Id, rel: Relationship, target: Id) {
    await (await this.#h(id)).add(rel, await this.#h(target));
  }

  async removeEdge(id: Id, rel: Relationship, target: Id) {
    await (await this.#h(id)).remove(rel, await this.#h(target));
  }

  async archive(id: Id) {
    await (await this.#h(id)).archive();
  }

  async restore(id: Id) {
    await (await this.#h(id)).restore();
  }

  async destruct(id: Id) {
    await (await this.#h(id)).destruct();
  }

  async lockEntities(ids: readonly Id[]) {
    const handles = await Promise.all(ids.map((id) => this.#h(id)));
    return this.#raw.lockEntities(handles);
  }

  async enqueue(name: string, payload: unknown) {
    await this.#raw.enqueue({ name, payload });
  }

  async publishView(view: string, value: unknown) {
    await this.#raw.publishView(view, value);
  }

  async flush() {
    // Transaction writes are applied immediately; nothing is staged.
  }

  async deferred<T>(): Promise<T> {
    throw new Error(
      "deferral is retired on the Transaction front (ecs-core.md D4); run the case on the Session front only",
    );
  }

  handle(id: Id): Promise<object> {
    return this.#h(id);
  }

  async touch(id: Id) {
    await this.#h(id);
  }
}

/* -------------------------------------------------------------------------- */
/* Session adapters                                                            */
/* -------------------------------------------------------------------------- */

type SessionReadEntity = {
  id: Id;
  name: string | null;
  isArchived: boolean;
  has(kind: Tag | Relationship | Component, target?: unknown): boolean;
  targets(rel: Relationship): readonly Id[];
  fetch<T>(component: Component<T>, target?: Id): Promise<T | undefined>;
};

export type SessionLike = {
  load(id: Id): Promise<SessionReadEntity>;
  entityExists(id: Id): Promise<boolean>;
  history(id: Id): Promise<EntityHistoryEntry[]>;
  query(terms?: readonly QueryId[]): QueryLike;
  lookup(path: string): Promise<{ id: Id } | undefined>;
  matchTargets(
    id: Id,
    tag: Tag,
    rel: Relationship,
    required?: Tag,
  ): Promise<{ id: Id }[]>;
};

export class SessionReader implements Reader {
  constructor(protected readonly session: SessionLike) {}

  exists(id: Id) {
    return this.session.entityExists(id);
  }

  async hasTag(id: Id, tag: Tag) {
    return (await this.session.load(id)).has(tag);
  }

  async hasEdge(id: Id, rel: Relationship, target: Id) {
    return (await this.session.load(id)).has(rel, target);
  }

  async get(id: Id, component: Component) {
    return (await this.session.load(id)).fetch(component);
  }

  async getPair(id: Id, component: Component, target: Id) {
    return (await this.session.load(id)).fetch(component, target);
  }

  async targets(id: Id, rel: Relationship) {
    return [...(await this.session.load(id)).targets(rel)];
  }

  async name(id: Id) {
    return (await this.session.load(id)).name;
  }

  async isArchived(id: Id) {
    return (await this.session.load(id)).isArchived;
  }

  history(id: Id) {
    return this.session.history(id);
  }

  async lookup(path: string): Promise<Id | undefined> {
    return (await this.session.lookup(path))?.id;
  }

  count(terms: readonly QueryId[]) {
    return this.session.query(terms).count();
  }

  async queryValues(terms: readonly QueryId[], component: Component) {
    const page = await this.session.query(terms).page();
    return page.rows.map((row) => ({
      id: row.entity.id,
      value: row.get(component),
    }));
  }

  async matchTargets(id: Id, tag: Tag, rel: Relationship, required?: Tag) {
    return (await this.session.matchTargets(id, tag, rel, required)).map(
      ({ id: t }) => t,
    );
  }
}

export class SessionOps extends SessionReader implements Ops {
  readonly #session: Session;
  readonly #handles = new Map<Id, SessionEntity>();

  constructor(session: Session) {
    super(session as unknown as SessionLike);
    this.#session = session;
  }

  async #h(id: Id): Promise<SessionEntity> {
    const known = this.#handles.get(id);

    if (known) {
      return known;
    }

    const loaded = await this.#session.load(id);
    this.#handles.set(id, loaded);
    return loaded;
  }

  async create(options?: { name?: string; parent?: Id }) {
    const entity = this.#session.create({
      ...(options?.name !== undefined ? { name: options.name } : {}),
      ...(options?.parent !== undefined ? { parent: options.parent } : {}),
    });
    this.#handles.set(entity.id, entity);
    return entity.id;
  }

  async createPath(path: string) {
    const entity = await this.#session.create({ path });
    this.#handles.set(entity.id, entity);
    return entity.id;
  }

  async setName(id: Id, name: string | null) {
    (await this.#h(id)).setName(name);
  }

  async addTag(id: Id, tag: Tag, options?: { cold?: boolean }) {
    const source = options?.cold
      ? await this.#session.ref(id)
      : await this.#h(id);
    source.add(tag);
  }

  async removeTag(id: Id, tag: Tag) {
    (await this.#h(id)).remove(tag);
  }

  async addComponent(id: Id, component: Component) {
    (await this.#h(id)).add(component);
  }

  async setComponent(id: Id, component: Component, value: unknown) {
    (await this.#h(id)).set(component, value);
  }

  async removeComponent(id: Id, component: Component) {
    (await this.#h(id)).remove(component);
  }

  async setPair(id: Id, component: Component, target: Id, value: unknown) {
    (await this.#h(id)).set(component, target, value);
  }

  async removePair(id: Id, component: Component, target: Id) {
    (await this.#h(id)).remove(component, target);
  }

  async addEdge(
    id: Id,
    rel: Relationship,
    target: Id,
    options?: { cold?: boolean },
  ) {
    const source = options?.cold
      ? await this.#session.ref(id)
      : await this.#h(id);
    source.add(rel, target);
  }

  async removeEdge(id: Id, rel: Relationship, target: Id) {
    (await this.#h(id)).remove(rel, target);
  }

  async archive(id: Id) {
    (await this.#h(id)).archive();
  }

  async restore(id: Id) {
    (await this.#h(id)).restore();
  }

  async destruct(id: Id) {
    (await this.#h(id)).destruct();
  }

  lockEntities(ids: readonly Id[]) {
    return this.#session.lockEntities(ids);
  }

  async enqueue(name: string, payload: unknown) {
    await this.#session.enqueue({ name, payload });
  }

  async publishView(view: string, value: unknown) {
    await this.#session.publishView(view, value);
  }

  flush() {
    return this.#session.flush();
  }

  async deferred<T>(work: () => Promise<T>) {
    // D4: deferral is staging; the merge point is flush.
    const result = await work();
    await this.#session.flush();
    return result;
  }

  handle(id: Id): Promise<object> {
    return this.#h(id);
  }

  async touch(id: Id) {
    await this.#h(id);
  }
}
