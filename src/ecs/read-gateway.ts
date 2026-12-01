import type { EntityId } from "../contracts/context";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryOptions,
  StorageQueryRow,
  StorageQueryTerm,
} from "./query-storage";
import type { EntityHistoryEntry, StorageTransaction } from "./storage";

/**
 * What a read asks of storage. A `scan` searches or enumerates rows (query, aggregate,
 * matchTargets, queryPairs, lookup by name, children, type), so any staged write may change its
 * answer and no per-entity overlay can supply it. A `point` read addresses one entity or row,
 * which the store overlay already answers for what a `Session` staged.
 */
export type ReadScope = "scan" | "point";

/** Work a `Session` (or a flush) does before storage answers a read, so the read sees its writes. */
export type BeforeRead = (scope: ReadScope) => Promise<void>;

/**
 * The one door every storage read of a transaction attempt goes through (ecs-core.md D3). It
 * runs the registered before-read hooks first, once per read, so a `Session` can write what it
 * staged and a flush can write the prefix it has already applied. Nothing above storage reads
 * around it, so a guard, an observer or a slice read never sees storage older than the store
 * overlay says it is.
 *
 * It is created with the attempt's `Transaction` and shared with that transaction's guard
 * readers, exactly like the state store. Writes and locks do not pass through it.
 */
export class StorageReadGateway {
  readonly #storage: StorageTransaction;
  readonly #hooks = new Set<BeforeRead>();

  constructor(storage: StorageTransaction) {
    this.#storage = storage;
  }

  /**
   * Register work to run before every read. Registering the same function again changes nothing,
   * so a hook is never built up by repeated setup.
   * @param hook - The work to run.
   * @returns A function that removes the hook.
   */
  onBeforeRead(hook: BeforeRead): () => void {
    this.#hooks.add(hook);

    return () => {
      this.#hooks.delete(hook);
    };
  }

  /** Forget every hook; the owning transaction calls this when it closes. */
  clear(): void {
    this.#hooks.clear();
  }

  /**
   * Run the hooks, then the read. Each hook runs once per read; a hook that itself reads (a flush
   * running a guard) re-enters here and gets the hooks again, which is how the prefix of a flush
   * reaches storage before a guard's query.
   */
  async #read<T>(
    scope: ReadScope,
    read: (storage: StorageTransaction) => Promise<T>,
  ): Promise<T> {
    for (const hook of [...this.#hooks]) {
      await hook(scope);
    }

    return read(this.#storage);
  }

  query(
    terms: readonly StorageQueryTerm[],
    grouped: boolean,
    subject?: EntityId,
    options?: StorageQueryOptions,
  ): Promise<StorageQueryRow[]> {
    return this.#read("scan", (s) => s.query(terms, grouped, subject, options));
  }

  aggregateQuery(
    terms: readonly StorageQueryTerm[],
    spec: StorageQueryAggregateSpec,
    subject?: EntityId,
    options?: StorageQueryOptions,
  ): Promise<StorageQueryAggregateResult> {
    return this.#read("scan", (s) =>
      s.aggregateQuery(terms, spec, subject, options),
    );
  }

  matchTargets(
    id: EntityId,
    tags: readonly string[],
    relationship: string,
  ): Promise<EntityId[]> {
    return this.#read("scan", (s) => s.matchTargets(id, tags, relationship));
  }

  queryPairs(
    component: string,
    affected?: readonly EntityId[],
  ): Promise<{ source: EntityId; target: EntityId; value: unknown }[]> {
    return this.#read("scan", (s) => s.queryPairs(component, affected));
  }

  pairTargets(source: EntityId, component: string): Promise<EntityId[]> {
    return this.#read("point", (s) => s.pairTargets(source, component));
  }

  getPair(
    source: EntityId,
    component: string,
    target: EntityId,
  ): Promise<unknown | undefined> {
    return this.#read("point", (s) => s.getPair(source, component, target));
  }

  hasResourceAccess(id: EntityId, permission: string): Promise<boolean> {
    return this.#read("point", (s) => s.hasResourceAccess(id, permission));
  }

  hasOperationAccess(check: () => Promise<boolean>): Promise<boolean> {
    return this.#read("point", () => check());
  }

  entityExists(id: EntityId): Promise<boolean> {
    return this.#read("point", (s) => s.entityExists(id));
  }

  findNamedEntity(
    name: string,
    parent?: EntityId,
  ): Promise<EntityId | undefined> {
    return this.#read("scan", (s) => s.findNamedEntity(name, parent));
  }

  readHistory(
    entityId: EntityId,
    options?: Readonly<{ limit?: number; beforeSequence?: number }>,
  ): Promise<EntityHistoryEntry[]> {
    return this.#read("point", (s) => s.readHistory(entityId, options));
  }

  hasEdge(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): Promise<boolean> {
    return this.#read("point", (s) => s.hasEdge(source, relationship, target));
  }

  targets(source: EntityId, relationship: string): Promise<EntityId[]> {
    return this.#read("point", (s) => s.targets(source, relationship));
  }

  childIds(parent: EntityId): Promise<EntityId[]> {
    return this.#read("scan", (s) => s.childIds(parent));
  }

  typeEntries(id: EntityId): ReturnType<StorageTransaction["typeEntries"]> {
    return this.#read("scan", (s) => s.typeEntries(id));
  }

  loadEntities(
    ids: readonly EntityId[],
    options?: Parameters<StorageTransaction["loadEntities"]>[1],
  ): ReturnType<StorageTransaction["loadEntities"]> {
    return this.#read("point", (s) => s.loadEntities(ids, options));
  }

  getComponent(id: EntityId, component: string): Promise<unknown | undefined> {
    return this.#read("point", (s) => s.getComponent(id, component));
  }

  hasTag(id: EntityId, tag: string): Promise<boolean> {
    return this.#read("point", (s) => s.hasTag(id, tag));
  }

  getEntityName(id: EntityId): Promise<string | undefined> {
    return this.#read("point", (s) => s.getEntityName(id));
  }

  isArchived(id: EntityId): Promise<boolean> {
    return this.#read("point", (s) => s.isArchived(id));
  }
}
