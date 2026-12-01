import type { Component } from "./definition";
import { InvariantError, ValidationError } from "./errors";
import {
  attachRowAccessors,
  buildOrderByState,
  buildWhereState,
  maxPageSize,
  pair,
  Wildcard,
} from "./query-builder";
import type {
  Pair,
  QueryAggregateResult,
  QueryAggregateSpec,
  QueryField,
  QueryGroup,
  QueryId,
  QueryPage,
  QueryRow,
  QuerySource,
  QueryState,
  QueryTerm,
} from "./query-builder";
import { decodeQueryCursor } from "./query-cursor";
import {
  executeQueryAggregate,
  executeQueryEach,
  executeQueryIter,
  executeQueryPage,
  resolveQueryExecution,
  resolveQueryTx,
} from "./query-exec";
import type { FieldsOnly, Visit } from "./query-exec";
import type { ValuePredicate } from "./query-storage";
import type { Registry } from "./registry";
import type { CommandTransaction, Transaction } from "./transaction";
import { unwrapHandle } from "./transaction-capability";

export { attachRowAccessors, pair, Wildcard };
export type {
  Pair,
  QueryAggregateResult,
  QueryAggregateSpec,
  QueryField,
  QueryGroup,
  QueryId,
  QueryPage,
  QueryRow,
  QueryTerm,
};

export class Query {
  readonly #terms: QueryTerm[];
  readonly #state: QueryState;
  readonly #registry: Registry;
  readonly #transaction?: Transaction;
  readonly #resolveTransaction?: () => Transaction | undefined;

  constructor(
    registry: Registry,
    terms: readonly QueryTerm[],
    transaction?: Transaction,
    resolveTransaction?: () => Transaction | undefined,
    state: QueryState = { filters: [], includeArchived: false },
  ) {
    this.#registry = registry;
    this.#transaction = transaction;
    this.#resolveTransaction = resolveTransaction;
    this.#terms = [...terms];
    this.#state = state;
    Object.freeze(this);
  }

  /** Verify query provenance without executing it. */
  static belongsTo(query: Query, registry: Registry): boolean {
    return #registry in query && query.#registry === registry;
  }

  /** Copy a reusable definition into an authorized transaction. */
  bind(handle: CommandTransaction): Query {
    const tx = unwrapHandle(handle);

    if (!tx) {
      throw new InvariantError("invalid transaction capability");
    }

    tx.check();

    if (tx.definitions !== this.#registry) {
      throw new InvariantError("foreign query registry");
    }

    if (this.#transaction && this.#transaction !== tx) {
      throw new InvariantError("query already bound to another transaction");
    }

    return new Query(
      this.#registry,
      this.#terms,
      tx,
      this.#resolveTransaction,
      this.#state,
    );
  }

  /** Each builder method returns a new query; the receiver is never mutated. */
  term(id: QueryId, options?: QuerySource): Query {
    return this.#append("required", id, options);
  }

  not(id?: QueryId, options?: QuerySource): Query {
    return this.#append("not", id, options);
  }

  optional(id?: QueryId, options?: QuerySource): Query {
    return this.#append("optional", id, options);
  }

  /** Match the most recently added term on the nearest ancestor. */
  up(relationship = this.#registry.childOf, { self = false } = {}): Query {
    this.#transaction?.check();
    const previous = this.#terms.at(-1);

    if (!previous) {
      throw new InvariantError("query has no term to modify");
    }

    return this.#with([
      ...this.#terms.slice(0, -1),
      { ...previous, up: relationship, self },
    ]);
  }

  /** Filter matched rows by a pushed-down component value predicate. */
  where(component: Component, predicate: ValuePredicate): Query {
    this.#transaction?.check();
    return this.#withState(
      buildWhereState(
        this.#registry,
        this.#terms,
        this.#state,
        component,
        predicate,
      ),
    );
  }

  /** Order matched rows by a required or optional component value or path. */
  orderBy(
    component: Component,
    direction: "asc" | "desc" = "asc",
    path?: readonly string[],
  ): Query {
    this.#transaction?.check();
    return this.#withState(
      buildOrderByState(
        this.#registry,
        this.#terms,
        this.#state,
        component,
        direction,
        path,
      ),
    );
  }

  /** Cap the number of matched rows returned by storage. */
  limit(count: number): Query {
    this.#transaction?.check();

    if (!Number.isSafeInteger(count) || count < 1 || count > maxPageSize) {
      throw new ValidationError(
        `limit must be an integer between 1 and ${maxPageSize}`,
      );
    }

    return this.#withState({ ...this.#state, limit: count });
  }

  /** Resume keyset pagination strictly after the supplied opaque cursor. */
  after(cursor: string): Query {
    this.#transaction?.check();
    const decoded = decodeQueryCursor(cursor, this.#state.orderBy);
    return this.#withState({ ...this.#state, after: decoded });
  }

  /** Include soft-deleted (`archived`) entities, which are excluded by default. */
  includeArchived(include = true): Query {
    this.#transaction?.check();
    return this.#withState({ ...this.#state, includeArchived: include });
  }

  /** Restrict matched entities to those the caller holds `permission` on. */
  granted(permission: string): Query {
    this.#transaction?.check();

    if (!permission.trim()) {
      throw new ValidationError("grant permission is required");
    }

    if (
      this.#state.resourcePermission !== undefined &&
      this.#state.resourcePermission !== permission
    ) {
      throw new InvariantError("query grant permission already set");
    }

    return this.#withState({ ...this.#state, resourcePermission: permission });
  }

  #with(terms: readonly QueryTerm[], state = this.#state): Query {
    return new Query(
      this.#registry,
      terms,
      this.#transaction,
      this.#resolveTransaction,
      state,
    );
  }

  #withState(state: QueryState): Query {
    return this.#with(this.#terms, state);
  }

  #append(mode: QueryTerm["mode"], id?: QueryId, options?: QuerySource): Query {
    this.#transaction?.check();

    if (id) {
      return this.#with([...this.#terms, { ...options, id, mode }]);
    }

    const previous = this.#terms.at(-1);

    if (!previous) {
      throw new InvariantError("query has no term to modify");
    }

    return this.#with([...this.#terms.slice(0, -1), { ...previous, mode }]);
  }

  /** Evaluate current matches and visit every concrete binding. */
  each(visit: Visit<QueryRow>): Promise<void>;
  each(options: FieldsOnly, visit: Visit<readonly QueryField[]>): Promise<void>;
  each(tx: CommandTransaction, visit: Visit<QueryRow>): Promise<void>;
  async each(
    txOrVisit: CommandTransaction | Visit<QueryRow> | FieldsOnly,
    visit?: Visit<QueryRow> | Visit<readonly QueryField[]>,
  ) {
    return executeQueryEach(
      this.#registry,
      this.#terms,
      this.#state,
      this.#transaction,
      this.#resolveTransaction,
      txOrVisit,
      visit,
    );
  }

  /** Evaluate current matches and group together the same entity layouts. */
  iter(visit: Visit<QueryGroup>): Promise<void>;
  iter(tx: CommandTransaction, visit: Visit<QueryGroup>): Promise<void>;
  async iter(
    txOrVisit: CommandTransaction | Visit<QueryGroup>,
    visit?: Visit<QueryGroup>,
  ) {
    const { tx, callback } = resolveQueryExecution(
      this.#transaction,
      this.#resolveTransaction,
      txOrVisit,
      visit,
    );
    return executeQueryIter(
      this.#registry,
      this.#terms,
      this.#state,
      tx,
      callback,
    );
  }

  /** Evaluate one keyset-paginated slice of matches. */
  async page(txHandle?: CommandTransaction): Promise<QueryPage> {
    const tx = resolveQueryTx(
      this.#transaction,
      this.#resolveTransaction,
      txHandle,
    );
    return executeQueryPage(this.#registry, this.#terms, this.#state, tx);
  }

  /** Count matched rows without fetching row payloads. */
  async count(txHandle?: CommandTransaction): Promise<number> {
    const result = txHandle
      ? await this.aggregate(txHandle, { count: true })
      : await this.aggregate({ count: true });
    return result.count;
  }

  /** Compute pushed-down SQL aggregates over matching rows. */
  aggregate(spec: QueryAggregateSpec): Promise<QueryAggregateResult>;
  aggregate(
    tx: CommandTransaction,
    spec: QueryAggregateSpec,
  ): Promise<QueryAggregateResult>;
  async aggregate(
    txOrSpec: CommandTransaction | QueryAggregateSpec,
    maybeSpec?: QueryAggregateSpec,
  ): Promise<QueryAggregateResult> {
    return executeQueryAggregate(
      this.#registry,
      this.#terms,
      this.#state,
      this.#transaction,
      this.#resolveTransaction,
      txOrSpec,
      maybeSpec,
    );
  }
}

export function createQuery(
  registry: Registry,
  ids: readonly QueryId[] = [],
  resolveTransaction?: () => Transaction | undefined,
) {
  return new Query(
    registry,
    ids.map((id) => ({ id, mode: "required" })),
    undefined,
    resolveTransaction,
  );
}
