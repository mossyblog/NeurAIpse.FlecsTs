import type { Component } from "./definition";
import { InvariantError } from "./errors";
import {
  compileQueryOptions,
  defaultPageSize,
  matchTermIndex,
} from "./query-builder";
import type {
  QueryAggregateResult,
  QueryAggregateSpec,
  QueryField,
  QueryGroup,
  QueryPage,
  QueryRow,
  QueryState,
  QueryTerm,
} from "./query-builder";
import { encodeNextCursor } from "./query-cursor";
import type { StorageQueryAggregateSpec } from "./query-storage";
import type { Registry } from "./registry";
import type { CommandTransaction, Transaction } from "./transaction";
import { unwrapHandle } from "./transaction-capability";

export type Visit<T> = (result: T) => unknown;
export type FieldsOnly = { fieldsOnly: true };

/** Resolve the active transaction for an execution call, rejecting cross-transaction reuse. */
export function resolveQueryTx(
  boundTx: Transaction | undefined,
  resolveTransaction: (() => Transaction | undefined) | undefined,
  handle?: CommandTransaction,
): Transaction {
  const tx =
    handle === undefined
      ? (boundTx ?? resolveTransaction?.())
      : unwrapHandle(handle);

  if (!tx) {
    throw new InvariantError("query execution requires an active transaction");
  }

  if (boundTx && boundTx !== tx) {
    throw new InvariantError("query already bound to another transaction");
  }

  return tx;
}

/** Resolve `(tx, callback)` from overloaded `each` / `iter` arguments. */
export function resolveQueryExecution<T>(
  boundTx: Transaction | undefined,
  resolveTransaction: (() => Transaction | undefined) | undefined,
  txOrVisit: CommandTransaction | Visit<T>,
  visit?: Visit<T>,
): { tx: Transaction; callback: Visit<T> } {
  const tx =
    typeof txOrVisit === "function"
      ? (boundTx ?? resolveTransaction?.())
      : unwrapHandle(txOrVisit);
  const callback = typeof txOrVisit === "function" ? txOrVisit : visit;

  if (!tx || !callback) {
    throw new InvariantError("query execution requires an active transaction");
  }

  if (boundTx && boundTx !== tx) {
    throw new InvariantError("query already bound to another transaction");
  }

  return { tx, callback };
}

/** Execute `each` for either `QueryRow` bindings or `fieldsOnly` arrays. */
export async function executeQueryEach(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  boundTx: Transaction | undefined,
  resolveTransaction: (() => Transaction | undefined) | undefined,
  txOrVisit: CommandTransaction | Visit<QueryRow> | FieldsOnly,
  visit?: Visit<QueryRow> | Visit<readonly QueryField[]>,
): Promise<void> {
  if (typeof txOrVisit === "object" && "fieldsOnly" in txOrVisit) {
    const { tx, callback } = resolveQueryExecution(
      boundTx,
      resolveTransaction,
      visit as Visit<readonly QueryField[]>,
    );
    return tx.run(async () => {
      const matches = await tx.queryRows(
        registry,
        [...terms],
        false,
        undefined,
        compileQueryOptions(terms, state),
      );

      for (const { fields } of matches) {
        await callback(fields);
      }
    });
  }

  const { tx, callback } = resolveQueryExecution(
    boundTx,
    resolveTransaction,
    txOrVisit,
    visit as Visit<QueryRow> | undefined,
  );
  return tx.run(async () => {
    const rows = await tx.queryRows(
      registry,
      [...terms],
      false,
      undefined,
      compileQueryOptions(terms, state),
    );

    for (const { row } of rows) {
      if (!row) {
        throw new InvariantError("query does not return entities");
      }

      await callback(row);
    }
  });
}

/** Execute `iter` grouping matching rows by their layout key. */
export async function executeQueryIter(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  tx: Transaction,
  callback: Visit<QueryGroup>,
): Promise<void> {
  return tx.run(async () => {
    const matches = await tx.queryRows(
      registry,
      [...terms],
      true,
      undefined,
      compileQueryOptions(terms, state),
    );
    const groups = new Map<
      string,
      { rows: QueryRow[]; fields: readonly QueryField[] }
    >();

    for (const { row, group, fields } of matches) {
      const entry = groups.get(group) ?? { rows: [], fields };

      if (row) {
        entry.rows.push(row);
      }

      groups.set(group, entry);
    }

    for (const group of groups.values()) {
      await callback(group);
    }
  });
}

/** Execute one keyset-paginated `page` query and encode `nextCursor` when more rows exist. */
export async function executeQueryPage(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  tx: Transaction,
): Promise<QueryPage> {
  const pageLimit = state.limit ?? defaultPageSize;
  return tx.run(async () => {
    const matches = await tx.queryRows(
      registry,
      [...terms],
      false,
      undefined,
      compileQueryOptions(terms, state, pageLimit + 1),
    );
    const hasMore = matches.length > pageLimit;
    const slice = hasMore ? matches.slice(0, pageLimit) : matches;
    const rows = slice.map((match) => {
      if (!match.row) {
        throw new InvariantError("query does not return entities");
      }

      return match.row;
    });
    const nextCursor = hasMore
      ? encodeNextCursor(slice.at(-1), terms, state.orderBy !== undefined)
      : undefined;
    return Object.freeze({
      rows: Object.freeze(rows),
      hasMore,
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    });
  });
}

/** Compile and run a pushed-down or fallback aggregate specification. */
export async function executeQueryAggregate(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  boundTx: Transaction | undefined,
  resolveTransaction: (() => Transaction | undefined) | undefined,
  txOrSpec: CommandTransaction | QueryAggregateSpec,
  maybeSpec?: QueryAggregateSpec,
): Promise<QueryAggregateResult> {
  const isHandle =
    maybeSpec !== undefined ||
    (typeof txOrSpec === "object" &&
      txOrSpec !== null &&
      unwrapHandle(txOrSpec) !== undefined);
  const tx = isHandle
    ? resolveQueryTx(
        boundTx,
        resolveTransaction,
        txOrSpec as CommandTransaction,
      )
    : resolveQueryTx(boundTx, resolveTransaction);
  const spec = isHandle ? maybeSpec : (txOrSpec as QueryAggregateSpec);

  if (!spec) {
    throw new InvariantError("aggregate specification is required");
  }

  const resolveComponentTerm = (component: Component<number>): number => {
    registry.assert(component, "component");
    const index = matchTermIndex(terms, component);

    if (index === -1) {
      throw new InvariantError(
        `aggregate requires ${component.name} as a required or optional query term`,
      );
    }

    return index;
  };

  const compiledSpec: StorageQueryAggregateSpec = {
    ...(spec.count ? { count: true } : {}),
    ...(spec.sum ? { sumTermIndex: resolveComponentTerm(spec.sum) } : {}),
    ...(spec.min ? { minTermIndex: resolveComponentTerm(spec.min) } : {}),
    ...(spec.max ? { maxTermIndex: resolveComponentTerm(spec.max) } : {}),
    ...(spec.sumProduct
      ? {
          sumProductTermIndices: [
            resolveComponentTerm(spec.sumProduct[0]),
            resolveComponentTerm(spec.sumProduct[1]),
          ] as const,
        }
      : {}),
  };

  return tx.run(() =>
    tx.aggregateRows(
      registry,
      [...terms],
      compiledSpec,
      compileQueryOptions(terms, state),
    ),
  );
}
