import { internalStorageOf, internals } from "./transaction-internals";
import { aggregateFromRows, readFilteredRows } from "./row-filter";
import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type { Registry } from "./registry";
import { InvariantError } from "./errors";
import { assertValue } from "./value";
import { attachRowAccessors, Wildcard } from "./query";
import type { QueryField, QueryRow, QueryTerm } from "./query";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryOptions,
  StorageQueryTerm,
} from "./query-storage";
import type { Entity, Transaction } from "./transaction";

/** What the transaction decided about reads before the query ran. */
export type QueryScope = Readonly<{
  /** The JS row filter `restrictRows` installed, if any. */
  rowFilter?: (id: EntityId) => Promise<boolean>;
  /** The permission `restrictGrantPermission` pushed down into SQL, if any. */
  grantPermission?: string;
}>;

export type QueryRowsResult = {
  row?: QueryRow;
  fields: readonly QueryField[];
  group: string;
  ordinal?: string | null;
  sortValue?: string | number | null;
}[];

function resolveEndpoint(
  tx: Transaction,
  value?: Entity | EntityId,
): EntityId | undefined {
  if (value === undefined || typeof value === "string") {
    return value === undefined ? undefined : entityIdSchema.parse(value);
  }

  tx.valid(value);
  return value.id;
}

function lowerQueryTerm(tx: Transaction, term: QueryTerm): StorageQueryTerm {
  const { id, mode, source, self, up } = term;
  const definition = id.kind === "pair" ? id.definition : id;
  tx.assertDefinition(definition, definition.kind);

  if (definition.kind === "relationship" && id.kind !== "pair") {
    throw new InvariantError(
      "relationship query requires a target or wildcard",
    );
  }

  const ancestors =
    up ??
    (self !== true && tx.definitions.isInheritable(definition)
      ? tx.definitions.isA
      : undefined);

  if (ancestors) {
    tx.assertDefinition(ancestors, "relationship");
  }

  return {
    kind: definition.kind,
    name: definition.name,
    mode,
    source: resolveEndpoint(tx, source),
    traversal: ancestors
      ? {
          relationship: ancestors.name,
          includeSelf: self ?? up === undefined,
        }
      : undefined,
    target:
      id.kind === "pair"
        ? id.target === Wildcard
          ? "*"
          : resolveEndpoint(tx, id.target)
        : undefined,
  };
}

/**
 * Validate registered query terms and lower them to the storage-neutral plan.
 */
export function buildQueryPlan(
  tx: Transaction,
  registry: Registry,
  terms: readonly QueryTerm[],
  subject?: Entity,
) {
  if (registry !== tx.definitions) {
    throw new InvariantError("foreign query registry");
  }

  if (!terms.length) {
    throw new InvariantError("query requires at least one term");
  }

  if (subject) {
    tx.valid(subject);
  }

  const definitions = terms.map(({ id }) =>
    id.kind === "pair" ? id.definition : id,
  );
  const plan = terms.map((term) => lowerQueryTerm(tx, term));
  return { definitions, plan };
}

/** The options a query hands storage: the caller's, plus the pushed-down grant permission. */
function storageOptions(
  scope: QueryScope,
  extraOptions?: StorageQueryOptions,
): StorageQueryOptions | undefined {
  return extraOptions || scope.grantPermission
    ? {
        ...extraOptions,
        ...(scope.grantPermission
          ? { resourcePermission: scope.grantPermission }
          : {}),
      }
    : undefined;
}

/** Bind one storage row's fields to handles and validated, detached values. */
function bindFields(
  tx: Transaction,
  definitions: ReturnType<typeof buildQueryPlan>["definitions"],
  fields: readonly {
    isSet: boolean;
    ambiguous?: boolean;
    source?: string;
    target?: string;
    value?: unknown;
  }[],
): QueryField[] {
  return fields.map<QueryField>((field, index) => {
    const definition = definitions[index];

    if (field.ambiguous) {
      throw new InvariantError("ambiguous legacy query source ordering");
    }

    if (!field.isSet || !definition) {
      return { isSet: false };
    }

    const bound: QueryField = {
      isSet: true,
      ...(field.source
        ? { source: tx.handle(entityIdSchema.parse(field.source)) }
        : {}),
      ...(field.target
        ? { target: tx.handle(entityIdSchema.parse(field.target)) }
        : {}),
    };

    if (definition.kind !== "component") {
      return bound;
    }

    const value = definition.schema.parse(field.value);
    assertValue(value, definition.schema);
    return { ...bound, value: structuredClone(value) };
  });
}

/**
 * Combine the transaction's read scope with an optional per-query grant permission.
 * A per-query grant pushes down to SQL when storage supports `sqlGrantFiltering` and
 * never weakens a transaction-level `restrictRows` or `restrictGrantPermission` filter.
 */
function resolveQueryGrant(
  tx: Transaction,
  scope: QueryScope,
  extraOptions?: StorageQueryOptions,
): Readonly<{
  options: StorageQueryOptions | undefined;
  rowFilter: ((id: EntityId) => Promise<boolean>) | undefined;
  pushedDown: boolean;
}> {
  const queryPerm = extraOptions?.resourcePermission;

  if (queryPerm === undefined) {
    return {
      options: storageOptions(scope, extraOptions),
      rowFilter: scope.rowFilter,
      pushedDown: scope.grantPermission !== undefined,
    };
  }

  if (scope.grantPermission !== undefined) {
    if (scope.grantPermission === queryPerm) {
      return {
        options: storageOptions(scope, extraOptions),
        rowFilter: scope.rowFilter,
        pushedDown: true,
      };
    }

    const baseFilter = scope.rowFilter;
    return {
      options: storageOptions(scope, extraOptions),
      rowFilter: async (id) =>
        (!baseFilter || (await baseFilter(id))) &&
        (await tx.hasResourceAccess(id, queryPerm)),
      pushedDown: false,
    };
  }

  const sqlFiltered =
    internalStorageOf(tx).capabilities.sqlGrantFiltering === true;

  if (sqlFiltered) {
    return {
      options: { ...extraOptions, resourcePermission: queryPerm },
      rowFilter: scope.rowFilter,
      pushedDown: scope.rowFilter === undefined,
    };
  }

  const { resourcePermission: _omitted, ...rest } = extraOptions ?? {};
  void _omitted;
  const baseFilter = scope.rowFilter;
  return {
    options: Object.keys(rest).length ? rest : undefined,
    rowFilter: async (id) =>
      (!baseFilter || (await baseFilter(id))) &&
      (await tx.hasResourceAccess(id, queryPerm)),
    pushedDown: false,
  };
}

/**
 * Resolve registered query terms into rows: fetch, row-filter, mark what was seen and bind.
 * @param tx - Transaction running the query, inside one of its tracked operations.
 * @param scope - Row filter and pushed-down grant permission.
 * @param registry - Registry the query was built against.
 * @param terms - Registered terms.
 * @param grouped - Whether storage groups the rows.
 * @param subject - Entity the query is pinned to, if any.
 * @param extraOptions - Paging, ordering and filter options for storage.
 * @returns The bound rows.
 */
export async function queryRowsOf(
  tx: Transaction,
  scope: QueryScope,
  registry: Registry,
  terms: readonly QueryTerm[],
  grouped: boolean,
  subject?: Entity,
  extraOptions?: StorageQueryOptions,
): Promise<QueryRowsResult> {
  const { reads, state } = tx[internals];
  const { definitions, plan } = buildQueryPlan(tx, registry, terms, subject);
  const resolved = resolveQueryGrant(tx, scope, extraOptions);
  const fetch = (options?: StorageQueryOptions) =>
    reads.query(plan, grouped, subject?.id, options);
  const matches = resolved.rowFilter
    ? await readFilteredRows({
        fetch,
        fetchEntity: (entity, options) =>
          reads.query(plan, grouped, entity, options),
        options: resolved.options,
        terms: plan.map(({ mode, target, source, traversal }) => ({
          mode,
          wildcardTarget: target === "*",
          ...(target !== undefined && target !== "*" ? { target } : {}),
          source,
          climbs: traversal?.relationship,
        })),
        filter: resolved.rowFilter,
        pushedDown: resolved.pushedDown,
        bases: (id, relationship) => tx.txTargets(id, relationship),
      })
    : await fetch(resolved.options);

  for (const { entity } of matches) {
    if (entity !== null) {
      state.markExists(entity);
    }
  }

  return matches.map(({ entity, fields, ordinal, sortValue }) => {
    const checked = bindFields(tx, definitions, fields);
    const row =
      entity === null
        ? undefined
        : attachRowAccessors(
            {
              entity: tx.handle(entityIdSchema.parse(entity)),
              fields: checked,
            },
            terms,
          );
    return {
      row,
      fields: checked,
      group: JSON.stringify(
        fields.map(({ isSet, source, target }) => [isSet, source, target]),
      ),
      ...(ordinal !== undefined ? { ordinal } : {}),
      ...(sortValue !== undefined ? { sortValue } : {}),
    };
  });
}

/**
 * Evaluate SQL push-down aggregates, or fall back to aggregating row-filtered rows.
 * @param tx - Transaction running the query, inside one of its tracked operations.
 * @param scope - Row filter and pushed-down grant permission.
 * @param registry - Registry the query was built against.
 * @param terms - Registered terms.
 * @param spec - Aggregate to compute.
 * @param extraOptions - Filter options for storage.
 * @returns The aggregate result.
 */
export async function aggregateRowsOf(
  tx: Transaction,
  scope: QueryScope,
  registry: Registry,
  terms: readonly QueryTerm[],
  spec: StorageQueryAggregateSpec,
  extraOptions?: StorageQueryOptions,
): Promise<StorageQueryAggregateResult> {
  const { plan } = buildQueryPlan(tx, registry, terms);
  const resolved = resolveQueryGrant(tx, scope, extraOptions);

  // SQL grant push-down filters entities, inherited sources and wildcard targets alike, so
  // only a JS row filter aggregates from the filtered rows.
  if (!resolved.rowFilter || resolved.pushedDown) {
    return tx[internals].reads.aggregateQuery(
      plan,
      spec,
      undefined,
      resolved.options,
    );
  }

  const fallbackOptions: StorageQueryOptions | undefined = extraOptions
    ? {
        ...(extraOptions.includeArchived ? { includeArchived: true } : {}),
        ...(extraOptions.filters ? { filters: extraOptions.filters } : {}),
        ...(extraOptions.resourcePermission !== undefined
          ? { resourcePermission: extraOptions.resourcePermission }
          : {}),
      }
    : undefined;
  const rows = await tx.queryRows(
    registry,
    terms,
    false,
    undefined,
    fallbackOptions,
  );
  return aggregateFromRows(rows, spec);
}
