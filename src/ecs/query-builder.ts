import type { EntityId } from "../contracts/context";
import type { Component, Definition, Relationship } from "./definition";
import { InvariantError, ValidationError } from "./errors";
import { validateCursorForQuery } from "./query-cursor";
import {
  assertNumericCursorSortValue,
  inferOrderValueType,
  validatePath,
} from "./query-order";
import type {
  StorageQueryAggregateResult,
  StorageQueryCursor,
  StorageQueryFilter,
  StorageQueryOptions,
  StorageQueryOrder,
  ValuePredicate,
} from "./query-storage";
import type { Registry } from "./registry";
import type { Entity } from "./transaction";

export const Wildcard = Symbol("Wildcard");
export type Endpoint = Entity | EntityId;
export type Pair = Readonly<{
  kind: "pair";
  definition: Component | Relationship;
  target: Endpoint | typeof Wildcard;
}>;

export function pair(
  definition: Component | Relationship,
  target: Endpoint | typeof Wildcard,
): Pair {
  if (definition.kind !== "component" && definition.kind !== "relationship") {
    throw new ValidationError("pair requires a component or relationship");
  }

  return Object.freeze({ kind: "pair", definition, target });
}

export type QueryId = Definition | Pair;
export type QueryField = Readonly<{
  isSet: boolean;
  source?: Entity;
  target?: Entity;
  value?: unknown;
}>;
export type QueryRow = Readonly<{
  entity: Entity;
  fields: readonly QueryField[];
  get<T>(component: Component<T>): T | undefined;
  has(id: Definition | Pair): boolean;
  target(relationship: Relationship): Entity | undefined;
}>;
export type QueryGroup = Readonly<{
  rows: readonly QueryRow[];
  fields: readonly QueryField[];
}>;
export type QueryPage = Readonly<{
  rows: readonly QueryRow[];
  hasMore: boolean;
  nextCursor?: string;
}>;
export type QueryAggregateSpec = Readonly<{
  count?: boolean;
  sum?: Component<number>;
  min?: Component<number>;
  max?: Component<number>;
  sumProduct?: readonly [Component<number>, Component<number>];
}>;
export type QueryAggregateResult = StorageQueryAggregateResult;
export type QueryTerm = Readonly<{
  id: QueryId;
  source?: Endpoint;
  up?: Relationship;
  self?: boolean;
  mode: "required" | "not" | "optional";
}>;
export type QuerySource = {
  source?: Endpoint;
  up?: Relationship;
  self?: boolean;
};
export type QueryFilterSpec = Readonly<{
  definition: Component;
  predicate: ValuePredicate;
}>;
export type QueryOrderSpec = Readonly<{
  definition: Component;
  direction: "asc" | "desc";
  valueType: "number" | "text";
  path?: readonly string[];
}>;
export type QueryState = Readonly<{
  filters: readonly QueryFilterSpec[];
  orderBy?: QueryOrderSpec;
  limit?: number;
  after?: StorageQueryCursor;
  includeArchived: boolean;
  resourcePermission?: string;
}>;

export const defaultPageSize = 50;
export const maxPageSize = 10_000;

function endpointId(
  endpoint: Endpoint | typeof Wildcard,
): string | typeof Wildcard {
  if (endpoint === Wildcard || typeof endpoint === "string") {
    return endpoint;
  }

  return endpoint.id;
}

/** Locate the term index matching a definition or pair in a query term list. */
export function matchTermIndex(
  terms: readonly QueryTerm[],
  id: Definition | Pair,
  options?: Readonly<{ allowNot?: boolean }>,
): number {
  const allowNot = options?.allowNot ?? false;

  if (id.kind !== "pair") {
    const direct = terms.findIndex(
      (term) =>
        term.id === id &&
        term.source === undefined &&
        (allowNot || term.mode !== "not"),
    );

    if (direct !== -1) {
      return direct;
    }

    const withSource = terms.findIndex(
      (term) => term.id === id && (allowNot || term.mode !== "not"),
    );

    if (withSource !== -1) {
      return withSource;
    }

    return terms.findIndex(
      (term) =>
        term.id.kind === "pair" &&
        term.id.definition === id &&
        (allowNot || term.mode !== "not"),
    );
  }

  const target = endpointId(id.target);
  const directPair = terms.findIndex(
    (term) =>
      term.id.kind === "pair" &&
      term.id.definition === id.definition &&
      endpointId(term.id.target) === target &&
      term.source === undefined &&
      (allowNot || term.mode !== "not"),
  );

  if (directPair !== -1) {
    return directPair;
  }

  return terms.findIndex(
    (term) =>
      term.id.kind === "pair" &&
      term.id.definition === id.definition &&
      endpointId(term.id.target) === target &&
      (allowNot || term.mode !== "not"),
  );
}

/** Attach non-enumerable `get`, `has`, and `target` accessors onto a `QueryRow`. */
export function attachRowAccessors(
  row: Readonly<{ entity: Entity; fields: readonly QueryField[] }>,
  terms: readonly QueryTerm[],
): QueryRow {
  const target = { entity: row.entity, fields: row.fields };
  Object.defineProperties(target, {
    get: {
      value: <T>(component: Component<T>): T | undefined => {
        const index = matchTermIndex(terms, component, { allowNot: true });

        if (index === -1) {
          throw new InvariantError(
            `query does not include component ${component.name}`,
          );
        }

        const field = row.fields[index];
        return field?.isSet ? (field.value as T | undefined) : undefined;
      },
    },
    has: {
      value: (id: Definition | Pair): boolean => {
        const index = matchTermIndex(terms, id, { allowNot: true });

        if (index === -1) {
          const label = id.kind === "pair" ? id.definition.name : id.name;
          throw new InvariantError(`query does not include ${label}`);
        }

        return Boolean(row.fields[index]?.isSet);
      },
    },
    target: {
      value: (relationship: Relationship): Entity | undefined => {
        const index = terms.findIndex(
          (term) =>
            ((term.id.kind === "pair" && term.id.definition === relationship) ||
              term.id === relationship) &&
            term.source === undefined,
        );
        const fallback =
          index !== -1
            ? index
            : terms.findIndex(
                (term) =>
                  (term.id.kind === "pair" &&
                    term.id.definition === relationship) ||
                  term.id === relationship,
              );

        if (fallback === -1) {
          throw new InvariantError(
            `query does not include relationship ${relationship.name}`,
          );
        }

        const field = row.fields[fallback];
        return field?.isSet ? field.target : undefined;
      },
    },
  });
  return Object.freeze(target) as QueryRow;
}

/** Validate and append a `where` filter onto `state`. */
export function buildWhereState(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  component: Component,
  predicate: ValuePredicate,
): QueryState {
  registry.assert(component, "component");

  if (!predicate || typeof predicate !== "object" || Array.isArray(predicate)) {
    throw new ValidationError("invalid query predicate");
  }

  const hasOperator =
    predicate.eq !== undefined ||
    predicate.neq !== undefined ||
    predicate.gt !== undefined ||
    predicate.gte !== undefined ||
    predicate.lt !== undefined ||
    predicate.lte !== undefined ||
    predicate.in !== undefined ||
    predicate.contains !== undefined;

  if (!hasOperator) {
    throw new ValidationError(
      "query filter requires at least one predicate operator",
    );
  }

  const path = validatePath(predicate.path);

  if (matchTermIndex(terms, component) === -1) {
    throw new InvariantError(
      `where requires ${component.name} as a required or optional query term`,
    );
  }

  const normalized: ValuePredicate = Object.freeze({
    ...predicate,
    ...(path ? { path } : {}),
    ...(predicate.in ? { in: Object.freeze([...predicate.in]) } : {}),
  });
  return {
    ...state,
    filters: [
      ...state.filters,
      { definition: component, predicate: normalized },
    ],
  };
}

/** Validate and attach an `orderBy` specification onto `state`. */
export function buildOrderByState(
  registry: Registry,
  terms: readonly QueryTerm[],
  state: QueryState,
  component: Component,
  direction: "asc" | "desc",
  path?: readonly string[],
): QueryState {
  registry.assert(component, "component");

  if (direction !== "asc" && direction !== "desc") {
    throw new ValidationError("invalid orderBy direction");
  }

  const checkedPath = validatePath(path);

  if (matchTermIndex(terms, component) === -1) {
    throw new InvariantError(
      `orderBy requires ${component.name} as a required or optional query term`,
    );
  }

  const valueType = inferOrderValueType(component.schema, checkedPath);

  if (valueType === "number" && state.after) {
    assertNumericCursorSortValue(state.after.sortValue);
  }

  return {
    ...state,
    orderBy: Object.freeze({
      definition: component,
      direction,
      valueType,
      ...(checkedPath ? { path: checkedPath } : {}),
    }),
  };
}

/** Compile query filters, ordering, cursor checks and limits into `StorageQueryOptions`. */
export function compileQueryOptions(
  terms: readonly QueryTerm[],
  state: QueryState,
  limitOverride?: number,
): StorageQueryOptions {
  const filters: StorageQueryFilter[] = state.filters.map((filter) => {
    const termIndex = matchTermIndex(terms, filter.definition);

    if (termIndex === -1) {
      throw new InvariantError(
        `where requires ${filter.definition.name} as a required or optional query term`,
      );
    }

    return { termIndex, predicate: filter.predicate };
  });

  let orderBy: StorageQueryOrder | undefined;

  if (state.orderBy) {
    const termIndex = matchTermIndex(terms, state.orderBy.definition);

    if (termIndex === -1) {
      throw new InvariantError(
        `orderBy requires ${state.orderBy.definition.name} as a required or optional query term`,
      );
    }

    orderBy = {
      termIndex,
      direction: state.orderBy.direction,
      valueType: state.orderBy.valueType,
      ...(state.orderBy.path ? { path: state.orderBy.path } : {}),
    };
  }

  if (state.after) {
    validateCursorForQuery(state.after, orderBy, terms);
  }

  const effectiveLimit = limitOverride ?? state.limit;
  return {
    ...(state.resourcePermission !== undefined
      ? { resourcePermission: state.resourcePermission }
      : {}),
    ...(state.includeArchived ? { includeArchived: true } : {}),
    ...(filters.length ? { filters } : {}),
    ...(orderBy ? { orderBy } : {}),
    ...(effectiveLimit !== undefined ? { limit: effectiveLimit } : {}),
    ...(state.after ? { after: state.after } : {}),
  };
}
