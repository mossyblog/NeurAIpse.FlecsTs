import { InvariantError } from "../ecs/errors";
import type {
  StorageQueryOptions,
  StorageQueryTerm,
} from "../ecs/query-storage";
import {
  cursorClause,
  numberAtPath,
  scalarTextAtPath,
  validatePathSegments,
  valueFilterClauses,
  type Bind,
} from "./query-sql";
import {
  addParentTerm,
  addTableTerm,
  addTraversalTerm,
  selectDrivingIndex,
  type PlanState,
} from "./query-terms";
import { classifyTerm } from "./query-traversal";
import { actorSettingSql, creationOrder } from "./tenant-query";

/** Compiled SQL plan shared by row queries and pushed-down aggregate queries. */
export type QueryPlan = Readonly<{
  baseClause: string;
  joins: readonly string[];
  filters: readonly string[];
  fields: readonly string[];
  order: readonly string[];
  parameters: unknown[];
  bind: Bind;
  hasSubject: boolean;
  sortExpr?: string;
  sortType?: "number" | "text";
  valueExprs: readonly (string | undefined)[];
}>;

function planOrder(
  terms: readonly StorageQueryTerm[],
  options: StorageQueryOptions | undefined,
  state: PlanState,
  hasSubject: boolean,
) {
  if (!options?.orderBy) {
    return {
      order: [
        hasSubject ? creationOrder("e") : "e.id",
        ...state.wildcardOrders,
      ],
      sortExpr: undefined,
      sortType: undefined,
    };
  }

  const { termIndex, direction, valueType, path } = options.orderBy;
  const baseExpr = state.valueExprs[termIndex];

  if (!baseExpr || terms[termIndex]?.mode === "not") {
    throw new InvariantError("orderBy requires a component query term");
  }

  const segments = validatePathSegments(path);
  const sortExpr =
    valueType === "number"
      ? numberAtPath(baseExpr, segments, state.bind)
      : scalarTextAtPath(baseExpr, segments, state.bind);
  const orderExpr = valueType === "text" ? `${sortExpr} COLLATE "C"` : sortExpr;
  return {
    order: [
      `${orderExpr} ${direction === "desc" ? "DESC" : "ASC"} NULLS LAST`,
      hasSubject ? creationOrder("e") : "e.id",
      ...state.wildcardOrders,
    ],
    sortExpr,
    sortType: valueType,
  };
}

function createPlanState(
  tenant: string,
  terms: readonly StorageQueryTerm[],
  subject?: string,
  options?: StorageQueryOptions,
) {
  const parameters: unknown[] = [tenant];
  const bind: Bind = (value) => `$${parameters.push(value)}`;
  const filters = ["e.tenant_id=$1"];

  if (subject !== undefined) {
    filters.push(`e.id=${bind(subject)}::uuid`);
  }

  const grantPermission =
    options?.resourcePermission !== undefined
      ? bind(options.resourcePermission)
      : undefined;
  const grantFilter = grantPermission
    ? (entityExpr: string) =>
        `EXISTS (SELECT 1 FROM jarvis.resource_grants rg WHERE rg.tenant_id=$1 AND rg.resource_id=${entityExpr} AND rg.permission=${grantPermission} AND rg.actor_id=${actorSettingSql})`
    : undefined;

  if (grantFilter) {
    filters.push(grantFilter("e.id"));
  }

  const hiddenSources = options?.hiddenSources?.length
    ? `${bind([...options.hiddenSources])}::uuid[]`
    : undefined;
  const hasSubject =
    subject !== undefined || terms.some(({ source }) => source === undefined);

  if (hiddenSources && hasSubject) {
    filters.push(`NOT (e.id=ANY(${hiddenSources}))`);
  }

  if (hasSubject && subject === undefined && !options?.includeArchived) {
    filters.push("e.archived_at IS NULL");
  }

  const state: PlanState = {
    bind,
    fields: [],
    joins: [],
    filters,
    valueExprs: [],
    wildcardExprs: [],
    wildcardOrders: [],
    grantFilter,
    hiddenSources,
    baseClause: !hasSubject
      ? "FROM (SELECT $1::uuid AS tenant_id, NULL::uuid AS id) e"
      : "FROM jarvis.entities e",
  };
  return { state, parameters, hasSubject };
}

/** Compile normalized ECS query terms and options into a parameterized SQL plan. */
export function buildQueryPlan(
  tenant: string,
  terms: readonly StorageQueryTerm[],
  subject?: string,
  options?: StorageQueryOptions,
): QueryPlan {
  const { state, parameters, hasSubject } = createPlanState(
    tenant,
    terms,
    subject,
    options,
  );
  const drivingIndex =
    subject === undefined && hasSubject ? selectDrivingIndex(terms) : -1;

  for (const [index, term] of terms.entries()) {
    const ownerExpr =
      term.source === undefined ? "e.id" : `${state.bind(term.source)}::uuid`;

    if (term.traversal) {
      addTraversalTerm(state, term, `f${index}`, ownerExpr);
    } else if (classifyTerm(term) === "child_of" && term.source === undefined) {
      addParentTerm(state, term);
    } else {
      addTableTerm(state, term, index, drivingIndex, ownerExpr);
    }
  }

  state.filters.push(
    ...valueFilterClauses(
      options?.filters ?? [],
      terms,
      state.valueExprs,
      state.bind,
    ),
  );

  const { order, sortExpr, sortType } = planOrder(
    terms,
    options,
    state,
    hasSubject,
  );

  if (options?.after && hasSubject) {
    state.filters.push(
      cursorClause(
        options.after,
        options.orderBy,
        { expr: sortExpr, type: sortType },
        state.wildcardExprs,
        state.bind,
      ),
    );
  }

  return {
    baseClause: state.baseClause,
    joins: state.joins,
    filters: state.filters,
    fields: state.fields,
    order,
    parameters,
    bind: state.bind,
    hasSubject,
    sortExpr,
    sortType,
    valueExprs: state.valueExprs,
  };
}
