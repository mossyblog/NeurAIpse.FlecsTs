import type { StorageQueryTerm } from "../ecs/query-storage";
import type { Bind } from "./query-sql";
import {
  classifyTerm,
  termSpec,
  traversalMatch,
  type TermRelation,
} from "./query-traversal";

/** Mutable accumulator populated while walking normalized query terms in order. */
export type PlanState = {
  bind: Bind;
  fields: string[];
  joins: string[];
  filters: string[];
  valueExprs: (string | undefined)[];
  wildcardExprs: string[];
  wildcardOrders: string[];
  grantFilter?: (entityExpr: string) => string;
  hiddenSources?: string;
  baseClause: string;
};

function drivingPriority(term: StorageQueryTerm): number {
  const kind = classifyTerm(term);
  const concreteTarget = term.target !== undefined && term.target !== "*";

  if (kind === "child_of" && concreteTarget) {
    return 1;
  }

  if ((kind === "relationship" || kind === "data_pair") && concreteTarget) {
    return 2;
  }

  if (kind === "relationship" || kind === "data_pair") {
    return 3;
  }

  if (kind === "component") {
    return 4;
  }

  return kind === "tag" ? 5 : 6;
}

/** Pick the most selective required subject-owned term to drive the FROM clause. */
export function selectDrivingIndex(terms: readonly StorageQueryTerm[]): number {
  let bestIndex = -1;
  let bestScore = Infinity;

  for (const [index, term] of terms.entries()) {
    if (
      term.mode !== "required" ||
      term.source !== undefined ||
      term.traversal
    ) {
      continue;
    }

    const score = drivingPriority(term);

    if (score < bestScore) {
      bestScore = score;
      bestIndex = index;
    }
  }

  return bestIndex;
}

function fromDrivingClause(kind: TermRelation, alias: string): string {
  switch (kind) {
    case "tag":
      return `FROM jarvis.tags ${alias} JOIN jarvis.entities e ON e.tenant_id=${alias}.tenant_id AND e.id=${alias}.entity_id`;
    case "component":
      return `FROM jarvis.components ${alias} JOIN jarvis.entities e ON e.tenant_id=${alias}.tenant_id AND e.id=${alias}.entity_id`;
    case "relationship":
      return `FROM jarvis.edges ${alias} JOIN jarvis.entities e ON e.tenant_id=${alias}.tenant_id AND e.id=${alias}.source`;
    case "data_pair":
      return `FROM jarvis.pair_values ${alias} JOIN jarvis.entities e ON e.tenant_id=${alias}.tenant_id AND e.id=${alias}.source`;
    case "child_of":
      return `FROM jarvis.entities e`;
  }
}

function joinTermClause(
  kind: TermRelation,
  mode: "required" | "optional",
  alias: string,
  condition: string,
): string {
  const join = mode === "required" ? "JOIN" : "LEFT JOIN";

  switch (kind) {
    case "tag":
      return `${join} jarvis.tags ${alias} ON ${condition}`;
    case "component":
      return `${join} jarvis.components ${alias} ON ${condition}`;
    case "relationship":
      return `${join} jarvis.edges ${alias} ON ${condition}`;
    case "data_pair":
      return `${join} jarvis.pair_values ${alias} ON ${condition}`;
    case "child_of":
      return `${join} jarvis.entities ${alias} ON ${condition}`;
  }
}

function notExistsTermClause(
  kind: TermRelation,
  alias: string,
  condition: string,
): string {
  switch (kind) {
    case "tag":
      return `NOT EXISTS (SELECT 1 FROM jarvis.tags ${alias} WHERE ${condition})`;
    case "component":
      return `NOT EXISTS (SELECT 1 FROM jarvis.components ${alias} WHERE ${condition})`;
    case "relationship":
      return `NOT EXISTS (SELECT 1 FROM jarvis.edges ${alias} WHERE ${condition})`;
    case "data_pair":
      return `NOT EXISTS (SELECT 1 FROM jarvis.pair_values ${alias} WHERE ${condition})`;
    case "child_of":
      return `NOT EXISTS (SELECT 1 FROM jarvis.entities ${alias} WHERE ${condition})`;
  }
}

function fieldLiteral(
  isSet: string,
  source: string,
  target: string,
  value: string,
  ambiguous: string,
): string {
  return `jsonb_build_object('isSet', ${isSet}, 'source', ${source}, 'target', ${target}, 'value', ${value}, 'ambiguous', ${ambiguous})`;
}

const unsetField = fieldLiteral(
  "false",
  "NULL::uuid",
  "NULL::uuid",
  "NULL::jsonb",
  "NULL::boolean",
);

function pushWildcard(state: PlanState, expr: string): void {
  state.wildcardExprs.push(expr);
  state.wildcardOrders.push(`${expr} ASC NULLS LAST`);
}

/** Compile a traversal term as a LATERAL recursive-CTE lookup. */
export function addTraversalTerm(
  state: PlanState,
  term: StorageQueryTerm,
  alias: string,
  ownerExpr: string,
): void {
  const join = term.mode === "required" ? "JOIN" : "LEFT JOIN";
  const lookup = traversalMatch(
    term,
    ownerExpr,
    state.bind,
    state.grantFilter,
    state.hiddenSources,
  );
  state.joins.push(
    `${join} LATERAL (${lookup}${term.mode === "not" ? " LIMIT 1" : ""}) ${alias} ON true`,
  );
  state.fields.push(
    fieldLiteral(
      `coalesce(${alias}.present, false)`,
      `${alias}.source`,
      `${alias}.target`,
      `${alias}.value`,
      `${alias}.ambiguous`,
    ),
  );
  state.valueExprs.push(`${alias}.value`);

  if (term.mode === "not") {
    state.filters.push(`${alias}.present IS NULL`);
  } else if (term.target === "*") {
    pushWildcard(state, `${alias}.target`);
  }
}

/** Compile a subject-owned `ChildOf` term directly against `e.parent_id`. */
export function addParentTerm(state: PlanState, term: StorageQueryTerm): void {
  const { bind, filters, fields, grantFilter } = state;
  state.valueExprs.push(undefined);
  const concreteTarget =
    term.target !== undefined && term.target !== "*"
      ? `${bind(term.target)}::uuid`
      : undefined;
  const parentGrant =
    grantFilter && term.target === "*" ? grantFilter("e.parent_id") : undefined;
  const parentExpr =
    parentGrant && term.mode === "optional"
      ? `(CASE WHEN ${parentGrant} THEN e.parent_id END)`
      : "e.parent_id";

  if (term.mode === "required") {
    filters.push(
      concreteTarget
        ? `e.parent_id=${concreteTarget}`
        : "e.parent_id IS NOT NULL",
    );

    if (parentGrant) {
      filters.push(parentGrant);
    }

    fields.push(
      fieldLiteral("true", "NULL::uuid", "e.parent_id", "NULL::jsonb", "false"),
    );
  } else if (term.mode === "optional") {
    const present = concreteTarget
      ? `coalesce(e.parent_id=${concreteTarget}, false)`
      : `(${parentExpr} IS NOT NULL)`;
    const target = concreteTarget
      ? `CASE WHEN e.parent_id=${concreteTarget} THEN e.parent_id ELSE NULL::uuid END`
      : parentExpr;
    fields.push(
      fieldLiteral(
        present,
        "NULL::uuid",
        target,
        "NULL::jsonb",
        `CASE WHEN ${present} THEN false ELSE NULL::boolean END`,
      ),
    );
  } else {
    filters.push(
      concreteTarget
        ? `e.parent_id IS DISTINCT FROM ${concreteTarget}`
        : parentGrant
          ? `(e.parent_id IS NULL OR NOT ${parentGrant})`
          : "e.parent_id IS NULL",
    );
    fields.push(unsetField);
  }

  if (term.target === "*" && term.mode !== "not") {
    pushWildcard(state, parentExpr);
  }
}

function buildTableTermSpec(
  state: PlanState,
  term: StorageQueryTerm,
  alias: string,
  ownerExpr: string,
) {
  const { bind, grantFilter, hiddenSources } = state;
  const kind = classifyTerm(term);
  const spec = termSpec(kind, alias);
  const keyPredicate = spec.key
    ? `${alias}.${spec.key}=${bind(term.name)}`
    : undefined;
  const targetPredicate =
    spec.target && term.target !== undefined && term.target !== "*"
      ? `${alias}.${spec.target}=${bind(term.target)}::uuid`
      : kind === "child_of"
        ? `${alias}.parent_id IS NOT NULL`
        : undefined;
  const targetExpr = spec.target ? `${alias}.${spec.target}` : "NULL::uuid";
  const targetGrant =
    grantFilter && spec.target && term.target === "*"
      ? grantFilter(targetExpr)
      : undefined;
  const sourceGrant =
    grantFilter && term.source !== undefined
      ? grantFilter(ownerExpr)
      : undefined;
  const sourceHidden =
    hiddenSources && term.source !== undefined
      ? `NOT (${ownerExpr}=ANY(${hiddenSources}))`
      : undefined;
  const predicates = [
    `${alias}.tenant_id=$1`,
    `${alias}.${spec.source}=${ownerExpr}`,
    ...(keyPredicate ? [keyPredicate] : []),
    ...(targetPredicate ? [targetPredicate] : []),
    ...(sourceGrant ? [sourceGrant] : []),
    ...(sourceHidden ? [sourceHidden] : []),
    ...(targetGrant ? [targetGrant] : []),
  ];

  return {
    kind,
    spec,
    keyPredicate,
    targetPredicate,
    targetExpr,
    targetGrant,
    condition: predicates.join(" AND "),
    presenceCol: `${alias}.${spec.source}`,
  };
}

/** Compile a tag, component, relationship, or pair term as a driving table, join, or `NOT EXISTS`. */
export function addTableTerm(
  state: PlanState,
  term: StorageQueryTerm,
  index: number,
  drivingIndex: number,
  ownerExpr: string,
): void {
  const alias = `f${index}`;
  const info = buildTableTermSpec(state, term, alias, ownerExpr);
  const { kind, spec, targetExpr, presenceCol } = info;
  state.valueExprs.push(
    kind === "component" || kind === "data_pair" ? `${alias}.value` : undefined,
  );

  if (index === drivingIndex) {
    state.baseClause = fromDrivingClause(kind, alias);
    state.filters.push(
      `${alias}.tenant_id=$1`,
      ...(info.keyPredicate ? [info.keyPredicate] : []),
      ...(info.targetPredicate ? [info.targetPredicate] : []),
      ...(info.targetGrant ? [info.targetGrant] : []),
    );
    state.fields.push(
      fieldLiteral("true", "NULL::uuid", targetExpr, spec.value, "false"),
    );
  } else if (term.mode === "not") {
    state.filters.push(notExistsTermClause(kind, alias, info.condition));
    state.fields.push(unsetField);
    return;
  } else {
    state.joins.push(joinTermClause(kind, term.mode, alias, info.condition));
    state.fields.push(
      term.mode === "required"
        ? fieldLiteral(
            "true",
            term.source !== undefined ? ownerExpr : "NULL::uuid",
            targetExpr,
            spec.value,
            "false",
          )
        : fieldLiteral(
            `(${presenceCol} IS NOT NULL)`,
            term.source !== undefined
              ? `CASE WHEN ${presenceCol} IS NOT NULL THEN ${ownerExpr} ELSE NULL::uuid END`
              : "NULL::uuid",
            targetExpr,
            spec.value,
            `CASE WHEN ${presenceCol} IS NOT NULL THEN false ELSE NULL::boolean END`,
          ),
    );
  }

  if (term.target === "*") {
    pushWildcard(state, targetExpr);
  }
}
