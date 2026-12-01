import type { PoolClient } from "pg";
import { InvariantError } from "../ecs/errors";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryOptions,
  StorageQueryTerm,
} from "../ecs/query-storage";
import { buildQueryPlan } from "./query-plan";
import {
  numberAtPath,
  parseAggregateCount,
  parseAggregateNumber,
  type Bind,
} from "./query-sql";

function stripPaginationOptions(
  options?: StorageQueryOptions,
): StorageQueryOptions | undefined {
  if (!options) {
    return undefined;
  }

  return {
    ...(options.resourcePermission !== undefined
      ? { resourcePermission: options.resourcePermission }
      : {}),
    ...(options.hiddenSources?.length
      ? { hiddenSources: options.hiddenSources }
      : {}),
    ...(options.includeArchived ? { includeArchived: true } : {}),
    ...(options.filters ? { filters: options.filters } : {}),
  };
}

function buildAggregateSelects(
  terms: readonly StorageQueryTerm[],
  valueExprs: readonly (string | undefined)[],
  spec: StorageQueryAggregateSpec,
  bind: Bind,
): string[] {
  const numericAtIndex = (index: number) => {
    const baseExpr = valueExprs[index];

    if (!baseExpr || terms[index]?.mode === "not") {
      throw new InvariantError("aggregate requires a numeric component term");
    }

    return numberAtPath(baseExpr, [], bind);
  };

  const selects = [`count(*)::bigint AS count`];

  if (spec.sumTermIndex !== undefined) {
    selects.push(`sum(${numericAtIndex(spec.sumTermIndex)})::text AS sum`);
  }

  if (spec.minTermIndex !== undefined) {
    selects.push(`min(${numericAtIndex(spec.minTermIndex)})::text AS min`);
  }

  if (spec.maxTermIndex !== undefined) {
    selects.push(`max(${numericAtIndex(spec.maxTermIndex)})::text AS max`);
  }

  if (spec.sumProductTermIndices !== undefined) {
    const [firstIdx, secondIdx] = spec.sumProductTermIndices;
    selects.push(
      `sum((${numericAtIndex(firstIdx)}) * (${numericAtIndex(secondIdx)}))::text AS "sumProduct"`,
    );
  }

  return selects;
}

function parseOptionalMetric(
  raw: string | null | undefined,
  label: string,
): number | null {
  return raw !== null && raw !== undefined
    ? parseAggregateNumber(raw, label)
    : null;
}

/**
 * Compute pushed-down SQL aggregates over a compiled ECS query without returning rows.
 * @param client - Transaction client.
 * @param tenant - Tenant identity.
 * @param terms - Normalized storage query terms.
 * @param spec - Requested numeric aggregate metrics.
 * @param subject - Optional single-entity target.
 * @param options - Optional storage query modifiers (filters, grants, archival).
 * @returns Count and requested aggregate metrics.
 */
export async function aggregateQueryStorage(
  client: PoolClient,
  tenant: string,
  terms: readonly StorageQueryTerm[],
  spec: StorageQueryAggregateSpec,
  subject?: string,
  options?: StorageQueryOptions,
): Promise<StorageQueryAggregateResult> {
  const { baseClause, joins, filters, parameters, bind, valueExprs } =
    buildQueryPlan(tenant, terms, subject, stripPaginationOptions(options));
  const selects = buildAggregateSelects(terms, valueExprs, spec, bind);
  const { rows } = await client.query<{
    count: string;
    sum?: string | null;
    min?: string | null;
    max?: string | null;
    sumProduct?: string | null;
  }>(
    `SELECT ${selects.join(", ")}
     ${baseClause}
     ${joins.join("\n")}
     WHERE ${filters.join(" AND ")}`,
    parameters,
  );
  const row = rows[0];
  return {
    count: row ? parseAggregateCount(row.count) : 0,
    ...(spec.sumTermIndex !== undefined
      ? { sum: parseOptionalMetric(row?.sum, "sum") }
      : {}),
    ...(spec.minTermIndex !== undefined
      ? { min: parseOptionalMetric(row?.min, "min") }
      : {}),
    ...(spec.maxTermIndex !== undefined
      ? { max: parseOptionalMetric(row?.max, "max") }
      : {}),
    ...(spec.sumProductTermIndices !== undefined
      ? { sumProduct: parseOptionalMetric(row?.sumProduct, "sumProduct") }
      : {}),
  };
}
