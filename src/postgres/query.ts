import type { PoolClient } from "pg";
import type {
  StorageQueryOptions,
  StorageQueryRow,
  StorageQueryTerm,
} from "../ecs/query-storage";
import { buildQueryPlan } from "./query-plan";
import { parseNumericSortValue } from "./query-sql";

export { creationOrder } from "./tenant-query";
export { aggregateQueryStorage } from "./query-aggregate";

/**
 * Execute an ECS query against indexed tenant-scoped PostgreSQL storage.
 * @param client - Transaction client.
 * @param tenant - Tenant identity.
 * @param terms - Normalized storage query terms.
 * @param _grouped - Legacy grouped flag (grouping is determined by matched bindings).
 * @param subject - Optional single-entity target.
 * @param options - Optional storage query modifiers such as filters, ordering, keyset cursor, and SQL grant filtering.
 * @returns Matching query rows with typed JSONB field projections.
 */
export async function queryStorage(
  client: PoolClient,
  tenant: string,
  terms: readonly StorageQueryTerm[],
  _grouped: boolean,
  subject?: string,
  options?: StorageQueryOptions,
): Promise<StorageQueryRow[]> {
  const {
    baseClause,
    joins,
    filters,
    fields,
    order,
    parameters,
    bind,
    hasSubject,
    sortExpr,
    sortType,
  } = buildQueryPlan(tenant, terms, subject, options);
  const limitClause =
    options?.limit !== undefined ? `LIMIT ${bind(options.limit)}::integer` : "";
  const ordinalSelect = hasSubject
    ? `e.creation_ordinal::text AS ordinal`
    : `NULL::text AS ordinal`;
  const sortSelect = sortExpr ? `, ${sortExpr}::text AS "sortValue"` : "";

  const result = await client.query<{
    entity: string | null;
    fields: StorageQueryRow["fields"];
    ordinal: string | null;
    sortValue?: string | null;
  }>(
    `SELECT e.id AS entity, to_jsonb(ARRAY[${fields.join(", ")}]::jsonb[]) AS fields, ${ordinalSelect}${sortSelect}
     ${baseClause}
     ${joins.join("\n")}
     WHERE ${filters.join(" AND ")}
     ORDER BY ${order.join(", ")}
     ${limitClause}`,
    parameters,
  );
  return result.rows.map((row) => ({
    entity: row.entity,
    fields: row.fields,
    ordinal: row.ordinal,
    ...(sortExpr
      ? {
          sortValue:
            row.sortValue === null || row.sortValue === undefined
              ? null
              : sortType === "number"
                ? parseNumericSortValue(row.sortValue)
                : row.sortValue,
        }
      : {}),
  }));
}
