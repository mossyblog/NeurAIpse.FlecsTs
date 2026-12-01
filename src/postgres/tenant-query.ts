import type { PoolClient, QueryResult } from "pg";

/** A transaction client and the tenant every statement through it is scoped to. */
export type TenantScope = Readonly<{ client: PoolClient; tenant: string }>;

/** SQL expression reading the transaction-local actor identity set by the adapter. */
export const actorSettingSql =
  "nullif(current_setting('jarvis.actor_id', true), '')::uuid";

/** Shared entity ordering: creation ordinal (legacy NULLs first), then id. */
export const creationOrder = (alias: string) =>
  `${alias}.creation_ordinal ASC NULLS FIRST, ${alias}.id`;

/**
 * Bind a scope to its client: a runner that passes the tenant as `$1` and the arguments after it.
 * @param scope - Transaction client and tenant.
 * @returns The runner.
 */
export function tenantQuery(scope: TenantScope) {
  return (sql: string, args: unknown[]): Promise<QueryResult> =>
    scope.client.query(sql, [scope.tenant, ...args]);
}

/**
 * Row-lock entities in id order so concurrent lockers queue instead of deadlocking
 * (`FOR NO KEY UPDATE`, never the `FOR KEY SHARE` -> `FOR UPDATE` upgrade).
 * @param scope - Transaction client and tenant.
 * @param ids - Entities to lock; the caller de-duplicates.
 * @returns How many rows were locked.
 */
export async function lockEntityRows(
  scope: TenantScope,
  ids: readonly string[],
): Promise<number> {
  const result = await tenantQuery(scope)(
    "SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR NO KEY UPDATE",
    [ids],
  );
  return result.rowCount ?? 0;
}
