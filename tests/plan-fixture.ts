import assert from "node:assert/strict";
import type { Pool } from "pg";
import type { Statement } from "./postgres-provenance";

export type PlanNode = {
  "Node Type"?: string;
  "Relation Name"?: string;
  Plans?: PlanNode[];
};

/**
 * Flatten a plan tree into its nodes.
 * @param root - Root plan node.
 * @param out - Accumulator.
 * @returns Every node of the plan.
 */
export function collectPlanNodes(
  root: PlanNode,
  out: PlanNode[] = [],
): PlanNode[] {
  out.push(root);

  for (const child of root.Plans ?? []) {
    collectPlanNodes(child, out);
  }

  return out;
}

/**
 * EXPLAIN a statement the adapter really sent, exactly as the runtime role
 * would run it for a tenant and actor (RLS applies to the plan).
 * @param admin - Owner-role pool used to SET LOCAL ROLE.
 * @param tenantId - Tenant the plan is scoped to.
 * @param actorId - Actor the plan is scoped to.
 * @param statement - Recorded statement with its bound parameters.
 * @returns The plan's nodes.
 */
export async function explainAsRuntime(
  admin: Pool,
  tenantId: string,
  actorId: string,
  statement: Statement,
): Promise<PlanNode[]> {
  const client = await admin.connect();

  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL ROLE jarvis_runtime");
    await client.query(
      "SELECT set_config('jarvis.tenant_id',$1,true), set_config('jarvis.actor_id',$2,true)",
      [tenantId, actorId],
    );
    const { rows } = await client.query<{
      "QUERY PLAN": Array<{ Plan: PlanNode }>;
    }>(`EXPLAIN (FORMAT JSON) ${statement.text}`, [...statement.parameters]);
    await client.query("ROLLBACK");
    const plan = rows[0]?.["QUERY PLAN"]?.[0]?.Plan;
    assert.ok(plan, "expected EXPLAIN (FORMAT JSON) plan output");

    return collectPlanNodes(plan);
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

/**
 * EXPLAIN every row-reading statement a recorded run sent.
 * @param admin - Owner-role pool.
 * @param tenantId - Tenant the plans are scoped to.
 * @param actorId - Actor the plans are scoped to.
 * @param statements - Recorded statements.
 * @returns One node list per SELECT or WITH statement.
 */
export async function explainReads(
  admin: Pool,
  tenantId: string,
  actorId: string,
  statements: readonly Statement[],
): Promise<PlanNode[][]> {
  const plans: PlanNode[][] = [];

  for (const statement of statements.filter((s) =>
    /^(SELECT|WITH)\b/i.test(s.text),
  )) {
    plans.push(await explainAsRuntime(admin, tenantId, actorId, statement));
  }

  return plans;
}
