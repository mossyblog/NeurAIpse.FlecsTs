import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import type { Pool } from "pg";

export type SeededTenant = Readonly<{ tenant: string; actor: string }>;

/**
 * Seed a brand-new tenant through the owner role so every run owns its data.
 * Integration files call this instead of sharing the migration-seeded tenants,
 * so a second run against the same database starts from the same state.
 * @param admin - Owner-role pool (bypasses RLS).
 * @param options - Permissions, enabled features and an optional fixed actor.
 * @returns The new tenant id and the member actor id.
 */
export async function seedTenant(
  admin: Pool,
  options: {
    permissions?: readonly string[];
    features?: readonly string[];
    actor?: string;
    tenant?: string;
  } = {},
): Promise<SeededTenant> {
  const tenant = options.tenant ?? randomUUID();
  const actor = options.actor ?? randomUUID();
  await admin.query(
    "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
    [tenant, actor, [...(options.permissions ?? [])]],
  );

  for (const feature of options.features ?? []) {
    await admin.query(
      "INSERT INTO jarvis.features (tenant_id, name, enabled) VALUES ($1,$2,true)",
      [tenant, feature],
    );
  }

  return { tenant, actor };
}

/**
 * Wait until the database itself reports how many sessions of one application
 * are in a given state. Progress is read from pg_stat_activity, never from a
 * JavaScript-side counter, so the interleaving under test is the server's.
 * @param admin - Owner-role pool used for the observation.
 * @param applicationName - application_name the racing pool was created with.
 * @param expected - Number of matching backends to wait for.
 * @param condition - Which backends count: blocked on a lock, or idle inside an open transaction.
 * @param signal - Optional cancellation, for callers that race the wait against another outcome.
 * @returns The pids of the matching backends (empty when cancelled).
 */
export async function waitForSessions(
  admin: Pool,
  applicationName: string,
  expected: number,
  condition: "lock-wait" | "idle-in-transaction",
  signal?: AbortSignal,
): Promise<number[]> {
  const sql =
    condition === "lock-wait"
      ? "SELECT pid FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'"
      : "SELECT pid FROM pg_stat_activity WHERE application_name=$1 AND state='idle in transaction'";
  const deadline = Date.now() + 15_000;

  for (;;) {
    if (signal?.aborted) {
      return [];
    }

    const { rows } = await admin.query<{ pid: number }>(sql, [applicationName]);

    if (rows.length >= expected) {
      return rows.map((row) => row.pid);
    }

    if (Date.now() > deadline) {
      throw new Error(
        `expected ${expected} ${condition} backends for ${applicationName}, saw ${rows.length}`,
      );
    }

    await delay(10);
  }
}

/**
 * Create a promise that is settled from outside. The test opens it only after
 * the database has been observed in the state the next step depends on.
 * @returns The promise and its opener.
 */
export function gate(): { opened: Promise<void>; open: () => void } {
  let open!: () => void;
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });

  return { opened, open };
}
