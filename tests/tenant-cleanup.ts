import type { Pool } from "pg";

/** Remove only the given test tenants and their data, with visibility heads deleted last. */
export async function cleanupTenant(
  admin: Pool,
  tenant: string | readonly string[],
): Promise<void> {
  const ids = typeof tenant === "string" ? [tenant] : tenant;

  for (const table of [
    "receipts",
    "durable_events",
    "stream_cursors",
    "stream_events",
    "stream_views",
    "entity_history",
    "entities",
    "features",
    "memberships",
    "stream_heads",
  ]) {
    await admin.query(
      `DELETE FROM jarvis.${table} WHERE tenant_id=ANY($1::uuid[])`,
      [ids],
    );
  }
}
