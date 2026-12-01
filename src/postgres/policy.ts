import type { PoolClient } from "pg";
import type { VerifiedTenantContext } from "../contracts/context";
import { managedAccessMarker } from "../contracts/context";
import { AccessError } from "../ecs/errors";

/** Check permission independently of feature availability in the current transaction.
 * @param client - Transaction client.
 * @param context - Verified tenant and actor.
 * @param permission - Required permission.
 * @param feature - Required feature flag.
 */
export async function requirePolicy(
  client: PoolClient,
  context: VerifiedTenantContext,
  permission: string,
  feature: string,
  resolveManaged?: () => Promise<boolean>,
): Promise<void> {
  const policy = await client.query(
    `SELECT $3 = ANY(m.permissions) AS permitted, $5 = ANY(m.permissions) AS managed,
       coalesce(f.enabled, false) AS enabled
     FROM jarvis.memberships m LEFT JOIN jarvis.features f
       ON f.tenant_id=m.tenant_id AND f.name=$4
     WHERE m.tenant_id=$1 AND m.actor_id=$2`,
    [
      context.tenantId,
      context.actorId,
      permission,
      feature,
      managedAccessMarker,
    ],
  );

  const row = policy.rows[0];

  // No membership row is a lost membership (D-44): the web client ends the tenant session on it.
  // A row that lacks the permission stays `forbidden`, so losing one permission never logs a user out.
  if (!row) {
    throw new AccessError("membership_revoked");
  }

  const permitted = row.managed ? await resolveManaged?.() : row.permitted;

  if (!permitted) {
    throw new AccessError("forbidden");
  }

  if (!row.enabled) {
    throw new AccessError("feature_disabled");
  }
}
