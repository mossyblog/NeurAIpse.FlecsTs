import type { PoolClient } from "pg";
import { actorIdSchema } from "../contracts/context";
import { AccessError } from "../ecs/errors";
import { compareUtf16 } from "../ecs/shared";
import type { MembershipAdmin } from "../ecs/storage";

/**
 * The three SQLSTATEs `jarvis.security_membership_add` and `security_membership_remove` raise when they
 * refuse (JS001: the caller is not an active Superuser; JS002: the caller named its own membership;
 * JS003: the target is an active Superuser). They are custom, so a genuine `42501` (a privilege or
 * row-level-security failure, which is a bug) is never mistaken for an ordinary refusal.
 */
const refusals: ReadonlySet<string> = new Set(["JS001", "JS002", "JS003"]);

async function call<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;

    if (typeof code === "string" && refusals.has(code)) {
      throw new AccessError("forbidden");
    }

    throw error;
  }
}

/**
 * The membership provisioning capability over one transaction's client (spec §5.5, D-3). Every call
 * is one definer-function statement in the command's own transaction, so it commits or rolls back
 * with the entity writes around it. A refusal aborts the Postgres transaction like any SQL error:
 * the command fails, it does not continue.
 * @param c - The command transaction's client; the tenant and actor are its session settings.
 * @returns The capability handed to a command's execute scope only.
 */
export function membershipAdmin(c: PoolClient): MembershipAdmin {
  return {
    async add(actor) {
      return call(async () => {
        const { rows } = await c.query<{ changed: boolean }>(
          "SELECT jarvis.security_membership_add($1::uuid) AS changed",
          [actorIdSchema.parse(actor)],
        );
        return rows[0]?.changed === true;
      });
    },
    async remove(actor) {
      return call(async () => {
        const { rows } = await c.query<{ changed: boolean }>(
          "SELECT jarvis.security_membership_remove($1::uuid) AS changed",
          [actorIdSchema.parse(actor)],
        );
        return rows[0]?.changed === true;
      });
    },
    async superuserActors() {
      const { rows } = await c.query<{ actor_id: string }>(
        "SELECT jarvis.security_superuser_actors()::text AS actor_id",
      );
      return rows.map((row) => row.actor_id).sort(compareUtf16);
    },
  };
}
