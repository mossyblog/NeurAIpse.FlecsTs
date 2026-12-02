import type { PoolClient } from "pg";
import { actorIdSchema } from "../contracts/context";
import { AccessError } from "../ecs/errors";
import { compareUtf16 } from "../ecs/shared";
import type { MembershipAdmin } from "../ecs/storage";
import {
  bindSchemaClient,
  resolvePostgresSchema,
  type PostgresSchemaConfig,
} from "./schema";

/**
 * The three SQLSTATEs `flecs.security_membership_add` and `security_membership_remove` raise when they
 * refuse (FS001: the caller is not an active Superuser; FS002: the caller named its own membership;
 * FS003: the target is an active Superuser). They are custom (overridable via `db.refusalSqlStates`),
 * so a genuine `42501` (a privilege or row-level-security failure, which is a bug) is never mistaken for
 * an ordinary refusal.
 */
async function call<T>(
  work: () => Promise<T>,
  refusals: ReadonlySet<string>,
): Promise<T> {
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
 * @param db - Optional PostgreSQL schema and refusal SQLSTATE overrides.
 * @returns The capability handed to a command's execute scope only.
 */
export function membershipAdmin(
  c: PoolClient,
  db?: PostgresSchemaConfig,
): MembershipAdmin {
  const resolved = resolvePostgresSchema(db);
  const client = bindSchemaClient(c, resolved);
  return {
    async add(actor) {
      return call(async () => {
        const { rows } = await client.query<{ changed: boolean }>(
          "SELECT flecs.security_membership_add($1::uuid) AS changed",
          [actorIdSchema.parse(actor)],
        );
        return rows[0]?.changed === true;
      }, resolved.refusalSqlStates);
    },
    async remove(actor) {
      return call(async () => {
        const { rows } = await client.query<{ changed: boolean }>(
          "SELECT flecs.security_membership_remove($1::uuid) AS changed",
          [actorIdSchema.parse(actor)],
        );
        return rows[0]?.changed === true;
      }, resolved.refusalSqlStates);
    },
    async superuserActors() {
      const { rows } = await client.query<{ actor_id: string }>(
        "SELECT flecs.security_superuser_actors()::text AS actor_id",
      );
      return rows.map((row) => row.actor_id).sort(compareUtf16);
    },
  };
}
