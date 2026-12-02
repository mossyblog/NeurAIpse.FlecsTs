import { Pool } from "pg";
import { InvariantError } from "../ecs/errors";
import { resolvePostgresSchema, type PostgresSchemaConfig } from "./schema";

export type RuntimePoolOptions = Readonly<{
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
  db?: PostgresSchemaConfig;
}>;

function resolvePoolMax(explicit?: number): number {
  if (explicit !== undefined) {
    return explicit;
  }

  const configured = process.env.FLECS_POOL_MAX;

  if (configured) {
    const parsed = Number.parseInt(configured, 10);

    if (Number.isInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }

  return 10;
}

/** Admit the deployment's restricted runtime role before serving any request. */
export async function openRuntimePool(
  connectionString: string,
  options?: RuntimePoolOptions,
): Promise<Pool> {
  const resolved = resolvePostgresSchema(options?.db);
  const pool = new Pool({
    connectionString,
    max: resolvePoolMax(options?.max),
    idleTimeoutMillis: options?.idleTimeoutMillis ?? 10_000,
    connectionTimeoutMillis: options?.connectionTimeoutMillis ?? 5_000,
    allowExitOnIdle: true,
  });

  try {
    const { rows } = await pool.query<{ restricted: boolean }>(
      `SELECT current_user = $1
          AND NOT r.rolsuper
          AND NOT r.rolbypassrls
          AND NOT EXISTS (
            SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $2 AND pg_has_role(c.relowner, 'USAGE')
          ) AS restricted
       FROM pg_roles r WHERE r.rolname = current_user`,
      [resolved.runtimeRole, resolved.schema],
    );

    if (rows[0]?.restricted !== true) {
      throw new InvariantError(
        "runtime pool requires the restricted runtime database role",
      );
    }

    return pool;
  } catch (error) {
    await pool.end();
    throw error;
  }
}
