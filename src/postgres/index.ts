import type { Pool } from "pg";
import { InvariantError } from "../ecs/errors";
import { PostgresAdapter, type VerifyIdentity } from "./adapter";
import type { PostgresSchemaConfig } from "./schema";
import type { PostgresExtensionFactory } from "./storage";

export { PostgresAdapter } from "./adapter";
export type { RetryTiming, VerifyIdentity } from "./adapter";
export { openRuntimePool } from "./runtime-pool";
export type { RuntimePoolOptions } from "./runtime-pool";
export {
  bindSchemaClient,
  defaultPostgresSchema,
  resolvePostgresSchema,
  rewriteSchemaSql,
} from "./schema";
export type { PostgresSchemaConfig, ResolvedPostgresSchema } from "./schema";
export { maxChildOfDepth } from "./storage";
export type {
  PostgresExtensionFactory,
  PostgresTransactionScope,
} from "./storage";

export type PostgresAdapterConfig = Readonly<{
  pool: Pool;
  verifyIdentity: VerifyIdentity;
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>;
  db?: PostgresSchemaConfig;
}>;

/** Compose the server-only Postgres adapter with an injected pool, verifier, and optional extensions. */
export function postgresAdapter(config: PostgresAdapterConfig): PostgresAdapter;
export function postgresAdapter(
  pool: Pool,
  verifyIdentity: VerifyIdentity,
  db?: PostgresSchemaConfig,
): PostgresAdapter;

export function postgresAdapter(
  configOrPool: PostgresAdapterConfig | Pool,
  verifyIdentity?: VerifyIdentity,
  db?: PostgresSchemaConfig,
): PostgresAdapter {
  if ("pool" in configOrPool && "verifyIdentity" in configOrPool) {
    return new PostgresAdapter(
      configOrPool.pool,
      configOrPool.verifyIdentity,
      undefined,
      {},
      configOrPool.extensions,
      configOrPool.db,
    );
  }

  if (!verifyIdentity) {
    throw new InvariantError("identity verifier is required");
  }

  return new PostgresAdapter(
    configOrPool,
    verifyIdentity,
    undefined,
    {},
    undefined,
    db,
  );
}
