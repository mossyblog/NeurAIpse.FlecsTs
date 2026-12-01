import type { Pool } from "pg";
import { InvariantError } from "../ecs/errors";
import { PostgresAdapter, type VerifyIdentity } from "./adapter";
import type { PostgresExtensionFactory } from "./storage";

export { PostgresAdapter } from "./adapter";
export type { RetryTiming, VerifyIdentity } from "./adapter";
export { openRuntimePool } from "./runtime-pool";
export type { RuntimePoolOptions } from "./runtime-pool";
export { maxChildOfDepth } from "./storage";
export type {
  PostgresExtensionFactory,
  PostgresTransactionScope,
} from "./storage";

export type PostgresAdapterConfig = Readonly<{
  pool: Pool;
  verifyIdentity: VerifyIdentity;
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>;
}>;

/** Compose the server-only Postgres adapter with an injected pool, verifier, and optional extensions. */
export function postgresAdapter(config: PostgresAdapterConfig): PostgresAdapter;
export function postgresAdapter(
  pool: Pool,
  verifyIdentity: VerifyIdentity,
): PostgresAdapter;

export function postgresAdapter(
  configOrPool: PostgresAdapterConfig | Pool,
  verifyIdentity?: VerifyIdentity,
): PostgresAdapter {
  if ("pool" in configOrPool && "verifyIdentity" in configOrPool) {
    return new PostgresAdapter(
      configOrPool.pool,
      configOrPool.verifyIdentity,
      undefined,
      {},
      configOrPool.extensions,
    );
  }

  if (!verifyIdentity) {
    throw new InvariantError("identity verifier is required");
  }

  return new PostgresAdapter(configOrPool, verifyIdentity);
}
