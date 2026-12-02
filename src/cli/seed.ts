import { randomBytes, randomUUID } from "node:crypto";
import type { Pool } from "pg";
import type { VerifiedTenantContext } from "../contracts/context";
import { createEcsEngine, type EcsEngine } from "../index";
import {
  openRuntimePool,
  postgresAdapter,
  type VerifyIdentity,
} from "../postgres";
import {
  resolvePostgresSchema,
  type PostgresSchemaConfig,
} from "../postgres/schema";
import {
  securitySlice,
  securityVocabulary,
  type SecurityFeature,
} from "../security-entry";
import {
  connectAdmin,
  countProtectedContainers,
  ensureFeature,
  grantCapability,
  lockTenant,
  readSeedFacts,
  requireAdminRole,
  revokeCapability,
  spendCapability,
} from "./seed-db";
import {
  bootstrapCapability,
  containerHint,
  decideSeed,
  disabledFeatureMessage,
  hasExactPermission,
  parseSeedArguments,
  readSeedUrls,
  SeedRefusal,
  SeedUsageError,
} from "./seed-parse";
import type {
  SeedOptions,
  SeedOutput,
  SeedReport,
  SeedUrls,
} from "./seed-parse";

/** Application composition callback so hosts can supply their own slices & vocabulary to the seed/migration CLIs. */
export type SecurityEngineBuilder = (
  pool: Pool,
  verifyIdentity: VerifyIdentity,
  db?: PostgresSchemaConfig,
) => EcsEngine;

/** Default FlecsTs engine composition containing only the standalone security RBAC slice. */
export const defaultSecurityEngine: SecurityEngineBuilder = (
  pool,
  verifyIdentity,
  db,
) =>
  createEcsEngine({
    storage: postgresAdapter({
      pool,
      verifyIdentity,
      ...(db ? { db } : {}),
    }),
    vocabulary: securityVocabulary,
    modules: [securitySlice],
  }).seal();

/**
 * The engine the seed's command runs on: the application composition over the runtime pool, with an in-process
 * verifier that knows one random credential and answers it with `actor`.
 */
export function buildSeedEngine(
  pool: Pool,
  actor: string,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
  db?: PostgresSchemaConfig,
): Readonly<{
  security: SecurityFeature;
  authenticate(
    tenant: string,
    credential?: string,
  ): Promise<VerifiedTenantContext>;
}> {
  const secret = randomBytes(32).toString("hex");
  const engine = buildEngine(
    pool,
    async (credential) => (credential === secret ? actor : null),
    db,
  );
  const security = engine.slice<SecurityFeature>("security");

  if (!security) {
    throw new SeedRefusal("the security slice is not registered");
  }

  return Object.freeze({
    security,
    authenticate: (tenant: string, credential: string = secret) =>
      engine.authenticate(credential, tenant),
  });
}

async function runBootstrap(
  pool: Pool,
  options: SeedOptions,
  changes: string[],
  buildEngine: SecurityEngineBuilder,
): Promise<void> {
  const seed = buildSeedEngine(pool, options.actor, buildEngine, options.db);
  const context = await seed.authenticate(options.tenant);
  await seed.security.bootstrap.tryGenerateSeed(
    context,
    { name: options.name },
    randomUUID(),
  );
  changes.push(
    `created the Superuser Subject of ${options.actor} (command security.bootstrap)`,
  );
}

async function openSeedRuntime(
  runtimeUrl: string,
  db?: PostgresSchemaConfig,
): Promise<Pool> {
  const resolved = resolvePostgresSchema(db);
  return openRuntimePool(runtimeUrl, db ? { db } : undefined).catch(
    (error: unknown) => {
      throw new SeedRefusal(
        `FLECS_RUNTIME_URL must be the restricted ${resolved.runtimeRole} role: ${error instanceof Error ? error.message : "refused"}`,
      );
    },
  );
}

/**
 * Seed one tenant.
 * @param options - The tenant, the actor, the display name and `--recover`.
 * @param urls - The admin and runtime database URLs.
 * @param buildEngine - Optional application engine factory (defaults to security-only FlecsTs engine).
 * @returns What was done: seeded, resumed after a crash, or already seeded.
 */
export async function seedSecurity(
  options: SeedOptions,
  urls: SeedUrls,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
): Promise<SeedReport> {
  resolvePostgresSchema(options.db);
  const changes: string[] = [];
  const warnings: string[] = [];
  const admin = await connectAdmin(urls.adminUrl);
  let runtime: Pool | undefined;

  try {
    await requireAdminRole(admin, options.db);
    await lockTenant(admin, options.tenant, options.db);
    const facts = await readSeedFacts(admin, options);
    const plan = decideSeed(facts, options);

    if (plan.action === "refuse") {
      throw new SeedRefusal(plan.reason);
    }

    if (plan.action === "noop") {
      if (hasExactPermission(facts.membership, bootstrapCapability)) {
        warnings.push(
          `${options.actor} still holds {${bootstrapCapability}} although the tenant has a Superuser; the seed changes nothing, remove it with admin SQL`,
        );
      }

      const ready = await countProtectedContainers(
        admin,
        options.tenant,
        options.db,
      );

      if (ready < 4) {
        warnings.push(containerHint(ready));
      }

      return { result: "already-seeded", changes, warnings };
    }

    if (plan.action === "finish") {
      await spendCapability(admin, options, changes);
      return { result: "resumed", changes, warnings };
    }

    if (facts.featureEnabled === false) {
      throw new SeedRefusal(disabledFeatureMessage);
    }

    runtime = await openSeedRuntime(urls.runtimeUrl, options.db);
    await ensureFeature(admin, options, changes);
    await grantCapability(admin, options, changes);

    try {
      await runBootstrap(runtime, options, changes, buildEngine);
    } catch (error) {
      const cause = error instanceof Error ? error.message : "unknown";
      const outcome = await revokeCapability(
        admin,
        options,
        facts.membership,
      ).catch(() => "unknown" as const);
      throw new SeedRefusal(
        `the command security.bootstrap failed (${cause}); ${
          outcome === "revoked"
            ? "the capability row was taken back"
            : outcome === "unchanged"
              ? "the capability row was already present and was left unchanged"
              : "the capability row was left as it is: check the membership, and if the actor is a Superuser run the seed again to finish"
        }`,
      );
    }

    await spendCapability(admin, options, changes);
    return { result: "seeded", changes, warnings };
  } finally {
    await Promise.all([runtime?.end(), admin.end()]);
  }
}

/**
 * Run the command line: parse, check the environment, seed, print what changed.
 * @param argv - The arguments after the script name.
 * @param env - The process environment.
 * @param out - Where to write.
 * @param buildEngine - Optional application engine factory.
 * @returns Exit code: 0 for success, 1 for refusal, 2 for usage error.
 */
export async function runSeedCli(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  out: SeedOutput,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
  db?: PostgresSchemaConfig,
): Promise<number> {
  try {
    const parsed = parseSeedArguments(argv);
    const mergedDb = db || parsed.db ? { ...db, ...parsed.db } : undefined;
    const options: SeedOptions = mergedDb
      ? { ...parsed, db: mergedDb }
      : parsed;
    const urls = readSeedUrls(env);
    const report = await seedSecurity(options, urls, buildEngine);

    for (const change of report.changes) {
      out.log(`changed: ${change}`);
    }

    for (const warning of report.warnings) {
      out.log(`warning: ${warning}`);
    }

    out.log(`security:seed ${report.result} (tenant ${options.tenant})`);
    return 0;
  } catch (error) {
    out.error(
      `security:seed ${error instanceof SeedUsageError ? "usage" : "refused"}: ${error instanceof Error ? error.message : "failed"}`,
    );
    return error instanceof SeedUsageError ? 2 : 1;
  }
}
