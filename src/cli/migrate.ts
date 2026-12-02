import { readFile } from "node:fs/promises";
import type { Pool } from "pg";
import {
  managedAccessMarker,
  type VerifiedTenantContext,
} from "../contracts/context";
import { openRuntimePool } from "../postgres";
import {
  resolvePostgresSchema,
  type PostgresSchemaConfig,
} from "../postgres/schema";
import {
  actingSuperuser,
  buildMigrateEngine,
  inspectMigrationTenant,
  migrateActors,
  readTenantSecurityFacts,
  type MigrateEngine,
  type MigrateObserver,
} from "./migrate-apply";
import {
  describeMigrateSummary,
  parseMigrateArguments,
  readMigrateUrls,
  type MigrateOptions,
  type MigrateOutput,
  type MigrateSummary,
  type MigrateUrls,
} from "./migrate-parse";
import { planMigration, type Plan } from "./migrate-plan";
import {
  createReport,
  parseReport,
  reportOf,
  updateReport,
  type MigrationReport,
} from "./migrate-report";
import { defaultSecurityEngine, type SecurityEngineBuilder } from "./seed";
import {
  connectAdmin,
  inTenant,
  lockTenant,
  requireAdminRole,
} from "./seed-db";
import { securityFeatureFlag, SeedRefusal, SeedUsageError } from "./seed-parse";

/** What a rollback did, per actor. */
export type RollbackSummary = Readonly<{
  tenant: string;
  restored: readonly string[];
  /** Actors the report lists as moved whose row it left alone, with the reason. */
  skipped: readonly Readonly<{ actor: string; reason: string }>[];
}>;

async function openApplyEngine(
  runtimeUrl: string,
  actor: string,
  tenant: string,
  buildEngine: SecurityEngineBuilder,
  db?: PostgresSchemaConfig,
): Promise<{
  runtime: Pool;
  engine: MigrateEngine;
  context: VerifiedTenantContext;
  inspected: Awaited<ReturnType<typeof inspectMigrationTenant>>;
}> {
  const resolved = resolvePostgresSchema(db);
  const runtime = await openRuntimePool(
    runtimeUrl,
    db ? { db } : undefined,
  ).catch((error: unknown) => {
    throw new SeedRefusal(
      `FLECS_RUNTIME_URL must be the restricted ${resolved.runtimeRole} role: ${error instanceof Error ? error.message : "refused"}`,
    );
  });

  try {
    const engine = buildMigrateEngine(runtime, actor, buildEngine, db);
    const context = await engine.authenticate(tenant);
    const inspected = await inspectMigrationTenant(engine, context);
    return { runtime, engine, context, inspected };
  } catch (error) {
    await runtime.end().catch(() => undefined);
    throw error;
  }
}

async function applyMigrationPlan(
  admin: Awaited<ReturnType<typeof connectAdmin>>,
  options: Extract<MigrateOptions, { mode: "plan" | "apply" }>,
  state: {
    engine: MigrateEngine | undefined;
    context: VerifiedTenantContext | undefined;
    inspected: Awaited<ReturnType<typeof inspectMigrationTenant>> | undefined;
    settled: Plan;
    findings: Awaited<ReturnType<typeof inspectMigrationTenant>>["findings"];
    report: MigrationReport;
    observe: MigrateObserver | undefined;
  },
): Promise<MigrateSummary> {
  const { engine, context, inspected, settled, findings, report, observe } =
    state;

  if (settled.blockers.length) {
    throw new SeedRefusal(
      `apply refused, nothing was written: ${settled.blockers
        .map((blocker) =>
          blocker.actor ? `${blocker.actor} ${blocker.reason}` : blocker.reason,
        )
        .join("; ")}`,
    );
  }

  if (!options.report?.trim()) {
    throw new SeedUsageError("--apply needs --report <new file>");
  }

  if (!engine || !context || !inspected) {
    throw new SeedRefusal("apply requires an authenticated managed Superuser");
  }

  await createReport(options.report, report);
  await migrateActors(
    {
      admin,
      engine,
      context,
      tenant: options.tenant,
      path: options.report,
      report,
      subjects: inspected.subjects,
      observe,
      ...(options.db ? { db: options.db } : {}),
    },
    settled,
  );
  const complete = report.actors.every(({ status }) => status === "flipped");
  report.state = complete ? "complete" : "incomplete";
  await updateReport(options.report, report);
  return {
    result: complete ? "complete" : "incomplete",
    plan: settled,
    findings,
    report,
  };
}

function buildTenantPlanReport(
  options: Extract<MigrateOptions, { mode: "plan" | "apply" }>,
  facts: Awaited<ReturnType<typeof readTenantSecurityFacts>>,
  acting: ReturnType<typeof actingSuperuser>,
  inspected: Awaited<ReturnType<typeof inspectMigrationTenant>> | undefined,
) {
  const plan = planMigration({
    members: facts.members,
    superusers: facts.superusers,
    declared: inspected?.declared ?? new Set(),
    subjects: inspected?.subjects ?? new Map(),
  });
  const settled: Plan = {
    ...plan,
    blockers: acting.problem
      ? [...plan.blockers, { reason: acting.problem }]
      : plan.blockers,
  };
  const findings = inspected?.findings ?? [];
  const report = reportOf(settled, findings, {
    tenant: options.tenant,
    mode: options.mode === "apply" ? "apply" : "dry-run",
    ...(acting.actor ? { actingActor: acting.actor } : {}),
    ...(inspected ? { containersNeeded: inspected.containers } : {}),
    now: new Date(),
  });
  return { settled, findings, report };
}

/**
 * Plan or apply the migration of one tenant.
 */
export async function migrateTenant(
  options: Extract<MigrateOptions, { mode: "plan" | "apply" }>,
  urls: MigrateUrls,
  observe?: MigrateObserver,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
): Promise<MigrateSummary> {
  resolvePostgresSchema(options.db);
  const { runtimeUrl } = urls;

  if (!runtimeUrl) {
    throw new SeedUsageError("FLECS_RUNTIME_URL is required");
  }

  const admin = await connectAdmin(urls.adminUrl);
  let runtime: Pool | undefined;

  try {
    await requireAdminRole(admin, options.db);
    await lockTenant(admin, options.tenant, options.db);
    const facts = await readTenantSecurityFacts(
      admin,
      options.tenant,
      options.db,
    );

    if (facts.featureEnabled !== true) {
      throw new SeedRefusal(
        `feature ${securityFeatureFlag} is ${facts.featureEnabled === false ? "disabled" : "not set"} for this tenant; this tool never changes it. Enable it deliberately (the seed does so for a new tenant), then run again`,
      );
    }

    const acting = actingSuperuser(facts, options.actor);
    const opened = acting.actor
      ? await openApplyEngine(
          runtimeUrl,
          acting.actor,
          options.tenant,
          buildEngine,
          options.db,
        )
      : undefined;
    runtime = opened?.runtime;
    const { settled, findings, report } = buildTenantPlanReport(
      options,
      facts,
      acting,
      opened?.inspected,
    );

    if (options.mode === "plan") {
      if (options.report) {
        await createReport(options.report, report);
      }

      return { result: "planned", plan: settled, findings, report };
    }

    return await applyMigrationPlan(admin, options, {
      engine: opened?.engine,
      context: opened?.context,
      inspected: opened?.inspected,
      settled,
      findings,
      report,
      observe,
    });
  } finally {
    await Promise.all([runtime?.end(), admin.end()]);
  }
}

async function loadRollbackReport(
  options: Extract<MigrateOptions, { mode: "rollback" }>,
): Promise<MigrationReport> {
  let report: MigrationReport;

  try {
    report = parseReport(await readFile(options.report, "utf8"));
  } catch (error) {
    throw new SeedRefusal(
      `cannot roll back from ${options.report}: ${error instanceof Error ? error.message : "unreadable"}`,
    );
  }

  if (options.tenant && options.tenant !== report.tenant.toLowerCase()) {
    throw new SeedRefusal(
      `the report is for tenant ${report.tenant}, not ${options.tenant}`,
    );
  }

  if (report.mode !== "apply") {
    throw new SeedRefusal(
      "the report is a dry run: nothing was moved, so there is nothing to roll back",
    );
  }

  return report;
}

/**
 * Put the arrays of a report back. Only the actors the report says it moved are touched, only by `UPDATE`, and only
 * while the row is still exactly `{security.managed}`.
 */
export async function rollbackMigration(
  options: Extract<MigrateOptions, { mode: "rollback" }>,
  urls: MigrateUrls,
): Promise<RollbackSummary> {
  resolvePostgresSchema(options.db);
  const report = await loadRollbackReport(options);
  const tenant = report.tenant.toLowerCase();
  const admin = await connectAdmin(urls.adminUrl);

  try {
    await requireAdminRole(admin, options.db);
    await lockTenant(admin, tenant, options.db);
    const restored: string[] = [];
    const skipped: { actor: string; reason: string }[] = [];

    for (const entry of report.actors) {
      if (entry.status !== "flipped" && entry.status !== "flipping") {
        continue;
      }

      const outcome = await inTenant(
        admin,
        tenant,
        "write",
        async (tx) => {
          const written = await tx.query(
            `UPDATE flecs.memberships SET permissions = $3::text[]
           WHERE tenant_id = $1 AND actor_id = $2 AND permissions = ARRAY[$4]::text[]`,
            [tenant, entry.actor, entry.previous, managedAccessMarker],
          );
          const { rows } = await tx.query<{ permissions: string[] }>(
            "SELECT permissions FROM flecs.memberships WHERE tenant_id = $1 AND actor_id = $2",
            [tenant, entry.actor],
          );
          return { written: written.rowCount === 1, now: rows[0]?.permissions };
        },
        options.db,
      );

      if (outcome.written) {
        restored.push(entry.actor);
      } else if (outcome.now === undefined) {
        skipped.push({
          actor: entry.actor,
          reason: "has no membership row any more; it is not re-admitted",
        });
      } else if (
        outcome.now.length === entry.previous.length &&
        outcome.now.every((permission, at) => permission === entry.previous[at])
      ) {
        skipped.push({
          actor: entry.actor,
          reason: "already holds the previous array",
        });
      } else {
        skipped.push({
          actor: entry.actor,
          reason: `holds {${outcome.now.join(", ")}} now, not ${managedAccessMarker}; left as it is`,
        });
      }
    }

    return { tenant, restored, skipped };
  } finally {
    await admin.end();
  }
}

/**
 * Run the command line: parse, check the environment, plan, apply or roll back, print what happened.
 */
export async function runMigrateCli(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  out: MigrateOutput,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
  db?: PostgresSchemaConfig,
): Promise<number> {
  try {
    const parsed = parseMigrateArguments(argv);
    const mergedDb = db || parsed.db ? { ...db, ...parsed.db } : undefined;
    const options: MigrateOptions = mergedDb
      ? { ...parsed, db: mergedDb }
      : parsed;
    const urls = readMigrateUrls(env, options);

    if (options.mode === "rollback") {
      const summary = await rollbackMigration(options, urls);

      for (const actor of summary.restored) {
        out.log(`restored: ${actor}`);
      }

      for (const entry of summary.skipped) {
        out.log(`skipped: ${entry.actor} ${entry.reason}`);
      }

      out.log(
        `security:migrate-managed rolled back ${summary.restored.length} actor(s) (tenant ${summary.tenant})`,
      );
      return summary.skipped.some(
        ({ reason }) => reason !== "already holds the previous array",
      )
        ? 1
        : 0;
    }

    const summary = await migrateTenant(options, urls, undefined, buildEngine);
    describeMigrateSummary(summary, out);
    out.log(
      `security:migrate-managed ${summary.result}${options.mode === "plan" ? " (dry run: nothing was changed in the database)" : ""} (tenant ${options.tenant})`,
    );
    return summary.result === "incomplete" ||
      (summary.result === "planned" && summary.plan.blockers.length)
      ? 1
      : 0;
  } catch (error) {
    out.error(
      `security:migrate-managed ${error instanceof SeedUsageError ? "usage" : "refused"}: ${error instanceof Error ? error.message : "failed"}`,
    );
    return error instanceof SeedUsageError ? 2 : 1;
  }
}
