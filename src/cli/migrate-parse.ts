import { parseArgs } from "node:util";
import { actorIdSchema, tenantIdSchema } from "../contracts/context";
import type { PostgresSchemaConfig } from "../postgres/schema";
import type { OrderFinding, Plan } from "./migrate-plan";
import type { MigrationReport } from "./migrate-report";
import {
  endpointOf,
  parseDatabaseUrl,
  parseDbOptions,
  rejectRepeatedOptions,
  SeedUsageError,
} from "./seed-parse";

const usage = `usage: npm run security:migrate-managed -- --tenant <uuid> [--actor <superuser uuid>] [--report <file>] [--schema <name>] [--runtime-role <name>] [--guc-prefix <name>]
       npm run security:migrate-managed -- --tenant <uuid> --apply --report <new file> [--actor <superuser uuid>] [--schema <name>] [--runtime-role <name>] [--guc-prefix <name>]
       npm run security:migrate-managed -- --rollback <report file> [--tenant <uuid>] [--schema <name>] [--runtime-role <name>] [--guc-prefix <name>]
  environment: FLECS_ADMIN_URL (the admin database role) and FLECS_RUNTIME_URL (the restricted flecs_runtime role;
  not needed by --rollback)`;

/** What the operator asked for. A dry run is the default; only `--apply` and `--rollback` write to the database. */
export type MigrateOptions =
  | Readonly<{
      mode: "plan" | "apply";
      tenant: string;
      /** The Superuser the engine commands act as; the first one with a managed membership when absent. */
      actor?: string;
      /** Where to write the report: required to apply, optional for a plan. */
      report?: string;
      /** Optional PostgreSQL schema, role, and GUC overrides. */
      db?: PostgresSchemaConfig;
    }>
  | Readonly<{
      mode: "rollback";
      report: string;
      tenant?: string;
      /** Optional PostgreSQL schema, role, and GUC overrides. */
      db?: PostgresSchemaConfig;
    }>;

/** The database URLs the mode needs; both come from the environment, never from arguments. */
export type MigrateUrls = Readonly<{ adminUrl: string; runtimeUrl?: string }>;

/** What the run did, for the operator and for tests. */
export type MigrateSummary = Readonly<{
  result: "planned" | "complete" | "incomplete";
  plan: Plan;
  findings: readonly OrderFinding[];
  report: MigrationReport;
}>;

/** A step the apply is about to take, for progress output and for tests that interrupt a run. */
export type MigrateStep = Readonly<{
  step: "containers" | "roles" | "actor" | "flip";
  actor?: string;
}>;

/** Where the command line writes. */
export type MigrateOutput = Readonly<{
  log(line: string): void;
  error(line: string): void;
}>;

/**
 * Validate parsed arguments and construct the strongly typed migration options.
 */
function buildMigrateOptions(
  values: {
    apply?: boolean | undefined;
    report?: string | undefined;
    rollback?: string | undefined;
  },
  tenant: string | undefined,
  actor: string | undefined,
  db: PostgresSchemaConfig | undefined,
): MigrateOptions {
  if (values.rollback !== undefined) {
    if (
      !values.rollback.trim() ||
      values.apply ||
      values.report !== undefined ||
      actor !== undefined
    ) {
      throw new SeedUsageError(
        `--rollback takes only a report file (and optionally --tenant, to check it)\n${usage}`,
      );
    }

    return {
      mode: "rollback",
      report: values.rollback,
      ...(tenant !== undefined ? { tenant } : {}),
      ...(db ? { db } : {}),
    };
  }

  if (tenant === undefined) {
    throw new SeedUsageError(`--tenant is required\n${usage}`);
  }

  if (values.apply && !values.report) {
    throw new SeedUsageError(
      `--apply needs --report <new file>: the report holds each actor's previous permissions, which --rollback needs\n${usage}`,
    );
  }

  if (values.report !== undefined && !values.report.trim()) {
    throw new SeedUsageError(`--report needs a file name\n${usage}`);
  }

  return {
    mode: values.apply ? "apply" : "plan",
    tenant,
    ...(actor !== undefined ? { actor } : {}),
    ...(values.report ? { report: values.report } : {}),
    ...(db ? { db } : {}),
  };
}

/**
 * Parse the command line. Strict: an unknown option is a usage error, `--apply` needs a report path to keep the previous
 * arrays in, and `--rollback` stands alone.
 */
export function parseMigrateArguments(argv: readonly string[]): MigrateOptions {
  let parsed;

  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: false,
      tokens: true,
      options: {
        tenant: { type: "string" },
        actor: { type: "string" },
        report: { type: "string" },
        rollback: { type: "string" },
        apply: { type: "boolean" },
        schema: { type: "string" },
        "runtime-role": { type: "string" },
        "guc-prefix": { type: "string" },
      },
    });
  } catch (error) {
    throw new SeedUsageError(
      `${error instanceof Error ? error.message : "invalid arguments"}\n${usage}`,
    );
  }

  rejectRepeatedOptions(parsed.tokens, usage);
  const { values } = parsed;
  const tenant =
    values.tenant === undefined
      ? undefined
      : tenantIdSchema.safeParse(values.tenant);
  const actor =
    values.actor === undefined
      ? undefined
      : actorIdSchema.safeParse(values.actor);

  if (tenant && !tenant.success) {
    throw new SeedUsageError(`--tenant must be a UUID\n${usage}`);
  }

  if (actor && !actor.success) {
    throw new SeedUsageError(`--actor must be a UUID\n${usage}`);
  }

  const db = parseDbOptions(values, usage);
  return buildMigrateOptions(
    values,
    tenant?.success ? tenant.data.toLowerCase() : undefined,
    actor?.success ? actor.data.toLowerCase() : undefined,
    db,
  );
}

/**
 * Read the database URLs from the environment, before anything is connected to.
 */
export function readMigrateUrls(
  env: NodeJS.ProcessEnv,
  options: MigrateOptions,
): MigrateUrls {
  const adminUrl = env.FLECS_ADMIN_URL;
  const runtimeUrl = env.FLECS_RUNTIME_URL;

  if (!adminUrl) {
    throw new SeedUsageError(
      "FLECS_ADMIN_URL is required: the migration runs with the admin database credential and never with the runtime one",
    );
  }

  if (options.mode === "rollback") {
    parseDatabaseUrl(adminUrl, "FLECS_ADMIN_URL must be a database URL");
    return { adminUrl };
  }

  if (!runtimeUrl) {
    throw new SeedUsageError("FLECS_RUNTIME_URL is required");
  }

  const invalid = "FLECS_ADMIN_URL and FLECS_RUNTIME_URL must be database URLs";
  const admin = parseDatabaseUrl(adminUrl, invalid);
  const runtime = parseDatabaseUrl(runtimeUrl, invalid);

  if (endpointOf(admin) === endpointOf(runtime)) {
    throw new SeedUsageError(
      "FLECS_ADMIN_URL names the same role and database as FLECS_RUNTIME_URL: the admin credential is required",
    );
  }

  return { adminUrl, runtimeUrl };
}

const list = (permissions: readonly string[]) =>
  permissions.length ? `{${permissions.join(", ")}}` : "{}";

export function describeMigrateSummary(
  summary: MigrateSummary,
  out: MigrateOutput,
): void {
  const { containers } = summary.report;

  if (containers) {
    out.log(
      containers.status === "repaired"
        ? `containers: repaired${containers.needed.length ? ` (${containers.needed.join(", ")})` : " (already protected, nothing written)"}`
        : containers.status === "failed"
          ? `containers: repair failed (${containers.note ?? "refused"})`
          : containers.needed.length
            ? `containers: would repair ${containers.needed.length} of 4 (${containers.needed.join(", ")}) before any role is made`
            : "containers: protected, nothing to repair",
    );
  }

  const names = new Map(summary.plan.roles.map((role) => [role.key, role]));

  for (const role of summary.plan.roles) {
    const members = summary.plan.actors.filter(
      (entry) => entry.roleKey === role.key,
    ).length;
    out.log(
      `role: ${role.name} grants ${list(role.permissions)} to ${members} actor(s)`,
    );
  }

  for (const entry of summary.plan.actors) {
    const role = entry.roleKey ? names.get(entry.roleKey) : undefined;
    const row = summary.report.actors.find(
      ({ actor }) => actor === entry.actor,
    );
    out.log(
      `actor: ${entry.actor} ${list(entry.previous)} -> ${role ? `role ${role.name}` : "no role"}, ${entry.subject === "create" ? "new Subject" : "existing Subject"}, ${row?.status ?? "planned"}${row?.note ? ` (${row.note})` : ""}`,
    );
  }

  out.log(`already managed: ${summary.plan.alreadyManaged.length} actor(s)`);

  for (const note of summary.plan.notes) {
    out.log(`note: ${note}`);
  }

  for (const finding of summary.findings) {
    out.log(`warning: cohort ${finding.cohortId}: ${finding.reason}`);
  }

  for (const blocker of summary.plan.blockers) {
    out.log(
      `blocked: ${blocker.actor ? `${blocker.actor} ` : ""}${blocker.reason}`,
    );
  }
}
