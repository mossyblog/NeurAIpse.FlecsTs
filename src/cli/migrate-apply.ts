import { randomBytes, randomUUID } from "node:crypto";
import type { Client, Pool } from "pg";
import {
  managedAccessMarker,
  type VerifiedTenantContext,
} from "../contracts/context";
import type { SecurityRules } from "../contracts/security";
import { AccessError, type EcsEngine } from "../index";
import type { PostgresSchemaConfig } from "../postgres/schema";
import {
  containersNeedingRepair,
  loadCohorts,
  type SecurityDefinitions,
  type SecurityFeature,
} from "../security-entry";
import type { MigrateStep } from "./migrate-parse";
import {
  findOrderDependentCohorts,
  permissionSet,
  type MemberRow,
  type OrderFinding,
  type Plan,
  type SubjectFacts,
} from "./migrate-plan";
import { updateReport, type MigrationReport } from "./migrate-report";
import { defaultSecurityEngine, type SecurityEngineBuilder } from "./seed";
import { inTenant } from "./seed-db";
import { securityFeatureFlag, SeedRefusal } from "./seed-parse";

export type MigrateObserver = (step: MigrateStep) => void | Promise<void>;

export type TenantSecurityFacts = Readonly<{
  superusers: readonly string[];
  featureEnabled: boolean | undefined;
  members: readonly MemberRow[];
}>;

export async function readTenantSecurityFacts(
  admin: Client,
  tenant: string,
  db?: PostgresSchemaConfig,
): Promise<TenantSecurityFacts> {
  return inTenant(
    admin,
    tenant,
    "read",
    async (tx) => {
      const holders = await tx.query<{ actor: string }>(
        "SELECT holder.actor_id::text AS actor FROM flecs.security_superuser_actors() AS holder(actor_id) ORDER BY 1",
      );
      const members = await tx.query<{ actor: string; permissions: string[] }>(
        "SELECT actor_id::text AS actor, permissions FROM flecs.memberships WHERE tenant_id = $1 ORDER BY actor_id",
        [tenant],
      );
      const flag = await tx.query<{ enabled: boolean }>(
        "SELECT enabled FROM flecs.features WHERE tenant_id = $1 AND name = $2",
        [tenant, securityFeatureFlag],
      );
      return {
        superusers: holders.rows.map((row) => row.actor.toLowerCase()),
        featureEnabled: flag.rows[0]?.enabled,
        members: members.rows.map((row) => ({
          actor: row.actor.toLowerCase(),
          permissions: row.permissions,
        })),
      };
    },
    db,
  );
}

export type MigrateEngine = Readonly<{
  engine: EcsEngine;
  security: SecurityFeature;
  definitions: SecurityDefinitions;
  authenticate(tenant: string): Promise<VerifiedTenantContext>;
}>;

export function buildMigrateEngine(
  pool: Pool,
  actor: string,
  buildEngine: SecurityEngineBuilder = defaultSecurityEngine,
  db?: PostgresSchemaConfig,
): MigrateEngine {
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

  return {
    engine,
    security,
    definitions: engine.definitions<SecurityDefinitions>("security"),
    authenticate: (tenant: string) => engine.authenticate(secret, tenant),
  };
}

async function loadSubjects(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
): Promise<Map<string, SubjectFacts>> {
  const subjects = new Map<string, SubjectFacts>();
  let cursor: string | undefined;

  do {
    const page = await engine.security.subjects.tryQuery(context, {
      limit: 100,
      ...(cursor ? { cursor } : {}),
    });

    for (const item of page.subjects) {
      subjects.set(item.actor.toLowerCase(), {
        state: item.state,
        version: item.version,
        roleIds: item.roleIds,
      });
    }

    cursor = page.nextCursor;
  } while (cursor);

  return subjects;
}

export async function inspectMigrationTenant(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
): Promise<
  Readonly<{
    declared: ReadonlySet<string>;
    subjects: ReadonlyMap<string, SubjectFacts>;
    findings: readonly OrderFinding[];
    containers: readonly string[];
  }>
> {
  const catalogue = await engine.security.catalogue.tryQuery(context);
  const cohorts = await engine.engine
    .workspace(context)
    .read(
      { permission: "security.preview", feature: securityFeatureFlag },
      async (
        session,
      ): Promise<ReadonlyMap<string, SecurityRules | undefined>> =>
        (await loadCohorts(session, engine.definitions)).policies,
    );
  const containers = await engine.engine
    .workspace(context)
    .read(
      { permission: "security.preview", feature: securityFeatureFlag },
      async (session): Promise<readonly string[]> =>
        containersNeedingRepair(session, engine.definitions),
    );
  return {
    declared: new Set(catalogue.permissions.map((entry) => entry.action)),
    subjects: await loadSubjects(engine, context),
    findings: findOrderDependentCohorts(cohorts),
    containers,
  };
}

export function actingSuperuser(
  facts: TenantSecurityFacts,
  asked: string | undefined,
): Readonly<{ actor?: string; problem?: string }> {
  const managed = new Set(
    facts.members
      .filter((member) => member.permissions.includes(managedAccessMarker))
      .map((member) => member.actor),
  );

  if (asked !== undefined) {
    return facts.superusers.includes(asked) && managed.has(asked)
      ? { actor: asked }
      : {
          problem: `--actor ${asked} is not an active Superuser with a ${managedAccessMarker} membership`,
        };
  }

  const found = facts.superusers.find((actor) => managed.has(actor));
  return found
    ? { actor: found }
    : facts.superusers.length
      ? {
          problem: `no Superuser of the tenant has a ${managedAccessMarker} membership, so none can act through the engine`,
        }
      : {};
}

async function repairContainers(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
  path: string,
  report: MigrationReport,
): Promise<void> {
  const containers = report.containers ?? { needed: [], status: "planned" };
  report.containers = containers;

  try {
    await engine.security.maintenance.tryRepair(context, {}, randomUUID());
  } catch (error) {
    containers.status = "failed";
    containers.note =
      error instanceof AccessError
        ? `the engine refused (${error.code})`
        : error instanceof Error
          ? error.message
          : "failed";
    report.state = "incomplete";
    await updateReport(path, report);
    throw new SeedRefusal(
      `the container repair failed (${containers.note}); nothing else was written. Run the repair as a Superuser (POST /api/security/maintenance/containers) and apply again with a new report file`,
    );
  }

  containers.status = "repaired";

  try {
    await updateReport(path, report);
  } catch (error) {
    throw new SeedRefusal(
      `the container repair completed, but the report could not be updated: ${error instanceof Error ? error.message : "write failed"}`,
    );
  }
}

async function ensureRoles(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
  plan: Plan,
  report: MigrationReport,
): Promise<Map<string, string>> {
  const ids = new Map<string, string>();

  for (const role of plan.roles) {
    const created = await engine.security.roles.tryRegister(
      context,
      { name: role.name },
      `migrate-managed-role-${role.digest}`,
    );
    await engine.security.roles.trySave(
      context,
      { roleId: created.id, version: 0, actions: [...role.permissions] },
      `migrate-managed-grants-${role.digest}`,
    );
    ids.set(role.key, created.id);
    const entry = report.roles.find(({ digest }) => digest === role.digest);

    if (entry) {
      entry.roleId = created.id;
    }
  }

  return ids;
}

async function provisionActor(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
  actor: string,
  roleId: string | undefined,
  existing: SubjectFacts | undefined,
): Promise<void> {
  let subject = existing;

  if (!subject) {
    try {
      await engine.security.subjects.trySave(
        context,
        {
          actor,
          name: `Migrated ${actor}`,
          ...(roleId ? { roleIds: [roleId] } : {}),
        },
        randomUUID(),
      );
      return;
    } catch (error) {
      if (!(error instanceof AccessError) || error.code !== "subject_exists") {
        throw error;
      }

      subject = (await loadSubjects(engine, context)).get(actor);
    }
  }

  if (roleId && subject && !subject.roleIds.includes(roleId)) {
    await engine.security.assignments.trySave(
      context,
      actor,
      roleId,
      { version: subject.version, enabled: true },
      randomUUID(),
    );
  }
}

async function disagreement(
  engine: MigrateEngine,
  context: VerifiedTenantContext,
  actor: string,
  previous: readonly string[],
): Promise<string | undefined> {
  const decision = await engine.security.subjects.tryExplain(context, actor);
  const resolved = permissionSet([...decision.permissions.keys()]);
  const wanted = permissionSet(previous);

  if (decision.state !== "active") {
    return `the Subject is ${decision.state}, so managed access would deny its permissions`;
  }

  const extra = resolved.filter((action) => !wanted.includes(action));
  const missing = wanted.filter((action) => !resolved.includes(action));
  return extra.length || missing.length
    ? `managed access would resolve differently (gains: ${extra.join(", ") || "none"}; loses: ${missing.join(", ") || "none"}); not flipped`
    : undefined;
}

async function flipMembership(
  admin: Client,
  tenant: string,
  actor: string,
  previous: readonly string[],
  db?: PostgresSchemaConfig,
): Promise<boolean> {
  const swapped = await inTenant(
    admin,
    tenant,
    "write",
    (tx) =>
      tx.query(
        `UPDATE flecs.memberships SET permissions = ARRAY[$3]::text[]
       WHERE tenant_id = $1 AND actor_id = $2 AND permissions = $4::text[]`,
        [tenant, actor, managedAccessMarker, [...previous]],
      ),
    db,
  );
  return swapped.rowCount === 1;
}

export type MigrateRun = Readonly<{
  admin: Client;
  engine: MigrateEngine;
  context: VerifiedTenantContext;
  tenant: string;
  path: string;
  report: MigrationReport;
  subjects: ReadonlyMap<string, SubjectFacts>;
  observe: MigrateObserver | undefined;
  db?: PostgresSchemaConfig;
}>;

/** Move every planned actor, one at a time; each result is written to the report before the next step. */
export async function migrateActors(
  run: MigrateRun,
  plan: Plan,
): Promise<void> {
  const { admin, engine, context, tenant, path, report, subjects, observe } =
    run;
  await observe?.({ step: "containers" });
  await repairContainers(engine, context, path, report);
  const roleIds = await ensureRoles(engine, context, plan, report);
  await updateReport(path, report);
  await observe?.({ step: "roles" });

  for (const entry of plan.actors) {
    const row = report.actors.find(({ actor }) => actor === entry.actor);

    if (!row) {
      continue;
    }

    const fail = async (note: string) => {
      row.status = "failed";
      row.note = note;
      await updateReport(path, report);
    };

    try {
      await observe?.({ step: "actor", actor: entry.actor });
      await provisionActor(
        engine,
        context,
        entry.actor,
        entry.roleKey ? roleIds.get(entry.roleKey) : undefined,
        subjects.get(entry.actor),
      );
      const reason = await disagreement(
        engine,
        context,
        entry.actor,
        entry.previous,
      );

      if (reason) {
        await fail(reason);
        continue;
      }
    } catch (error) {
      await fail(
        error instanceof AccessError
          ? `the engine refused (${error.code}); not flipped`
          : `${error instanceof Error ? error.message : "failed"}; not flipped`,
      );
      continue;
    }

    row.status = "flipping";
    await updateReport(path, report);
    await observe?.({ step: "flip", actor: entry.actor });

    if (
      await flipMembership(admin, tenant, entry.actor, entry.previous, run.db)
    ) {
      row.status = "flipped";
      await updateReport(path, report);
    } else {
      await fail(
        "the membership changed while the tool ran; it was not flipped",
      );
    }
  }
}
