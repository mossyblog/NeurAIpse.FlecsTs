import { randomUUID } from "node:crypto";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Pool } from "pg";
import { runMigrateCli } from "../src/cli/migrate";
import { buildSeedEngine, seedSecurity } from "../src/cli/seed";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type { SecurityRules } from "../src/contracts/security";
import type { SecurityFeature } from "../src/security";
import { PostgresAdapter } from "../src/postgres/adapter";
import { Registry } from "../src/ecs/registry";
import { createEcs } from "../src/ecs/runtime";
import { registerSecurityDefinitions } from "../src/security/data";

/** Everything the integration tests of the legacy tenant tool share: pools, a tenant with a Superuser, and observations. */
const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

export const admin = new Pool({ connectionString: adminUrl, max: 4 });
export const runtime = new Pool({ connectionString: runtimeUrl, max: 4 });
export const urls = { adminUrl, runtimeUrl };
export const env = {
  JARVIS_ADMIN_URL: adminUrl,
  JARVIS_RUNTIME_URL: runtimeUrl,
};
export const managed = ["security.managed"];

export async function closePools(): Promise<void> {
  await runtime.end();
  await admin.end();
}

const scratch = mkdtemp(join(tmpdir(), "migrate-managed-"));

/** A report path that does not exist yet. */
export async function reportPath(): Promise<string> {
  return join(await scratch, `${randomUUID()}.json`);
}

export async function readJson(path: string) {
  return JSON.parse(await readFile(path, "utf8")) as {
    state: string;
    mode: string;
    roles: { roleId?: string }[];
    actors: {
      actor: string;
      previous: string[];
      status: string;
      note?: string;
    }[];
    findings: { cohortId: string }[];
    containers?: { needed: string[]; status: string; note?: string };
  };
}

export const exists = (path: string) =>
  readFile(path).then(
    () => true,
    () => false,
  );

/** What a command line printed and returned. */
export type Run = Readonly<{ code: number; out: string[]; err: string[] }>;

export async function migrate(
  args: readonly string[],
  overrides: NodeJS.ProcessEnv = {},
): Promise<Run> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runMigrateCli(
    args,
    { ...env, ...overrides },
    { log: (line) => out.push(line), error: (line) => err.push(line) },
  );
  return { code, out, err };
}

export type Tenant = Readonly<{
  tenant: string;
  superuser: string;
  /** The legacy members by name. */
  actors: Readonly<Record<string, string>>;
}>;

/**
 * A new tenant. With `seeded` (the default) it has a Superuser made by the real seed; each legacy member gets a
 * membership row with exactly the array given, in the order given.
 */
export async function legacyTenant(
  members: Readonly<Record<string, readonly string[]>>,
  options: Readonly<{ seeded?: boolean }> = {},
): Promise<Tenant> {
  const tenant = randomUUID();
  const superuser = randomUUID();

  if (options.seeded === false) {
    await admin.query(
      "INSERT INTO jarvis.features (tenant_id, name, enabled) VALUES ($1,'security.enabled',true)",
      [tenant],
    );
  } else {
    await seedSecurity(
      { tenant, actor: superuser, name: "Owner", recover: false },
      urls,
    );
  }

  const actors: Record<string, string> = {};

  for (const [name, permissions] of Object.entries(members)) {
    actors[name] = randomUUID();
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
      [tenant, actors[name], [...permissions]],
    );
  }

  return { tenant, superuser, actors };
}

/** Legacy members with fixed ids, so their order (the plan sorts by id) is known. */
export async function orderedTenant(
  arrays: readonly (readonly string[])[],
): Promise<Tenant & { ids: readonly string[] }> {
  const world = await legacyTenant({});
  const ids = arrays.map(
    (_, at) =>
      `${String(at + 1).repeat(8)}-aaaa-4aaa-8aaa-${randomUUID().slice(-12)}`,
  );

  for (const [at, id] of ids.entries()) {
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
      [world.tenant, id, [...(arrays[at] ?? [])]],
    );
  }

  return { ...world, ids };
}

/** The permissions of an actor's membership row, or undefined. */
export async function membership(tenant: string, actor: string) {
  const { rows } = await admin.query<{ permissions: string[] }>(
    "SELECT permissions FROM jarvis.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, actor],
  );
  return rows[0]?.permissions;
}

/** Every row the tool could write for a tenant, so "no writes" is a comparison and not a promise. */
export async function snapshot(tenant: string): Promise<string> {
  const tables = [
    "memberships",
    "features",
    "entities",
    "tags",
    "components",
    "edges",
    "pair_values",
    "receipts",
    "entity_history",
  ];
  const counts: Record<string, string> = {};

  for (const table of tables) {
    const { rows } = await admin.query<{ rows: string }>(
      `SELECT coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '') AS rows FROM jarvis.${table} t WHERE tenant_id=$1`,
      [tenant],
    );
    counts[table] = rows[0]?.rows ?? "";
  }

  return JSON.stringify(counts);
}

/** The engine as the tenant's Superuser: the public administration, and what it resolves for an actor. */
export async function asSuperuser(
  world: Pick<Tenant, "tenant" | "superuser">,
): Promise<
  Readonly<{
    security: SecurityFeature;
    context: VerifiedTenantContext;
    resolved(actor: string): Promise<string[]>;
  }>
> {
  const engine = buildSeedEngine(runtime, world.superuser);
  const context = await engine.authenticate(world.tenant);
  return {
    security: engine.security,
    context,
    async resolved(actor: string): Promise<string[]> {
      const decision = await engine.security.subjects.tryExplain(
        context,
        actor,
      );
      return [...decision.permissions.keys()].sort();
    },
  };
}

/** A cohort with these rules, made through an unguarded transaction (the production commands have no create). */
export async function addCohort(
  world: Pick<Tenant, "tenant" | "superuser">,
  rules: SecurityRules,
): Promise<string> {
  const adapter = new PostgresAdapter(runtime, async (credential) =>
    credential === "fixture" ? world.superuser : null,
  );
  const registry = new Registry();
  const definitions = registerSecurityDefinitions(registry);
  const ecs = createEcs({ registry, storage: adapter, guards: [] });
  const context = await adapter.authenticate("fixture", world.tenant);
  return ecs.transaction(context, async (tx) => {
    const cohort = await tx.entity();
    await cohort.add(definitions.cohort);
    await cohort.set(definitions.policy, rules);
    return cohort.id;
  });
}

/** The stored components of one entity, as text: equal before and after means the tool did not touch it. */
export async function componentsOf(tenant: string, entity: string) {
  const { rows } = await admin.query<{ name: string; value: string }>(
    "SELECT name, value::text AS value FROM jarvis.components WHERE tenant_id=$1 AND entity_id=$2 ORDER BY name",
    [tenant, entity],
  );
  return JSON.stringify(rows);
}
