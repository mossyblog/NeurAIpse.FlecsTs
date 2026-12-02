import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";
import { z } from "zod";
import {
  AccessError,
  createEcsEngine,
  defineSlice,
  InvariantError,
} from "../src";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { migrateTenant, rollbackMigration, seedSecurity } from "../src/cli";
import {
  openRuntimePool,
  postgresAdapter,
  type PostgresSchemaConfig,
} from "../src/postgres";
import { membershipAdmin } from "../src/postgres/membership-admin";
import {
  securitySlice,
  securityVocabulary,
  type SecurityFeature,
} from "../src/security-entry";
import { renderMigrationSql } from "../src/migrations";
import { applyMigration, readMigration } from "./migration-sql";

const adminUrl = process.env.FLECS_ADMIN_URL;
const runtimeUrl = process.env.FLECS_RUNTIME_URL;

if (!adminUrl || !runtimeUrl) {
  throw new Error(
    "FLECS_ADMIN_URL and FLECS_RUNTIME_URL are required; integration tests never skip",
  );
}

const db: PostgresSchemaConfig = {
  schema: "acme",
  runtimeRole: "acme_runtime",
  provisionerRole: "acme_provisioner",
  gucPrefix: "acme",
  refusalSqlStates: ["AC001", "AC002", "AC003"],
};

function withCredentials(
  connectionString: string,
  databaseName: string,
  credentials?: Readonly<{ username: string; password: string }>,
): string {
  const parsed = new URL(connectionString);
  parsed.pathname = `/${databaseName}`;

  if (credentials) {
    parsed.username = credentials.username;
    parsed.password = credentials.password;
  }

  return parsed.toString();
}

type AcmeEnv = Readonly<{
  admin: Pool;
  runtime: Pool;
  acmeAdminUrl: string;
  acmeRuntimeUrl: string;
  scratchDir: string;
}>;

let envPromise: Promise<AcmeEnv> | undefined;
let cleanup: (() => Promise<void>) | undefined;

before(async () => {
  await acmeEnvironment();
});

after(async () => {
  await cleanup?.();
});

function acmeEnvironment(): Promise<AcmeEnv> {
  envPromise ??= (async () => {
    const adminRoot = new Pool({ connectionString: adminUrl });
    const dbName = `flecs_acme_${randomBytes(6).toString("hex")}`;
    const runtimePassword = randomBytes(16).toString("hex");
    const scratchDir = await mkdtemp(join(tmpdir(), "flecs-acme-"));

    await adminRoot.query(
      `DO $$
       BEGIN
         IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'acme_runtime') THEN
           CREATE ROLE acme_runtime LOGIN PASSWORD '${runtimePassword}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
         ELSE
           ALTER ROLE acme_runtime WITH LOGIN PASSWORD '${runtimePassword}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
         END IF;
       END
       $$`,
    );
    await adminRoot.query(`CREATE DATABASE "${dbName}"`);

    const acmeAdminUrl = withCredentials(adminUrl ?? "", dbName);
    const acmeRuntimeUrl = withCredentials(adminUrl ?? "", dbName, {
      username: "acme_runtime",
      password: runtimePassword,
    });
    const admin = new Pool({ connectionString: acmeAdminUrl, max: 4 });
    const pools: { runtime?: Pool } = {};

    cleanup = async () => {
      pools.runtime?.on("error", () => undefined);
      admin.on("error", () => undefined);
      await pools.runtime?.end();
      await admin.end();

      for (let attempt = 0; attempt < 40; attempt++) {
        const { rowCount } = await adminRoot.query(
          "SELECT 1 FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
          [dbName],
        );

        if ((rowCount ?? 0) === 0) {
          break;
        }

        await delay(25);
      }

      await adminRoot.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
      await adminRoot.query("DROP ROLE IF EXISTS acme_runtime");
      await adminRoot.query("DROP ROLE IF EXISTS acme_provisioner");
      await adminRoot.end();
      await rm(scratchDir, { recursive: true, force: true });
    };

    const client = await admin.connect();

    try {
      const rendered = renderMigrationSql(
        readMigration("001_flecs_core.sql"),
        db,
      );
      await applyMigration(client, "001_flecs_core.sql", rendered);
    } finally {
      client.release();
    }

    const runtime = await openRuntimePool(acmeRuntimeUrl, { db, max: 4 });
    pools.runtime = runtime;
    return { admin, runtime, acmeAdminUrl, acmeRuntimeUrl, scratchDir };
  })();

  return envPromise;
}

const docsSlice = defineSlice({
  name: "docs",
  permissions: [
    { action: "docs.read", label: "Read documents", feature: "docs.enabled" },
    { action: "docs.write", label: "Write documents", feature: "docs.enabled" },
  ],
  extensions: ["gucProbe"],
  definitions: (reg) => ({
    Doc: reg.tag("Doc"),
    Title: reg.component("Title", z.string(), {
      description: "Document title",
      secondUse: "Catalog heading",
    }),
  }),
  guards: (defs) => [
    (ctx) => {
      if (
        ctx.mutation.type === "create" ||
        ctx.mutation.type === "destruct" ||
        ctx.mutation.type === "addTag" ||
        (ctx.mutation.type === "setComponent" &&
          ctx.mutation.component === defs.Title)
      ) {
        return ctx.read.hasOperationAccess("docs.write", "docs.enabled");
      }

      return false;
    },
  ],
  setup(ctx) {
    type GucProbe = Readonly<{
      settings(): Promise<{
        acmeTenant: string | null;
        acmeActor: string | null;
        defaultTenant: string | null;
      }>;
    }>;

    return Object.freeze({
      trySave: (
        context: VerifiedTenantContext,
        title: string,
        key: string,
        entityId?: string,
      ) =>
        ctx.command(
          context,
          {
            command: "docs.save",
            permission: "docs.write",
            feature: "docs.enabled",
            key,
            input: { title, entityId: entityId ?? null },
            checkInput: async () => true,
            checkResult: async () => true,
          },
          async (session) => {
            const entity = entityId
              ? await session.load(entityId)
              : session.create({ name: title }).add(ctx.definitions.Doc);
            entity.set(ctx.definitions.Title, title);
            return entity.id;
          },
        ),
      tryReadDoc: (context: VerifiedTenantContext, entityId: string) =>
        ctx.read(
          context,
          { permission: "docs.read", feature: "docs.enabled" },
          async (session) => {
            const probe = ctx.extension<GucProbe>(session, "gucProbe");
            assert.ok(probe);
            const settings = await probe.settings();
            const entity = await session.load(entityId);
            const listed: string[] = [];
            await session.query([ctx.definitions.Doc]).each((row) => {
              listed.push(row.entity.id);
            });
            const history = await entity.history();
            return {
              title: entity.get(ctx.definitions.Title),
              listed,
              historySequences: history.map((entry) => entry.sequence),
              settings,
            };
          },
        ),
    });
  },
});

/**
 * @intent renderMigrationSql provisions an isolated acme schema, acme_runtime role,
 * acme_provisioner role, and custom SQLSTATEs without creating a flecs schema, and
 * openRuntimePool enforces the custom runtime role when db is supplied.
 * @guards Custom PostgreSQL schema and role binding in migrations and openRuntimePool.
 */
void test("renderMigrationSql and openRuntimePool isolate custom schema and roles", async () => {
  const { admin, acmeAdminUrl, acmeRuntimeUrl } = await acmeEnvironment();
  const { rows: schemas } = await admin.query<{
    acme_oid: string | null;
    flecs_oid: string | null;
  }>(
    "SELECT to_regnamespace('acme')::text AS acme_oid, to_regnamespace('flecs')::text AS flecs_oid",
  );
  assert.ok(schemas[0]?.acme_oid, "acme schema must exist");
  assert.equal(schemas[0]?.flecs_oid, null, "flecs schema must not exist");

  const { rows: procs } = await admin.query<{
    proname: string;
    owner: string;
    src: string;
  }>(
    `SELECT p.proname, p.proowner::regrole::text AS owner, p.prosrc AS src
     FROM pg_proc p
     JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'acme' AND p.proname IN ('security_membership_add', 'security_membership_remove')
     ORDER BY p.proname`,
  );
  assert.equal(procs.length, 2);
  assert.ok(procs.every((row) => row.owner === "acme_provisioner"));
  assert.match(procs[0]?.src ?? "", /AC001/);
  assert.match(procs[1]?.src ?? "", /AC003/);

  await assert.rejects(
    openRuntimePool(acmeRuntimeUrl),
    (error: unknown) =>
      error instanceof InvariantError &&
      /restricted runtime database role/.test(error.message),
  );
  await assert.rejects(
    openRuntimePool(acmeAdminUrl, { db }),
    (error: unknown) =>
      error instanceof InvariantError &&
      /restricted runtime database role/.test(error.message),
  );
  const customPool = await openRuntimePool(acmeRuntimeUrl, { db, max: 2 });

  try {
    const { rows } = await customPool.query<{ role: string }>(
      "SELECT current_user::text AS role",
    );
    assert.equal(rows[0]?.role, "acme_runtime");
  } finally {
    await customPool.end();
  }
});

/**
 * @intent postgresAdapter bound to db runs writes, reads, queries, idempotency
 * receipts, and history against acme.* tables while setting acme.tenant_id and
 * acme.actor_id GUCs without touching flecs GUCs.
 * @guards Custom schema query rewriting and GUC isolation in PostgresAdapter.
 */
void test("postgresAdapter reads, writes, queries, replays receipts and records history in custom schema", async () => {
  const { admin, runtime } = await acmeEnvironment();
  const tenant = randomUUID();
  const actor = randomUUID();

  await admin.query(
    "INSERT INTO acme.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,ARRAY['docs.write','docs.read'])",
    [tenant, actor],
  );
  await admin.query(
    "INSERT INTO acme.features (tenant_id, name, enabled) VALUES ($1,'docs.enabled',true)",
    [tenant],
  );

  const storage = postgresAdapter({
    pool: runtime,
    verifyIdentity: async (cred) => (cred === "acme-member" ? actor : null),
    db,
    extensions: {
      gucProbe: (scope) => ({
        settings: async () => {
          const { rows } = await scope.client.query<{
            acme_tenant: string | null;
            acme_actor: string | null;
            default_tenant: string | null;
          }>(
            `SELECT nullif(current_setting('acme.tenant_id', true), '') AS acme_tenant,
                    nullif(current_setting('acme.actor_id', true), '') AS acme_actor,
                    nullif(current_setting('flecs.tenant_id', true), '') AS default_tenant`,
          );
          return {
            acmeTenant: rows[0]?.acme_tenant ?? null,
            acmeActor: rows[0]?.acme_actor ?? null,
            defaultTenant: rows[0]?.default_tenant ?? null,
          };
        },
      }),
    },
  });
  const engine = createEcsEngine({
    storage,
    modules: [docsSlice],
    extensionAccess: { gucProbe: ["docs"] },
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 2 },
  }).seal();
  const docs = engine.slice<{
    trySave(
      context: VerifiedTenantContext,
      title: string,
      key: string,
      entityId?: string,
    ): Promise<string>;
    tryReadDoc(
      context: VerifiedTenantContext,
      entityId: string,
    ): Promise<{
      title: string | undefined;
      listed: string[];
      historySequences: number[];
      settings: {
        acmeTenant: string | null;
        acmeActor: string | null;
        defaultTenant: string | null;
      };
    }>;
  }>("docs");
  assert.ok(docs);

  const context = await engine.authenticate("acme-member", tenant);
  const createKey = randomUUID();
  const docId = await docs.trySave(context, "First Title", createKey);
  const replayedId = await docs.trySave(context, "First Title", createKey);
  assert.equal(replayedId, docId);
  await assert.rejects(
    docs.trySave(context, "Should Not Overwrite", createKey),
    (error: unknown) =>
      error instanceof AccessError && error.code === "idempotency_conflict",
  );

  await docs.trySave(context, "Second Title", randomUUID(), docId);

  const readBack = await docs.tryReadDoc(context, docId);
  assert.equal(readBack.title, "Second Title");
  assert.deepEqual(readBack.listed, [docId]);
  assert.deepEqual(readBack.historySequences, [2, 1]);
  assert.deepEqual(readBack.settings, {
    acmeTenant: tenant,
    acmeActor: actor,
    defaultTenant: null,
  });

  const { rows: receiptRows } = await admin.query<{ count: string }>(
    "SELECT count(*)::text AS count FROM acme.receipts WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, actor],
  );
  assert.equal(receiptRows[0]?.count, "2");
});

/**
 * @intent seedSecurity, securitySlice membership provisioning (with custom refusal
 * SQLSTATEs), and migrateTenant/rollbackMigration execute end-to-end against the
 * acme schema and acme_runtime / acme_provisioner roles.
 * @guards Full CLI and securitySlice custom schema binding on real PostgreSQL.
 */
void test("securitySlice, seedSecurity and migrateTenant work end-to-end on custom schema", async () => {
  const { admin, runtime, acmeAdminUrl, acmeRuntimeUrl, scratchDir } =
    await acmeEnvironment();
  const urls = { adminUrl: acmeAdminUrl, runtimeUrl: acmeRuntimeUrl };

  // 1. Seed a Superuser into the custom schema and exercise securitySlice provisioning.
  const seededTenant = randomUUID();
  const owner = randomUUID();
  const seededReport = await seedSecurity(
    {
      tenant: seededTenant,
      actor: owner,
      name: "Acme Owner",
      recover: false,
      db,
    },
    urls,
  );
  assert.equal(seededReport.result, "seeded");

  const engine = createEcsEngine({
    storage: postgresAdapter({
      pool: runtime,
      verifyIdentity: async (cred) => (cred === "owner" ? owner : null),
      db,
    }),
    vocabulary: securityVocabulary,
    modules: [securitySlice],
  }).seal();
  const security = engine.slice<SecurityFeature>("security");
  assert.ok(security);

  const ownerCtx = await engine.authenticate("owner", seededTenant);
  const newcomer = randomUUID();
  await security.subjects.trySave(
    ownerCtx,
    { actor: newcomer, name: "Acme Member" },
    randomUUID(),
  );

  const { rows: memberRows } = await admin.query<{ permissions: string[] }>(
    "SELECT permissions FROM acme.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [seededTenant, newcomer],
  );
  assert.deepEqual(memberRows, [{ permissions: ["security.managed"] }]);

  // Self-removal raises AC002 and non-Superuser provisioning raises AC001 in SQL,
  // and membershipAdmin maps both custom SQLSTATEs to AccessError("forbidden").
  const runtimeClient = await runtime.connect();

  try {
    await runtimeClient.query("BEGIN");
    await runtimeClient.query(
      "SELECT set_config('acme.tenant_id',$1,true), set_config('acme.actor_id',$2,true)",
      [seededTenant, owner],
    );
    await runtimeClient.query("SAVEPOINT self_remove_raw");
    await assert.rejects(
      runtimeClient.query("SELECT acme.security_membership_remove($1::uuid)", [
        owner,
      ]),
      (error: unknown) => (error as { code?: string }).code === "AC002",
    );
    await runtimeClient.query("ROLLBACK TO SAVEPOINT self_remove_raw");
    await assert.rejects(
      membershipAdmin(runtimeClient, db).remove(owner),
      (error: unknown) =>
        error instanceof AccessError && error.code === "forbidden",
    );
    await runtimeClient.query("ROLLBACK TO SAVEPOINT self_remove_raw");
    await runtimeClient.query("SELECT set_config('acme.actor_id',$1,true)", [
      newcomer,
    ]);
    await runtimeClient.query("SAVEPOINT non_superuser_add");
    await assert.rejects(
      runtimeClient.query("SELECT acme.security_membership_add($1::uuid)", [
        randomUUID(),
      ]),
      (error: unknown) => (error as { code?: string }).code === "AC001",
    );
    await runtimeClient.query("ROLLBACK TO SAVEPOINT non_superuser_add");
    await assert.rejects(
      membershipAdmin(runtimeClient, db).add(randomUUID()),
      (error: unknown) =>
        error instanceof AccessError && error.code === "forbidden",
    );
  } finally {
    await runtimeClient.query("ROLLBACK").catch(() => undefined);
    runtimeClient.release();
  }

  // Offboarding the newcomer invokes acme.security_membership_remove and removes their row.
  await security.subjects.tryOffboard(
    ownerCtx,
    newcomer,
    { version: 0 },
    randomUUID(),
  );
  const { rows: afterOffboard } = await admin.query(
    "SELECT 1 FROM acme.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [seededTenant, newcomer],
  );
  assert.equal(afterOffboard.length, 0);

  // 2. Seed a legacy tenant on the custom schema, migrate it with migrateTenant, then roll back.
  const migratedTenant = randomUUID();
  const adminActor = randomUUID();
  const legacyActor = randomUUID();
  await seedSecurity(
    {
      tenant: migratedTenant,
      actor: adminActor,
      name: "Migrate Owner",
      recover: false,
      db,
    },
    urls,
  );
  await admin.query(
    "INSERT INTO acme.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
    [migratedTenant, legacyActor, ["security.preview", "security.users.save"]],
  );

  const reportPath = join(scratchDir, `${randomUUID()}.json`);
  const summary = await migrateTenant(
    { mode: "apply", tenant: migratedTenant, report: reportPath, db },
    urls,
  );
  assert.equal(summary.result, "complete");

  const { rows: migratedMember } = await admin.query<{ permissions: string[] }>(
    "SELECT permissions FROM acme.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [migratedTenant, legacyActor],
  );
  assert.deepEqual(migratedMember, [{ permissions: ["security.managed"] }]);

  const migrateEngine = createEcsEngine({
    storage: postgresAdapter({
      pool: runtime,
      verifyIdentity: async (cred) =>
        cred === "migrate-owner" ? adminActor : null,
      db,
    }),
    vocabulary: securityVocabulary,
    modules: [securitySlice],
  }).seal();
  const migrateSecurity = migrateEngine.slice<SecurityFeature>("security");
  assert.ok(migrateSecurity);
  const migrateCtx = await migrateEngine.authenticate(
    "migrate-owner",
    migratedTenant,
  );
  const decision = await migrateSecurity.subjects.tryExplain(
    migrateCtx,
    legacyActor,
  );
  assert.deepEqual([...decision.permissions.keys()].sort(), [
    "security.preview",
    "security.users.save",
  ]);

  const rollback = await rollbackMigration(
    { mode: "rollback", report: reportPath, db },
    urls,
  );
  assert.deepEqual(rollback.restored, [legacyActor]);

  const { rows: restoredMember } = await admin.query<{ permissions: string[] }>(
    "SELECT permissions FROM acme.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [migratedTenant, legacyActor],
  );
  assert.deepEqual(restoredMember, [
    { permissions: ["security.preview", "security.users.save"] },
  ]);
});
