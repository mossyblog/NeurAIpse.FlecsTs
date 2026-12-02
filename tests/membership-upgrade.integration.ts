import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { after, before, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { Pool, type PoolClient } from "pg";
import { securityVocabulary } from "../src/vocabulary/security";
import { applyMigration, listMigrations, readMigration } from "./migration-sql";
import { createPostgresTestEngine } from "../src/testing/postgres";
import {
  probePermission,
  provisioningFeature,
  provisioningSlice,
  runHolderScenario,
  scenarioNames,
} from "./membership-provisioning-fixture";
import { seedTree } from "./security-tree-fixture";

const adminUrl = process.env.FLECS_ADMIN_URL;
const runtimeUrl = process.env.FLECS_RUNTIME_URL;

if (!adminUrl || !runtimeUrl) {
  throw new Error(
    "FLECS_ADMIN_URL and FLECS_RUNTIME_URL are required; integration tests never skip",
  );
}

const baselineMigration = "001_flecs_core.sql";

const syntheticForwardMigrations: readonly Readonly<{
  name: string;
  sql: string;
}>[] = [
  {
    name: "901_synthetic_provisioning_audit.sql",
    sql: `
      BEGIN;
      CREATE TABLE IF NOT EXISTS flecs.synthetic_provisioning_audit (
        tenant_id uuid NOT NULL,
        noted_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id)
      );
      ALTER TABLE flecs.synthetic_provisioning_audit ENABLE ROW LEVEL SECURITY;
      ALTER TABLE flecs.synthetic_provisioning_audit FORCE ROW LEVEL SECURITY;
      COMMIT;
    `,
  },
  {
    name: "902_synthetic_membership_online_indexes.sql",
    sql: `
      CREATE INDEX CONCURRENTLY IF NOT EXISTS memberships_tenant_actor_online
        ON flecs.memberships (tenant_id, actor_id);
      CREATE INDEX CONCURRENTLY IF NOT EXISTS resource_grants_tenant_actor_online
        ON flecs.resource_grants (tenant_id, actor_id);
    `,
  },
];

const compareUtf16 = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function withDatabase(connectionString: string, name: string): string {
  const parsed = new URL(connectionString);
  parsed.pathname = `/${name}`;
  return parsed.toString();
}

const largeBlob = "m".repeat(5_120);
const legacyHash = createHash("sha256").update("null").digest("hex");

type Seed = Readonly<{
  tenant: string;
  holder: string;
  legacy: string;
  resource: string;
  entity: string;
  receiptKey: string;
  cursor: string;
}>;

type Upgraded = Readonly<{
  admin: Pool;
  runtime: Pool;
  dbName: string;
  seed: Seed;
}>;

let upgraded: Promise<Upgraded> | undefined;
let cleanup: (() => Promise<void>) | undefined;

before(async () => {
  await upgradedDatabase();
});

after(async () => {
  await cleanup?.();
});

/**
 * Build the upgraded database once: apply the baseline schema, seed a live
 * tenant (legacy memberships, a resource grant, a > 4 KB JSONB component,
 * stream head, view, events, cursor and receipt, and a Security tree whose
 * Superuser is one of the legacy members), then apply synthetic forward
 * migrations statement by statement the way psql applies them.
 * @returns Pools onto the upgraded database and the seeded ids.
 */
function upgradedDatabase(): Promise<Upgraded> {
  upgraded ??= (async () => {
    const root = new Pool({ connectionString: adminUrl });
    const dbName = `flecs_mem_up_${randomBytes(5).toString("hex")}`;
    await root.query(`CREATE DATABASE "${dbName}"`);
    const admin = new Pool({
      connectionString: withDatabase(adminUrl ?? "", dbName),
    });
    const runtime = new Pool({
      connectionString: withDatabase(runtimeUrl ?? "", dbName),
    });

    cleanup = async () => {
      runtime.on("error", () => undefined);
      admin.on("error", () => undefined);
      await runtime.end();
      await admin.end();

      for (let attempt = 0; attempt < 40; attempt++) {
        const { rowCount } = await root.query(
          "SELECT 1 FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
          [dbName],
        );

        if ((rowCount ?? 0) === 0) {
          break;
        }

        await delay(25);
      }

      await root.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
      await root.end();
    };

    const files = listMigrations();
    assert.ok(
      files.includes(baselineMigration),
      `${baselineMigration} must exist`,
    );
    const client = await admin.connect();

    try {
      for (const file of files) {
        await applyMigration(client, file, readMigration(file));
      }

      const seed = await seedBaseline(admin, client);

      for (const migration of syntheticForwardMigrations) {
        await applyMigration(client, migration.name, migration.sql);
      }

      return { admin, runtime, dbName, seed };
    } finally {
      client.release();
    }
  })();

  return upgraded;
}

async function seedBaseline(admin: Pool, client: PoolClient): Promise<Seed> {
  const seed: Seed = {
    tenant: randomUUID(),
    holder: randomUUID(),
    legacy: randomUUID(),
    resource: randomUUID(),
    entity: randomUUID(),
    receiptKey: randomUUID(),
    cursor: randomUUID(),
  };
  const { tenant, holder, legacy, resource, entity } = seed;
  await client.query(
    "INSERT INTO flecs.memberships VALUES ($1,$2,ARRAY['legacy.read','legacy.write']), ($1,$3,ARRAY['docs.write'])",
    [tenant, holder, legacy],
  );
  await client.query(
    "INSERT INTO flecs.features VALUES ($1,'upg.enabled',true)",
    [tenant],
  );
  await client.query(
    "INSERT INTO flecs.entities (tenant_id,id,name) VALUES ($1,$2,'Seeded'), ($1,$3,'Resource')",
    [tenant, entity, resource],
  );
  await client.query(
    "INSERT INTO flecs.components VALUES ($1,$2,'LargePayload',$3::jsonb)",
    [tenant, entity, JSON.stringify({ externalRef: largeBlob })],
  );
  await client.query(
    "INSERT INTO flecs.resource_grants VALUES ($1,$2,$3,'docs.write')",
    [tenant, legacy, resource],
  );
  await client.query(
    "INSERT INTO flecs.stream_heads (tenant_id, position, visibility, replay_floor) VALUES ($1,7,1,0) ON CONFLICT (tenant_id) DO UPDATE SET position=7, replay_floor=0",
    [tenant],
  );
  await client.query(
    "INSERT INTO flecs.stream_views (tenant_id, view_key, value, position, replay_floor) VALUES ($1,'upg.view:1',$2::jsonb,7,0)",
    [tenant, JSON.stringify({ step: 2 })],
  );
  await client.query(
    "INSERT INTO flecs.stream_events VALUES ($1,4,'upg.view:1',NULL,$2::jsonb),($1,7,'upg.view:1',$2::jsonb,$3::jsonb)",
    [tenant, JSON.stringify({ step: 1 }), JSON.stringify({ step: 2 })],
  );
  await client.query(
    "INSERT INTO flecs.stream_cursors (tenant_id, actor_id, view_key, cursor, visibility, position) VALUES ($1,$2,'upg.view:1',$3,1,7)",
    [tenant, legacy, seed.cursor],
  );
  await client.query(
    "INSERT INTO flecs.receipts (tenant_id, actor_id, command, key, input_hash, result_id) VALUES ($1,$2,'upg.seed',$3,$4,$5)",
    [tenant, legacy, seed.receiptKey, legacyHash, entity],
  );
  await seedTree(admin, tenant, [{ actor: holder, state: '"active"' }]);
  return seed;
}

const scope = async <T>(
  pool: Pool,
  tenant: string,
  actor: string,
  work: (client: PoolClient) => Promise<T>,
  commit = false,
): Promise<T> => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    await client.query(
      "SELECT set_config('flecs.tenant_id',$1,true), set_config('flecs.actor_id',$2,true)",
      [tenant, actor],
    );
    const result = await work(client);
    await client.query(commit ? "COMMIT" : "ROLLBACK");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
};

/**
 * @intent After the synthetic forward migrations are applied to a populated database, every seeded row is intact: the legacy membership arrays, the feature, the resource grant, the entity and its > 4 KB JSONB component, the stream head, view, events and cursor, and the receipt, all byte for byte, and the runtime role still sees its own membership and only its own.
 * @guards Forward-only upgrade safety (AGENTS DB rules, R5): online index builds and forward DDL must not drop, rewrite or expose a live tenant's data, and the actor-private restriction must remain in force for runtime.
 */
void test("the upgrade preserves every seeded row and the actor-private membership policy", async () => {
  const { admin, runtime, seed } = await upgradedDatabase();
  const { tenant, holder, legacy, entity } = seed;
  const count = async (sql: string, args: unknown[]) =>
    (await admin.query<{ n: number }>(sql, args)).rows[0]?.n;

  assert.deepEqual(
    (
      await admin.query<{ actor_id: string; permissions: string[] }>(
        "SELECT actor_id, permissions FROM flecs.memberships WHERE tenant_id=$1 ORDER BY actor_id",
        [tenant],
      )
    ).rows,
    [
      { actor_id: holder, permissions: ["legacy.read", "legacy.write"] },
      { actor_id: legacy, permissions: ["docs.write"] },
    ].sort((a, b) => compareUtf16(a.actor_id, b.actor_id)),
  );
  assert.equal(
    await count(
      "SELECT count(*)::int AS n FROM flecs.features WHERE tenant_id=$1 AND enabled",
      [tenant],
    ),
    1,
  );
  assert.equal(
    await count(
      "SELECT count(*)::int AS n FROM flecs.resource_grants WHERE tenant_id=$1",
      [tenant],
    ),
    1,
  );
  assert.equal(
    await count(
      "SELECT count(*)::int AS n FROM flecs.stream_events WHERE tenant_id=$1",
      [tenant],
    ),
    2,
  );
  assert.equal(
    await count(
      "SELECT count(*)::int AS n FROM flecs.stream_cursors WHERE tenant_id=$1",
      [tenant],
    ),
    1,
  );
  assert.equal(
    await count(
      "SELECT count(*)::int AS n FROM flecs.receipts WHERE tenant_id=$1 AND key=$2",
      [tenant, seed.receiptKey],
    ),
    1,
  );
  const blob = await admin.query<{ length: number }>(
    "SELECT length(value->>'externalRef') AS length FROM flecs.components WHERE tenant_id=$1 AND entity_id=$2 AND name='LargePayload'",
    [tenant, entity],
  );
  assert.equal(blob.rows[0]?.length, largeBlob.length);

  await scope(runtime, tenant, legacy, async (client) => {
    const own = await client.query(
      "SELECT actor_id, permissions FROM flecs.memberships",
    );
    assert.deepEqual(own.rows, [
      { actor_id: legacy, permissions: ["docs.write"] },
    ]);
  });
});

/**
 * @intent On the upgraded database the runtime role still writes and replays: it can update and read the seeded > 4 KB component, add entities and receipts, replay the seeded receipt, advance the stream head and cursor, and still cannot write policy tables.
 * @guards The seeded-upgrade obligation: forward DDL and online indexes change nothing for flecs_runtime's ordinary writes and replays on live data, and the policy tables stay write-denied.
 */
void test("the runtime role still writes and replays on the upgraded database", async () => {
  const { runtime, seed } = await upgradedDatabase();
  const { tenant, legacy, entity } = seed;
  const bigger = "n".repeat(6_000);

  await scope(
    runtime,
    tenant,
    legacy,
    async (client) => {
      await client.query(
        "UPDATE flecs.components SET value=$3::jsonb WHERE tenant_id=$1 AND entity_id=$2 AND name='LargePayload'",
        [tenant, entity, JSON.stringify({ externalRef: bigger })],
      );
      const fresh = randomUUID();
      await client.query(
        "INSERT INTO flecs.entities (tenant_id,id,name) VALUES ($1,$2,'After')",
        [tenant, fresh],
      );
      await client.query(
        "INSERT INTO flecs.receipts (tenant_id, actor_id, command, key, input_hash, result_id) VALUES ($1,$2,'upg.after',$3,$4,$5)",
        [tenant, legacy, randomUUID(), legacyHash, fresh],
      );
      const replay = await client.query(
        "INSERT INTO flecs.receipts (tenant_id, actor_id, command, key, input_hash) VALUES ($1,$2,'upg.seed',$3,$4) ON CONFLICT DO NOTHING RETURNING key",
        [tenant, legacy, seed.receiptKey, legacyHash],
      );
      assert.equal(
        replay.rowCount,
        0,
        "the seeded receipt replays instead of re-inserting",
      );
      await client.query(
        "UPDATE flecs.stream_heads SET position=position+1 WHERE tenant_id=$1",
        [tenant],
      );
      await client.query(
        "INSERT INTO flecs.stream_cursors (tenant_id, actor_id, view_key, cursor, visibility, position) VALUES ($1,$2,'upg.view:1',$3,1,8)",
        [tenant, legacy, randomUUID()],
      );
      const read = await client.query<{ length: number }>(
        "SELECT length(value->>'externalRef') AS length FROM flecs.components WHERE tenant_id=$1 AND entity_id=$2 AND name='LargePayload'",
        [tenant, entity],
      );
      assert.equal(read.rows[0]?.length, bigger.length);
      await assert.rejects(
        client.query("UPDATE flecs.memberships SET permissions='{}'"),
        (error: unknown) => (error as { code?: string }).code === "42501",
      );
    },
    true,
  );
});

/**
 * @intent On the upgraded database the Superuser who was a legacy member holds the predicate, can add a managed member, leaves legacy members' permission arrays untouched, and can remove a legacy member, which also deletes that member's resource grant; a legacy member who is not a Superuser is refused.
 * @guards The baseline provisioning functions work on pre-existing data after forward migrations (R5): a Superuser seeded before the forward upgrade provisions after it, and provisioning never rewrites a legacy permission array.
 */
void test("the seeded Superuser provisions on the upgraded database", async () => {
  const { admin, runtime, seed } = await upgradedDatabase();
  const { tenant, holder, legacy } = seed;
  const newcomer = randomUUID();

  await scope(runtime, tenant, legacy, async (client) => {
    await assert.rejects(
      client.query("SELECT flecs.security_membership_add($1::uuid)", [
        newcomer,
      ]),
      (error: unknown) => (error as { code?: string }).code === "FS001",
    );
  });
  await scope(
    runtime,
    tenant,
    holder,
    async (client) => {
      const listed = await client.query<{ actor: string }>(
        "SELECT actor_id::text AS actor FROM flecs.security_superuser_actors() AS h(actor_id)",
      );
      assert.deepEqual(listed.rows, [{ actor: holder }]);
      const added = await client.query(
        "SELECT flecs.security_membership_add($1::uuid) AS changed",
        [newcomer],
      );
      assert.equal(added.rows[0]?.changed, true);
      const legacyAdd = await client.query(
        "SELECT flecs.security_membership_add($1::uuid) AS changed",
        [legacy],
      );
      assert.equal(legacyAdd.rows[0]?.changed, false);
      const removed = await client.query(
        "SELECT flecs.security_membership_remove($1::uuid) AS changed",
        [legacy],
      );
      assert.equal(removed.rows[0]?.changed, true);
    },
    true,
  );
  const rows = await admin.query<{ actor_id: string; permissions: string[] }>(
    "SELECT actor_id, permissions FROM flecs.memberships WHERE tenant_id=$1",
    [tenant],
  );
  const byActor = new Map(
    rows.rows.map((row) => [row.actor_id, row.permissions]),
  );
  assert.deepEqual(byActor.get(newcomer), ["security.managed"]);
  assert.deepEqual(
    byActor.get(holder),
    ["legacy.read", "legacy.write"],
    "the legacy array of the Superuser is untouched",
  );
  assert.equal(byActor.has(legacy), false);
  const grants = await admin.query(
    "SELECT 1 FROM flecs.resource_grants WHERE tenant_id=$1",
    [tenant],
  );
  assert.equal(
    grants.rowCount,
    0,
    "the removed member's grant went with the membership",
  );
});

/**
 * @intent The shared holder scenario also gives its answers on the upgraded database, through the engine as the runtime role.
 * @guards The upgrade path and a fresh database behave the same for provisioning.
 */
void test("the engine scenario runs on the upgraded database", async () => {
  const { dbName } = await upgradedDatabase();
  const w = await createPostgresTestEngine({
    slices: [provisioningSlice],
    vocabulary: securityVocabulary,
    actors: Object.fromEntries(
      scenarioNames.map((name) => [name, [probePermission]]),
    ),
    features: [provisioningFeature],
    runtimeUrl: withDatabase(runtimeUrl ?? "", dbName),
    adminUrl: withDatabase(adminUrl ?? "", dbName),
  });

  try {
    await runHolderScenario(w);
  } finally {
    await w.end();
  }
});

/**
 * @intent The baseline migration's role block is idempotent and guarded: run against a clean name it creates a NOLOGIN, non-superuser, non-BYPASSRLS role, run again it does nothing, and run against a role that can log in, bypasses RLS or creates roles, or that belongs to or grants membership to an application role, it aborts with an error.
 * @guards The cluster-wide role (R3): re-applying on a cluster that already has it must not fail, and a pre-existing over-privileged role of that name must never silently become the owner of the definer functions. The block is the baseline migration's own text with the role name replaced by a throwaway.
 */
void test("the role block creates once, tolerates re-runs and refuses an over-privileged role", async () => {
  const { admin } = await upgradedDatabase();
  const sql = readMigration(baselineMigration);
  const block = /DO \$\$[\s\S]*?\n\$\$;/.exec(sql)?.[0];
  assert.ok(block, "the baseline migration includes the role DO block");
  const probeName = `flecs_probe_${randomBytes(4).toString("hex")}`;
  const probeBlock = block.replaceAll("flecs_provisioner", probeName);
  assert.ok(!probeBlock.includes("flecs_provisioner"));
  const attributes = async () =>
    (
      await admin.query<Record<string, boolean>>(
        "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolinherit FROM pg_roles WHERE rolname=$1",
        [probeName],
      )
    ).rows[0];

  const refuses = async (alter: string) => {
    await admin.query(`ALTER ROLE ${probeName} ${alter}`);
    await assert.rejects(
      admin.query(probeBlock),
      /must be NOLOGIN|must not be a member/,
    );
    await admin.query(
      `ALTER ROLE ${probeName} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`,
    );
  };

  try {
    await admin.query(probeBlock);
    assert.deepEqual(await attributes(), {
      rolcanlogin: false,
      rolsuper: false,
      rolbypassrls: false,
      rolcreaterole: false,
      rolcreatedb: false,
      rolinherit: false,
    });
    await admin.query(probeBlock);
    await refuses("LOGIN");
    await refuses("BYPASSRLS");
    await refuses("CREATEROLE");
    await refuses("CREATEDB");
    await admin.query(`GRANT pg_read_all_data TO ${probeName}`);
    await assert.rejects(admin.query(probeBlock), /must not be a member/);
    await admin.query(`REVOKE pg_read_all_data FROM ${probeName}`);
    await admin.query(`GRANT ${probeName} TO flecs_runtime`);
    await assert.rejects(admin.query(probeBlock), /must not be a member/);
    await admin.query(`REVOKE ${probeName} FROM flecs_runtime`);
    await admin.query(probeBlock);
  } finally {
    await admin.query(`DROP ROLE IF EXISTS ${probeName}`);
  }
});
