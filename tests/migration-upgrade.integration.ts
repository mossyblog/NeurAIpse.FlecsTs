import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { applyMigration, listMigrations, readMigration } from "./migration-sql";
import { after, before, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { Pool, type PoolClient } from "pg";
import { z } from "zod";
import { postgresAdapter } from "../src/postgres";
import { AccessError, createEcsEngine, externalId, defineSlice } from "../src";

const adminUrl = process.env.JARVIS_ADMIN_URL;
const runtimeUrl = process.env.JARVIS_RUNTIME_URL;

if (!adminUrl || !runtimeUrl) {
  throw new Error(
    "JARVIS_ADMIN_URL and JARVIS_RUNTIME_URL are required; integration tests never skip",
  );
}

/**
 * The seed below targets the schema as it stood before this migration. Every
 * migration from here to the newest file (including ones added later) is
 * applied after seeding, so new forward migrations join the upgrade path
 * without editing this harness.
 */
const firstUpgradeMigration = "20261121010000_perf_and_concurrency.sql";

function withDatabase(connectionString: string, databaseName: string): string {
  const parsed = new URL(connectionString);
  parsed.pathname = `/${databaseName}`;
  return parsed.toString();
}

type Uuid = ReturnType<typeof randomUUID>;

type LegacyTenant = Readonly<{
  tenant: string;
  actor: string;
  entity: string;
  receiptKey: Uuid;
  cursor: string;
}>;

type Upgraded = Readonly<{
  runtime: Pool;
  admin: Pool;
  tenants: Record<
    "reader" | "streams" | "backfilled" | "publisher" | "mutator" | "destroyer",
    LegacyTenant
  >;
  nonTransactionalFiles: string[];
  largeBlob: string;
}>;

const largeBlob = "u".repeat(5_120);
const legacyInputHash = createHash("sha256").update("null").digest("hex");
let upgradedPromise: Promise<Upgraded> | undefined;
let cleanup: (() => Promise<void>) | undefined;

before(async () => {
  await upgradedDatabase();
});

after(async () => {
  await cleanup?.();
});

/**
 * Seed one live tenant under the pre-upgrade schema: an entity with a >4KB
 * JSONB component, a stream head, view, journal events and cursor, and a
 * receipt for the entity.
 * @param client - Owner connection to the legacy-schema database.
 * @returns The ids the upgrade tests look up afterwards.
 */
async function seedLegacyTenant(client: PoolClient): Promise<LegacyTenant> {
  const tenant = randomUUID();
  const actor = randomUUID();
  const entity = randomUUID();
  const receiptKey = randomUUID();
  const cursor = randomUUID();
  await client.query(
    "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,ARRAY['upg.write','upg.read'])",
    [tenant, actor],
  );
  await client.query(
    "INSERT INTO jarvis.features (tenant_id, name, enabled) VALUES ($1,'upg.enabled',true)",
    [tenant],
  );
  await client.query(
    "INSERT INTO jarvis.entities (tenant_id, id, name) VALUES ($1,$2,'SeededEntity')",
    [tenant, entity],
  );
  await client.query(
    "INSERT INTO jarvis.components (tenant_id, entity_id, name, value) VALUES ($1,$2,'LargePayload',$3::jsonb)",
    [tenant, entity, JSON.stringify({ externalRef: largeBlob })],
  );
  await client.query(
    "INSERT INTO jarvis.stream_heads (tenant_id, position, visibility, replay_floor) VALUES ($1,7,1,0) ON CONFLICT (tenant_id) DO UPDATE SET position=7, replay_floor=0",
    [tenant],
  );
  await client.query(
    "INSERT INTO jarvis.stream_views (tenant_id, view_key, value) VALUES ($1,'upg.view:1',$2::jsonb)",
    [tenant, JSON.stringify({ step: 2 })],
  );
  await client.query(
    "INSERT INTO jarvis.stream_events (tenant_id, position, view_key, previous, value) VALUES ($1,4,'upg.view:1',NULL,$2::jsonb),($1,7,'upg.view:1',$2::jsonb,$3::jsonb)",
    [tenant, JSON.stringify({ step: 1 }), JSON.stringify({ step: 2 })],
  );
  await client.query(
    "INSERT INTO jarvis.stream_cursors (tenant_id, actor_id, view_key, cursor, visibility, position) VALUES ($1,$2,'upg.view:1',$3,1,7)",
    [tenant, actor, cursor],
  );
  await client.query(
    "INSERT INTO jarvis.receipts (tenant_id, actor_id, command, key, input_hash, result_id) VALUES ($1,$2,'upg.seed',$3,$4,$5)",
    [tenant, actor, receiptKey, legacyInputHash, entity],
  );

  return { tenant, actor, entity, receiptKey, cursor };
}

/**
 * Build the upgraded database once: apply the legacy migrations, seed live
 * tenants, then apply every later migration the way production does.
 * @returns Pools onto the upgraded database and the seeded tenants.
 */
function upgradedDatabase(): Promise<Upgraded> {
  upgradedPromise ??= (async () => {
    const adminRoot = new Pool({ connectionString: adminUrl });
    const dbName = `jarvis_upgrade_${randomBytes(6).toString("hex")}`;
    await adminRoot.query(`CREATE DATABASE "${dbName}"`);
    const upgradeAdmin = new Pool({
      connectionString: withDatabase(adminUrl ?? "", dbName),
    });
    const upgradeRuntime = new Pool({
      connectionString: withDatabase(runtimeUrl ?? "", dbName),
    });

    cleanup = async () => {
      upgradeRuntime.on("error", () => undefined);
      upgradeAdmin.on("error", () => undefined);
      await upgradeRuntime.end();
      await upgradeAdmin.end();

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
      await adminRoot.end();
    };

    const migrationFiles = listMigrations();
    assert.ok(migrationFiles.length >= 18);
    const upgradeStart = migrationFiles.indexOf(firstUpgradeMigration);
    assert.ok(upgradeStart > 0, `${firstUpgradeMigration} must exist`);
    const legacyFiles = migrationFiles.slice(0, upgradeStart);
    const upgradeFiles = migrationFiles.slice(upgradeStart);
    assert.equal(legacyFiles.length, 11);
    assert.ok(
      upgradeFiles.includes(
        "20261122020000_security_provisioning_hardening.sql",
      ),
    );
    const client = await upgradeAdmin.connect();

    try {
      for (const file of legacyFiles) {
        await applyMigration(client, file, readMigration(file));
      }

      const tenants = {
        reader: await seedLegacyTenant(client),
        streams: await seedLegacyTenant(client),
        backfilled: await seedLegacyTenant(client),
        publisher: await seedLegacyTenant(client),
        mutator: await seedLegacyTenant(client),
        destroyer: await seedLegacyTenant(client),
      };
      const nonTransactionalFiles: string[] = [];

      for (const file of upgradeFiles) {
        const sql = readMigration(file);

        if (await applyMigration(client, file, sql)) {
          nonTransactionalFiles.push(file);
        }
      }

      return {
        runtime: upgradeRuntime,
        admin: upgradeAdmin,
        tenants,
        nonTransactionalFiles,
        largeBlob,
      };
    } finally {
      client.release();
    }
  })();

  return upgradedPromise;
}

const slice = defineSlice({
  name: "upg",
  definitions: (reg) => ({
    Item: reg.tag("Item"),
    LargePayload: reg.component(
      "LargePayload",
      z.object({ externalRef: externalId() }),
      {
        description: "Large external payload",
        secondUse: "Webhook snapshot payload",
      },
    ),
  }),
  guards: () => [() => true],
});

/**
 * Open an engine workspace for a seeded tenant through the non-owner runtime
 * role on the upgraded database.
 * @param upgraded - The upgraded database.
 * @param seed - Tenant to open.
 * @returns The workspace and the slice's definitions.
 */
async function openWorkspace(upgraded: Upgraded, seed: LegacyTenant) {
  const engine = createEcsEngine({
    storage: postgresAdapter(upgraded.runtime, async (cred) =>
      cred === "actor-ok" ? seed.actor : null,
    ),
    modules: [slice],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 5 },
  });

  return {
    defs: engine.definitions<ReturnType<typeof slice.definitions>>("upg"),
    ws: await engine.workspace("actor-ok", seed.tenant),
  };
}

const writeOptions = (name: string, key: Uuid = randomUUID()) => ({
  name,
  permission: "upg.write",
  feature: "upg.enabled",
  idempotencyKey: key,
});

/**
 * @intent After every forward migration the retired identity table, ordinal
 * table, native-ordinal column and their trigger functions are gone.
 * @guards Forward migrations must retire superseded objects without leaving
 * orphaned triggers or columns on a populated database.
 */
void test("the upgrade retires the identity and ordinal objects", async () => {
  const { admin } = await upgradedDatabase();
  const retired = await admin.query<{
    identities: string | null;
    ordinals: string | null;
    native_col: string | null;
    fn_count: string;
  }>(`
    SELECT
      to_regclass('jarvis.entity_identities')::text AS identities,
      to_regclass('jarvis.definition_ordinals')::text AS ordinals,
      (
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema='jarvis' AND table_name='entities' AND column_name='native_ordinal'
      ) AS native_col,
      (
        SELECT count(*)::text
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname='jarvis' AND p.proname IN ('record_entity_identity', 'check_entity_identity_unchanged')
      ) AS fn_count
  `);
  assert.equal(retired.rows[0]?.identities, null);
  assert.equal(retired.rows[0]?.ordinals, null);
  assert.equal(retired.rows[0]?.native_col, null);
  assert.equal(retired.rows[0]?.fn_count, "0");
});

/**
 * @intent After the upgrade the ordered active-entities index exists, the
 * redundant history and NULLS LAST active indexes are gone, and no index in the
 * schema is INVALID.
 * @guards Index forward fixes landed; an interrupted CONCURRENTLY build must
 * not leave an INVALID index behind (replaces the index-retirement check that
 * index-plan used to repeat on a fresh database).
 */
void test("the upgrade leaves the replacement index valid and the redundant ones dropped", async () => {
  const { admin } = await upgradedDatabase();
  const indexes = await admin.query<{ name: string; valid: boolean }>(`
    SELECT c.relname AS name, i.indisvalid AS valid
    FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'jarvis'
  `);
  const names = new Set(indexes.rows.map((row) => row.name));
  assert.ok(names.has("entities_tenant_active_order"));
  assert.ok(!names.has("entities_tenant_active"));
  assert.ok(!names.has("entity_history_entity"));
  assert.ok(
    indexes.rows.every((row) => row.valid),
    "no INVALID index may remain after the upgrade",
  );
});

/**
 * @intent Migrations that use CONCURRENTLY can be applied a second time, as an
 * operator would after an interrupted build, without error and without leaving
 * an invalid index.
 * @guards Non-transactional migration files are idempotent.
 */
void test("non-transactional migrations are safe to apply again", async () => {
  const { admin, nonTransactionalFiles } = await upgradedDatabase();
  assert.ok(
    nonTransactionalFiles.length > 0,
    "the upgrade path must include a CONCURRENTLY migration",
  );
  const client = await admin.connect();

  try {
    for (const file of nonTransactionalFiles) {
      await applyMigration(client, file, readMigration(file));
    }
  } finally {
    client.release();
  }

  const invalid = await admin.query(
    "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='jarvis' AND NOT i.indisvalid",
  );
  assert.equal(invalid.rowCount, 0);
});

/**
 * @intent Pre-upgrade views get position and replay floor equal to the old
 * stream head (7), and the legacy journal events and cursors are cleared.
 * @guards The stream backfill must not leave views at position 0 (they would
 * replay or renumber history) and must not keep unreadable legacy cursors.
 */
void test("legacy stream views are backfilled to the head and the journal is cleared", async () => {
  const { admin, tenants } = await upgradedDatabase();
  const { tenant } = tenants.backfilled;
  const view = await admin.query<{ position: string; replay_floor: string }>(
    "SELECT position::text, replay_floor::text FROM jarvis.stream_views WHERE tenant_id=$1 AND view_key='upg.view:1'",
    [tenant],
  );
  assert.equal(view.rows[0]?.position, "7");
  assert.equal(view.rows[0]?.replay_floor, "7");
  const cleared = await admin.query<{ events: string; cursors: string }>(
    "SELECT (SELECT count(*)::text FROM jarvis.stream_events WHERE tenant_id=$1) AS events, (SELECT count(*)::text FROM jarvis.stream_cursors WHERE tenant_id=$1) AS cursors",
    [tenant],
  );
  assert.equal(cleared.rows[0]?.events, "0");
  assert.equal(cleared.rows[0]?.cursors, "0");
});

/**
 * @intent A component larger than 4 KB written before the upgrade is read back
 * intact through the non-owner runtime role.
 * @guards The upgrade must not index or rewrite JSONB into something that
 * truncates or rejects large values (btree tuple limit).
 */
void test("a pre-upgrade component over 4 KB reads back intact as the runtime role", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.reader;
  const { ws, defs } = await openWorkspace(upgraded, seed);
  await ws.read(
    { permission: "upg.read", feature: "upg.enabled" },
    async (session) => {
      const loaded = await session.load(seed.entity);
      assert.equal(loaded.name, "SeededEntity");
      assert.equal(loaded.get(defs.LargePayload)?.externalRef, largeBlob);
    },
  );
});

/**
 * @intent A receipt written before the upgrade still replays its stored result
 * without running the command again.
 * @guards Idempotency receipts survive the upgrade (input hash scheme and
 * columns remain compatible).
 */
void test("a pre-upgrade receipt replays without executing", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.reader;
  const { ws } = await openWorkspace(upgraded, seed);
  const replayed = await ws.command(
    {
      ...writeOptions("upg.seed", seed.receiptKey),
      input: null,
    },
    async () => {
      assert.fail("legacy seeded receipt must replay without executing");
    },
  );
  assert.equal(replayed, seed.entity);
});

/**
 * @intent Resuming a stream with a pre-upgrade cursor falls back to a fresh
 * snapshot instead of failing or replaying a cleared journal.
 * @guards Legacy cursors degrade to a snapshot (no crash, no data loss).
 */
void test("a pre-upgrade cursor falls back to a fresh snapshot", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.streams;
  const { ws } = await openWorkspace(upgraded, seed);
  const stream = await ws.stream<{ step: number }>({
    permission: "upg.read",
    feature: "upg.enabled",
    view: "upg.view:1",
    cursor: seed.cursor,
    caughtUp: true,
    snapshot: async () => ({ step: 2 }),
    project: async (_s, value) => value as { step: number },
  });
  assert.equal(stream.events[0]?.type, "snapshot");
  assert.ok(stream.resume);
});

/**
 * @intent The first publish to a view that existed before the upgrade is
 * numbered after the old head (position 8), leaves the replay floor at 7, and
 * stores the published value.
 * @guards Position numbering continues across the upgrade; the floor does not
 * move, so older cursors still snapshot instead of replaying a gap.
 */
void test("publishing to a legacy view continues its numbering", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.publisher;
  const { ws } = await openWorkspace(upgraded, seed);
  await ws.command(writeOptions("upg.publish"), async (session) => {
    await session.publishView("upg.view:1", { step: 3 });

    return seed.entity;
  });
  const view = await upgraded.admin.query<{
    position: string;
    replay_floor: string;
  }>(
    "SELECT position::text, replay_floor::text FROM jarvis.stream_views WHERE tenant_id=$1 AND view_key='upg.view:1'",
    [seed.tenant],
  );
  assert.equal(view.rows[0]?.position, "8");
  assert.equal(view.rows[0]?.replay_floor, "7");
  const event = await upgraded.admin.query<{
    position: string;
    value: unknown;
  }>(
    "SELECT position::text, value FROM jarvis.stream_events WHERE tenant_id=$1 AND view_key='upg.view:1' AND position=8",
    [seed.tenant],
  );
  assert.equal(event.rows[0]?.position, "8");
  assert.deepEqual(event.rows[0]?.value, { step: 3 });
});

/**
 * @intent After the upgrade a command can create an entity with a >4 KB
 * component, the same key replays to the same entity without running again, and
 * the new entity's history starts at sequence 1.
 * @guards The upgraded schema accepts runtime writes with large JSONB, receipts
 * and history allocation (btree tuple limit, backfills, triggers).
 */
void test("a post-upgrade command writes a large component, replays by key and starts history at 1", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.reader;
  const { ws, defs } = await openWorkspace(upgraded, seed);
  const key = randomUUID();
  const createdId = await ws.command(
    writeOptions("upg.create", key),
    async (session) => {
      const entity = session.create({ name: "PostUpgrade" }).add(defs.Item);
      entity.set(defs.LargePayload, { externalRef: largeBlob });

      return entity.id;
    },
  );
  const replayedId = await ws.command(
    writeOptions("upg.create", key),
    async () => {
      assert.fail("receipt replay must not re-execute command");
    },
  );
  assert.equal(replayedId, createdId);
  await ws.read(
    { permission: "upg.read", feature: "upg.enabled" },
    async (session) => {
      const created = await session.load(createdId);
      assert.equal(created.get(defs.LargePayload)?.externalRef, largeBlob);
      const history = await created.history();
      assert.equal(history.length, 1);
      assert.equal(history[0]?.sequence, 1);
    },
  );
});

/**
 * @intent A client holding a cursor from a post-upgrade snapshot receives the
 * next publish as a delta, not another snapshot.
 * @guards Streams keep resumable positions on the upgraded schema.
 */
void test("a snapshot cursor resumes as a delta after the next publish", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.streams;
  const { ws } = await openWorkspace(upgraded, seed);
  const options = {
    permission: "upg.read",
    feature: "upg.enabled",
    view: "upg.view:1",
    caughtUp: true,
    snapshot: async () => ({ step: 2 }),
    project: async (_s: unknown, value: unknown) => value as { step: number },
  };
  const first = await ws.stream<{ step: number }>({
    ...options,
    cursor: seed.cursor,
  });
  assert.ok(first.resume);
  await ws.command(writeOptions("upg.publish"), async (session) => {
    await session.publishView("upg.view:1", { step: 3 });

    return seed.entity;
  });
  const resumed = await ws.stream<{ step: number }>({
    ...options,
    cursor: first.resume,
  });
  assert.equal(resumed.events[0]?.type, "delta");
});

/**
 * @intent Locking a pre-upgrade entity succeeds and mutating it allocates
 * history sequence 1 for an entity that had no history before.
 * @guards History allocation and FOR NO KEY UPDATE locking work on rows that
 * predate the history table's sequence column.
 */
void test("mutating a pre-upgrade entity under lock starts its history at sequence 1", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.mutator;
  const { ws, defs } = await openWorkspace(upgraded, seed);
  await ws.command(writeOptions("upg.mutateSeeded"), async (session) => {
    const loaded = await session.load(seed.entity);
    assert.equal(await session.lockEntities([loaded]), true);
    loaded.add(defs.Item);

    return loaded.id;
  });
  await ws.read(
    { permission: "upg.read", feature: "upg.enabled" },
    async (session) => {
      const history = await (await session.load(seed.entity)).history();
      assert.equal(history.length, 1);
      assert.equal(history[0]?.sequence, 1);
    },
  );
});

/**
 * @intent Destroying the entity a pre-upgrade receipt points at nulls the
 * receipt's result, and replaying that key afterwards fails with
 * idempotency_conflict instead of returning a dangling id.
 * @guards ON DELETE SET NULL on receipts.result_id plus the replay check: a
 * destroyed result is never re-served (destructed policy-receipt replay).
 */
void test("replaying a receipt whose result was destroyed is an idempotency conflict", async () => {
  const upgraded = await upgradedDatabase();
  const seed = upgraded.tenants.destroyer;
  const { ws } = await openWorkspace(upgraded, seed);
  await ws.command(
    { ...writeOptions("upg.destructSeeded"), allowDestructedResult: true },
    async (session) => {
      const loaded = await session.load(seed.entity);
      loaded.destruct();

      return loaded.id;
    },
  );
  const receipt = await upgraded.admin.query<{ result_id: string | null }>(
    "SELECT result_id FROM jarvis.receipts WHERE tenant_id=$1 AND actor_id=$2 AND command='upg.seed' AND key=$3",
    [seed.tenant, seed.actor, seed.receiptKey],
  );
  assert.equal(receipt.rows[0]?.result_id, null);
  await assert.rejects(
    ws.command(
      { ...writeOptions("upg.seed", seed.receiptKey), input: null },
      async () => seed.entity,
    ),
    (err: unknown) =>
      err instanceof AccessError && err.code === "idempotency_conflict",
  );
});
