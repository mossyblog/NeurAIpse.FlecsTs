import { cleanupTenant } from "./tenant-cleanup";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Pool } from "pg";
import { PostgresAdapter } from "../src/postgres/adapter";
import { Registry } from "../src/ecs/registry";
import { createEcs } from "../src/ecs/runtime";
import { recordStatements, type Statement } from "./postgres-provenance";
import { explainReads, type PlanNode } from "./plan-fixture";
import { seedTenant } from "./tenant-fixture";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const legacyCount = 25;
const pageSize = 20;
const admin = new Pool({ connectionString: adminUrl, max: 2 });
const rawRuntime = new Pool({ connectionString: runtimeUrl });
const noiseTenants = [randomUUID(), randomUUID(), randomUUID()];
let seededTenant: string | undefined;

after(async () => {
  const tenants = [...noiseTenants, ...(seededTenant ? [seededTenant] : [])];
  await cleanupTenant(admin, tenants);
  await Promise.all([rawRuntime.end(), admin.end()]);
});

type Fixture = Readonly<{
  tenant: string;
  actor: string;
  listedIds: string[];
  plans: PlanNode[][];
}>;

let fixturePromise: Promise<Fixture> | undefined;

/**
 * Seed a 20k-entity tenant among noisy neighbours, run the paged listing once
 * through the real adapter, and EXPLAIN every SELECT it sent.
 * @returns The listed page and the plan of every recorded SELECT.
 */
function listingFixture(): Promise<Fixture> {
  fixturePromise ??= (async () => {
    const { tenant, actor } = await seedTenant(admin, {
      permissions: ["list.read"],
    });
    seededTenant = tenant;

    // Target tenant: 20k entities, 1 in 10 archived, the oldest `legacyCount`
    // active ones carry NULL ordinals (pre-ordinal legacy rows).
    await admin.query(
      `INSERT INTO jarvis.entities (tenant_id, id, archived_at)
       SELECT $1, gen_random_uuid(), CASE WHEN n % 10 = 0 THEN now() END
       FROM generate_series(1, 20000) AS n`,
      [tenant],
    );
    await admin.query(
      `UPDATE jarvis.entities SET creation_ordinal = NULL
       WHERE tenant_id = $1 AND id IN (
         SELECT id FROM jarvis.entities
         WHERE tenant_id = $1 AND archived_at IS NULL
         ORDER BY creation_ordinal LIMIT $2
       )`,
      [tenant, legacyCount],
    );
    await admin.query(
      `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
       SELECT tenant_id, id, 'Listed' FROM jarvis.entities WHERE tenant_id = $1`,
      [tenant],
    );

    // Noise: other tenants sharing the same tables and indexes.
    for (const noiseTenant of noiseTenants) {
      await admin.query(
        `INSERT INTO jarvis.entities (tenant_id, id)
         SELECT $1, gen_random_uuid() FROM generate_series(1, 8000)`,
        [noiseTenant],
      );
      await admin.query(
        `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
         SELECT tenant_id, id, 'Listed' FROM jarvis.entities WHERE tenant_id = $1`,
        [noiseTenant],
      );
    }

    await admin.query("ANALYZE jarvis.entities, jarvis.tags");
    const statements: Statement[] = [];
    const adapter = new PostgresAdapter(
      recordStatements(rawRuntime, statements),
      async (token) => (token === "actor" ? actor : null),
    );
    const registry = new Registry();
    const listed = registry.tag("Listed");
    const ecs = createEcs({ registry, storage: adapter, guards: [] });
    const context = await adapter.authenticate("actor", tenant);
    statements.length = 0;
    const listedIds: string[] = [];
    await ecs.transaction(context, async (tx) => {
      await tx
        .query([listed])
        .limit(pageSize)
        .each(({ entity }) => {
          listedIds.push(entity.id);
        });
    });
    const plans = await explainReads(admin, tenant, actor, statements);

    return { tenant, actor, listedIds, plans };
  })();

  return fixturePromise;
}

/**
 * @intent Every statement the paged active-entities listing sends that reads
 * jarvis.entities does so through an index and never sorts: the creation-order
 * ORDER BY is satisfied by an index, so a tenant's whole entity set is not
 * sorted per page.
 * @guards Forward DB fix for index alignment: ordered listings must stay
 * index-ordered as a tenant grows (a Sort node means the page cost grows with
 * the tenant). Asserted on plan node types, not SQL text.
 */
void test("the paged listing reads entities through an index without sorting", async () => {
  const { plans } = await listingFixture();
  const touchingEntities = plans.filter((nodes) =>
    nodes.some((node) => node["Relation Name"] === "entities"),
  );
  assert.ok(
    touchingEntities.length > 0,
    "the listing must read jarvis.entities (otherwise this test proves nothing)",
  );

  for (const nodes of touchingEntities) {
    const types = nodes.map((node) => node["Node Type"] ?? "");
    assert.deepEqual(
      types.filter((type) => type.includes("Sort")),
      [],
      `listing must not sort: ${types.join(" > ")}`,
    );
    assert.ok(
      nodes.some(
        (node) =>
          (node["Node Type"] ?? "").startsWith("Index") &&
          node["Relation Name"] === "entities",
      ),
      `listing must read jarvis.entities through an index: ${types.join(" > ")}`,
    );
  }
});

/**
 * @intent The first page lists the legacy rows that have no creation ordinal
 * before any ordinal-bearing row, in id order, and skips archived entities.
 * @guards Legacy NULL-ordinal rows keep listing first after the ordering
 * index change, matching `ORDER BY creation_ordinal NULLS FIRST, id`.
 */
void test("legacy entities without an ordinal list first, in id order", async () => {
  const { tenant, listedIds } = await listingFixture();
  assert.equal(listedIds.length, pageSize);
  const firstPage = await admin.query<{
    id: string;
    creation_ordinal: string | null;
  }>(
    `SELECT id, creation_ordinal::text FROM jarvis.entities
     WHERE tenant_id = $1 AND archived_at IS NULL
     ORDER BY creation_ordinal ASC NULLS FIRST, id LIMIT $2`,
    [tenant, pageSize],
  );
  assert.deepEqual(
    listedIds,
    firstPage.rows.map((row) => row.id),
  );
  assert.ok(firstPage.rows.every((row) => row.creation_ordinal === null));
});
