import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Pool, type PoolClient } from "pg";
import { z } from "zod";
import {
  AccessError,
  createEcsEngine,
  defineSlice,
  pair,
  Registry,
} from "../src";
import { authorizeRead } from "../src/ecs/authorize-read";
import { createEcs, createPolicyEcs } from "../src/ecs/runtime";
import { postgresAdapter, PostgresAdapter } from "../src/postgres";
import {
  registerSecurityDefinitions,
  securityPermissionPath,
  securitySlice,
  securitySubjectPath,
  securityVocabulary,
  type SecurityFeature,
} from "../src/security-entry";
import { cleanupTenant } from "./tenant-cleanup";
import { explainReads, type PlanNode } from "./plan-fixture";
import { recordStatements, type Statement } from "./postgres-provenance";
import { recordFacts } from "./security-facts";
import { seedTenant, waitForSessions } from "./tenant-fixture";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const admin = new Pool({ connectionString: adminUrl, max: 4 });
const pools: Pool[] = [];
const tenants: string[] = [];

const itemsSlice = defineSlice({
  name: "items",
  permissions: [{ action: "items.read", label: "Read items" }],
  definitions: () => ({}),
});

/**
 * Open a runtime pool that the test (and the database) can identify.
 * @param max - Maximum connections.
 * @returns The pool and the application name its sessions report.
 */
function runtimePool(max = 8) {
  const applicationName = `perf-${randomUUID()}`;
  const pool = new Pool({
    connectionString: runtimeUrl,
    max,
    application_name: applicationName,
  });
  pools.push(pool);

  return { pool, applicationName };
}

after(async () => {
  await cleanupTenant(admin, tenants);

  await Promise.all([...pools.map((pool) => pool.end()), admin.end()]);
});

/**
 * Seed a tenant that is removed again when the file finishes.
 * @param options - Permissions and features for the tenant's actor.
 * @returns The tenant and actor.
 */
async function ownedTenant(options: {
  permissions?: string[];
  features?: string[];
}) {
  const seeded = await seedTenant(admin, options);
  tenants.push(seeded.tenant);

  return seeded;
}

type Bulk = Readonly<{
  tenant: string;
  actor: string;
  /** Actor holding a single grant, to compare grant-count independence. */
  sparseActor: string;
  hub: string;
}>;

let bulkPromise: Promise<Bulk> | undefined;

/**
 * Seed a 10k-entity tenant with tags, components, edges, ChildOf children and
 * grants, then ANALYZE so plan choice reflects the data.
 * @returns The tenant, its actors and the hub entity.
 */
function bulkTenant(): Promise<Bulk> {
  bulkPromise ??= (async () => {
    const { tenant, actor } = await ownedTenant({
      permissions: ["bulk.read"],
      features: ["bulk.enabled"],
    });
    const sparseActor = randomUUID();
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,ARRAY['bulk.read'])",
      [tenant, sparseActor],
    );
    const hub = randomUUID();
    const entityIds: string[] = [hub];

    for (let i = 0; i < 9999; i++) {
      entityIds.push(randomUUID());
    }

    const parentIds = entityIds.map((_, index) =>
      index >= 1 && index <= 50 ? hub : null,
    );
    await admin.query(
      `INSERT INTO jarvis.entities (tenant_id, id, parent_id)
       SELECT $1, u.id, u.parent_id
       FROM unnest($2::uuid[], $3::uuid[]) AS u(id, parent_id)`,
      [tenant, entityIds, parentIds],
    );
    await admin.query(
      `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
       SELECT $1, u.id, 'Bulk' FROM unnest($2::uuid[]) AS u(id)`,
      [tenant, entityIds],
    );
    await admin.query(
      `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
       SELECT $1, u.id, 'Rare' FROM unnest($2::uuid[]) AS u(id)`,
      [tenant, entityIds.slice(1, 6)],
    );
    await admin.query(
      `INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
       SELECT $1, u.id, 'Score', to_jsonb(u.ord)
       FROM unnest($2::uuid[]) WITH ORDINALITY AS u(id, ord)`,
      [tenant, entityIds.slice(1, 16)],
    );
    await admin.query(
      `INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
       SELECT $1, u.id, 'Noise', to_jsonb(u.ord)
       FROM unnest($2::uuid[]) WITH ORDINALITY AS u(id, ord)`,
      [tenant, entityIds.slice(100, 1100)],
    );
    await admin.query(
      `INSERT INTO jarvis.edges (tenant_id, source, relationship, target)
       SELECT $1, u.id, 'Linked', $3 FROM unnest($2::uuid[]) AS u(id)`,
      [tenant, entityIds.slice(100, 108), hub],
    );
    await admin.query(
      `INSERT INTO jarvis.resource_grants (tenant_id, actor_id, resource_id, permission)
       SELECT $1, $2, u.id, 'bulk.read' FROM unnest($3::uuid[]) AS u(id)`,
      [tenant, actor, entityIds.slice(200, 210)],
    );
    await admin.query(
      `INSERT INTO jarvis.resource_grants (tenant_id, actor_id, resource_id, permission)
       VALUES ($1, $2, $3, 'bulk.read')`,
      [tenant, sparseActor, entityIds[200]],
    );
    await admin.query(
      "ANALYZE jarvis.entities, jarvis.tags, jarvis.components, jarvis.edges, jarvis.pair_values, jarvis.resource_grants",
    );

    return { tenant, actor, sparseActor, hub };
  })();

  return bulkPromise;
}

/**
 * Open a recording ECS and policy ECS over the bulk tenant.
 * @param bulk - The seeded bulk tenant.
 * @returns Facades, a verified context for each actor and the statement log.
 */
async function openBulk(bulk: Bulk) {
  const { pool } = runtimePool(4);
  const statements: Statement[] = [];
  const adapter = new PostgresAdapter(
    recordStatements(pool, statements),
    async (token) =>
      token === "actor"
        ? bulk.actor
        : token === "sparse"
          ? bulk.sparseActor
          : null,
  );
  const registry = new Registry();
  const definitions = {
    bulk: registry.tag("Bulk"),
    rare: registry.tag("Rare"),
    linked: registry.relationship("Linked"),
    score: registry.component("Score", z.number(), {
      description: "entity score",
      secondUse: "ranking score",
    }),
  };
  const ecs = createEcs({ registry, storage: adapter, guards: [] });
  const policy = createPolicyEcs({ registry, storage: adapter, guards: [] });

  return {
    registry,
    definitions,
    ecs,
    authorizedBulk: policy.readQuery({
      permission: "bulk.read",
      feature: "bulk.enabled",
      terms: [definitions.bulk],
    }),
    context: await adapter.authenticate("actor", bulk.tenant),
    sparseContext: await adapter.authenticate("sparse", bulk.tenant),
    statements,
  };
}

const bulkCases: ReadonlyArray<{
  label: string;
  expected: number;
  run: (
    f: Awaited<ReturnType<typeof openBulk>>,
    hub: string,
  ) => Promise<string[]>;
}> = [
  {
    label: "a selective tag",
    expected: 5,
    run: async (f) => {
      const ids: string[] = [];
      await f.ecs.transaction(f.context, async (tx) => {
        await tx.query([f.definitions.rare]).each(({ entity }) => {
          ids.push(entity.id);
        });
      });

      return ids;
    },
  },
  {
    label: "a selective component over a bulk tag",
    expected: 15,
    run: async (f) => {
      const ids: string[] = [];
      await f.ecs.transaction(f.context, async (tx) => {
        await tx
          .query([f.definitions.bulk, f.definitions.score])
          .each(({ entity }) => {
            ids.push(entity.id);
          });
      });

      return ids;
    },
  },
  {
    label: "a concrete relationship over a bulk tag",
    expected: 8,
    run: async (f, hub) => {
      const ids: string[] = [];
      await f.ecs.transaction(f.context, async (tx) => {
        await tx
          .query([f.definitions.bulk, pair(f.definitions.linked, hub)])
          .each(({ entity }) => {
            ids.push(entity.id);
          });
      });

      return ids;
    },
  },
  {
    label: "a concrete ChildOf over a bulk tag",
    expected: 50,
    run: async (f, hub) => {
      const ids: string[] = [];
      await f.ecs.transaction(f.context, async (tx) => {
        await tx
          .query([f.definitions.bulk, pair(f.registry.childOf, hub)])
          .each(({ entity }) => {
            ids.push(entity.id);
          });
      });

      return ids;
    },
  },
  {
    label: "an authorized read with grant pushdown",
    expected: 10,
    run: async (f) =>
      (await authorizeRead(f.context, f.authorizedBulk)).map(({ id }) => id),
  },
];

/**
 * Assert that no plan scans the whole entities table and that the run read
 * through at least one index.
 * @param plans - Plans of every SELECT the run sent.
 * @param label - Description for failure messages.
 */
function assertIndexedPlans(plans: PlanNode[][], label: string) {
  const nodes = plans.flat();
  const seq = nodes.filter(
    (node) =>
      node["Node Type"] === "Seq Scan" && node["Relation Name"] === "entities",
  );
  assert.equal(
    seq.length,
    0,
    `${label} sequentially scanned jarvis.entities: ${JSON.stringify(nodes)}`,
  );
  assert.ok(
    nodes.some((node) => (node["Node Type"] ?? "").includes("Index")),
    `${label} expected at least one index scan: ${JSON.stringify(nodes)}`,
  );
}

for (const item of bulkCases) {
  /**
   * @intent On a 10k-entity tenant, running this query shape returns exactly
   * the expected entities and none of the SELECTs it sends scans jarvis.entities
   * sequentially; at least one reads through an index.
   * @guards Selective tags, components, relationships, ChildOf pairs and grant
   * pushdown must use the inverted indexes, not a tenant-wide scan (perf audit);
   * asserted on EXPLAIN plan node types.
   */
  void test(`${item.label} returns ${item.expected} rows through indexes on a 10k-entity tenant`, async () => {
    const bulk = await bulkTenant();
    const f = await openBulk(bulk);
    const ids = await item.run(f, bulk.hub);
    assert.equal(ids.length, item.expected);
    assertIndexedPlans(
      await explainReads(admin, bulk.tenant, bulk.actor, f.statements),
      item.label,
    );
  });
}

/**
 * @intent An authorized read costs the same number of driver round trips for an
 * actor with ten grants as for an actor with one, so grants are filtered inside
 * the query rather than checked entity by entity.
 * @guards No N+1 hasResourceAccess loop in authorizeRead (perf audit).
 */
void test("authorized reads do not issue a round trip per granted entity", async () => {
  const bulk = await bulkTenant();
  const many = await openBulk(bulk);
  await authorizeRead(many.context, many.authorizedBulk);
  const sparse = await openBulk(bulk);
  const rows = await authorizeRead(sparse.sparseContext, sparse.authorizedBulk);
  assert.equal(rows.length, 1);
  assert.ok(
    many.statements.length <= sparse.statements.length,
    `10 grants cost ${many.statements.length} statements, 1 grant costs ${sparse.statements.length}`,
  );
});

type StatementTenant = Awaited<ReturnType<typeof statementTenant>>;

/**
 * Seed a security graph with `roles` roles (two permissions each; the first half
 * of the roles are received directly, the rest through cohorts) in a fresh tenant,
 * and compose the security engine over a recording pool.
 * @param roles - Number of security roles.
 * @returns The engine security slice, the actor, context and the statement log.
 */
async function statementTenant(roles: number) {
  const { tenant, actor } = await ownedTenant({
    permissions: ["security.preview", "security.configure"],
    features: ["security.enabled"],
  });
  const { pool } = runtimePool(4);
  const statements: Statement[] = [];
  const verify = async (token: string) => (token === "actor" ? actor : null);
  const engine = createEcsEngine({
    storage: postgresAdapter(recordStatements(pool, statements), verify),
    vocabulary: securityVocabulary,
    modules: [itemsSlice, securitySlice],
  }).seal();
  const security = engine.slice<SecurityFeature>("security");

  if (!security) {
    throw new Error("security slice missing from engine");
  }

  const seedAdapter = new PostgresAdapter(pool, verify);
  const registry = new Registry();
  const secDefs = registerSecurityDefinitions(registry);
  const seedEcs = createEcs({ registry, storage: seedAdapter, guards: [] });
  const seedContext = await seedAdapter.authenticate("actor", tenant);

  const subjectId = await seedEcs.transaction(seedContext, async (tx) => {
    const subject = await tx.entity(securitySubjectPath(actor));
    await subject.add(secDefs.subject);
    await subject.set(secDefs.state, "active");
    await recordFacts(tx, secDefs, actor, { department: "eng" });
    const perms = [];

    for (let i = 0; i < roles * 2; i++) {
      const action = i === 0 ? "items.read" : `perm.action.a${i}`;
      const p = await tx.entity(securityPermissionPath(action));
      await p.add(secDefs.permission);
      await p.set(secDefs.action, action);
      perms.push(p);
    }

    const direct = Math.ceil(roles / 2);

    for (let r = 0; r < roles; r++) {
      const role = await tx.entity(`role-${r}`);
      const firstPerm = perms[r * 2];
      const secondPerm = perms[r * 2 + 1];

      if (!firstPerm || !secondPerm) {
        throw new Error("missing permission fixture");
      }

      await role.add(secDefs.role);
      await role.add(secDefs.grants, firstPerm);
      await role.add(secDefs.grants, secondPerm);

      if (r < direct) {
        await subject.add(secDefs.receives, role);
      } else {
        const cohort = await tx.entity(`cohort-${r}`);
        await cohort.add(secDefs.cohort);
        await cohort.set(secDefs.policy, [
          {
            key: `r-${r}`,
            when: "all",
            criteria: [
              { field: "department", operator: "equals", value: "eng" },
            ],
            then: "include",
          },
        ]);
        await cohort.add(secDefs.assigns, role);
      }
    }

    return subject.id;
  });
  await admin.query(
    `INSERT INTO jarvis.resource_grants (tenant_id, actor_id, resource_id, permission)
     VALUES ($1,$2,$3,'security.preview')`,
    [tenant, actor, subjectId],
  );

  return {
    tenant,
    actor,
    statements,
    security,
    context: await engine.authenticate("actor", tenant),
  };
}

/**
 * @intent Explaining a subject's permissions returns every granted action and
 * costs no more driver round trips for ten roles than for two.
 * @guards explainPermissions must batch role, permission and cohort loading
 * instead of walking the graph one query at a time (N+1).
 */
void test("explaining permissions costs no more round trips with more roles", async () => {
  const small = await statementTenant(2);
  const large = await statementTenant(10);

  /**
   * Explain the actor's permissions and report the round trips it took.
   * @param f - Seeded tenant.
   * @param roles - Number of roles seeded for the actor.
   * @returns The number of statements the explain sent.
   */
  async function explain(f: StatementTenant, roles: number) {
    f.statements.length = 0;
    const decision = await f.security.subjects.tryExplain(f.context, f.actor);
    assert.equal(decision.permissions.size, roles * 2);

    return f.statements.length;
  }

  const smallCost = await explain(small, 2);
  const largeCost = await explain(large, 10);
  assert.ok(
    largeCost <= smallCost,
    `10 roles cost ${largeCost} statements, 2 roles cost ${smallCost}`,
  );
});

/**
 * @intent Listing the roles and the cohorts of a tenant costs at most one driver round trip more per extra row than a smaller tenant's (the grant lookup the engine offers one row at a time), never two or more, and listing who holds an action costs no more for ten roles than for two.
 * @guards The read models of U9 must batch their loads (one `loadMany` per page) and decide visibility with the single grant lookup per examined row, instead of loading each row on its own (N+1); the holder list also inherits the explain test's bound.
 */
void test("listing roles, cohorts and holders adds at most one round trip per extra row", async () => {
  const small = await statementTenant(2);
  const large = await statementTenant(10);
  const lists: Record<
    string,
    Readonly<{
      list: (f: StatementTenant) => Promise<unknown>;
      /** How many more rows the large tenant has to examine than the small one. */
      extraRows: number;
    }>
  > = {
    roles: {
      list: (f) => f.security.roles.tryQuery(f.context, { limit: 100 }),
      extraRows: 8,
    },
    cohorts: {
      list: (f) => f.security.cohorts.tryQuery(f.context, { limit: 100 }),
      extraRows: 4,
    },
    holders: {
      list: (f) =>
        f.security.holders.tryQuery(f.context, "items.read", {
          limit: 100,
        }),
      extraRows: 0,
    },
  };

  for (const [name, { list, extraRows }] of Object.entries(lists)) {
    const costs: number[] = [];

    for (const f of [small, large]) {
      f.statements.length = 0;
      await list(f);
      costs.push(f.statements.length);
    }

    assert.ok(
      (costs[1] ?? Infinity) <= (costs[0] ?? 0) + extraRows,
      `${name}: the large tenant cost ${costs[1]} statements, the small one ${costs[0]}, for ${extraRows} more rows`,
    );
  }
});

type Race = Readonly<{
  tenant: string;
  actor: string;
  applicationName: string;
  security: SecurityFeature;
  ecs: ReturnType<typeof createEcs>;
  rawContext: Awaited<ReturnType<PostgresAdapter["authenticate"]>>;
  context: Awaited<
    ReturnType<ReturnType<typeof createEcsEngine>["authenticate"]>
  >;
  roleId: string;
}>;

/**
 * Seed a delegated role in a fresh tenant and compose the security engine over
 * a pool whose sessions the database can name.
 * @returns The race fixture.
 */
async function raceTenant(): Promise<Race> {
  const { tenant, actor } = await ownedTenant({
    permissions: ["security.configure", "security.preview"],
    features: ["security.enabled"],
  });
  const { pool, applicationName } = runtimePool(16);
  const verify = async (token: string) => (token === "actor" ? actor : null);
  const adapter = new PostgresAdapter(pool, verify);
  const engine = createEcsEngine({
    storage: postgresAdapter(pool, verify),
    vocabulary: securityVocabulary,
    modules: [itemsSlice, securitySlice],
  }).seal();
  const security = engine.slice<SecurityFeature>("security");

  if (!security) {
    throw new Error("security slice missing from engine");
  }

  const registry = new Registry();
  const secDefs = registerSecurityDefinitions(registry);
  const ecs = createEcs({ registry, storage: adapter, guards: [] });
  const context = await engine.authenticate("actor", tenant);
  const rawContext = await adapter.authenticate("actor", tenant);
  const roleId = await ecs.transaction(rawContext, async (tx) => {
    const adminSubject = await tx.entity(securitySubjectPath(actor));
    await adminSubject.add(secDefs.subject);
    await adminSubject.set(secDefs.state, "active");
    const perm = await tx.entity(securityPermissionPath("items.read"));
    await perm.add(secDefs.permission);
    await perm.set(secDefs.action, "items.read");
    await adminSubject.add(secDefs.delegates, perm);
    const role = await tx.entity("ConcurrentRole");
    await role.add(secDefs.role);
    await role.add(secDefs.grants, perm);
    await role.set(secDefs.version, 0);

    return role.id;
  });
  await admin.query(
    `INSERT INTO jarvis.resource_grants (tenant_id, actor_id, resource_id, permission)
     VALUES ($1::uuid, $2::uuid, $3::uuid, 'security.configure')`,
    [tenant, actor, roleId],
  );

  return {
    tenant,
    actor,
    applicationName,
    security,
    ecs,
    rawContext,
    context,
    roleId,
  };
}

/**
 * Hold a row lock on one entity from an owner connection so racers queue behind
 * it, run the racers, wait until the database reports all of them blocked, then
 * release the lock.
 * @param f - Race fixture.
 * @param entityId - Entity whose row lock the racers contend on.
 * @param racers - Number of racers that must be observed blocked.
 * @param start - Starts every racer (not awaited until after release).
 * @returns The racers' settled outcomes.
 */
async function raceBehindLock<T>(
  f: Race,
  entityId: string,
  racers: number,
  start: () => Promise<T>[],
) {
  const blocker: PoolClient = await admin.connect();

  try {
    await blocker.query("BEGIN");
    await blocker.query(
      "SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND id=$2 FOR NO KEY UPDATE",
      [f.tenant, entityId],
    );
    const running = Promise.allSettled(start());
    await waitForSessions(admin, f.applicationName, racers, "lock-wait");
    await blocker.query("COMMIT");

    return await running;
  } finally {
    await blocker.query("ROLLBACK").catch(() => undefined);
    blocker.release();
  }
}

/**
 * @intent Five role saves carrying version 0, all observed queued behind one row
 * lock, commit exactly one winner; the other four fail with stale_version.
 * @guards Optimistic concurrency on security role edits (lost updates to the
 * role's granted actions are rejected).
 */
void test("five concurrent same-version role saves leave one winner", async () => {
  const f = await raceTenant();
  const results = await raceBehindLock(f, f.roleId, 5, () =>
    Array.from({ length: 5 }, () =>
      f.security.roles.trySave(
        f.context,
        { roleId: f.roleId, version: 0, actions: ["items.read"] },
        randomUUID(),
      ),
    ),
  );
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  const lost = results.filter((r) => r.status === "rejected");
  assert.equal(lost.length, 4);

  for (const loss of lost) {
    assert.ok(loss.reason instanceof AccessError);
    assert.equal(loss.reason.message, "stale_version");
  }
});

/**
 * @intent Six transactions asking for one new scoped name, all observed blocked
 * inside Postgres behind another session's uncommitted row of that name,
 * converge on that session's entity once it commits, with no conflict error.
 * @guards READ COMMITTED name-or-create converges on the committed identity
 * instead of surfacing a StorageConflict or creating duplicates.
 */
void test("six concurrent creates of one scoped name converge on the committed entity", async () => {
  const f = await raceTenant();
  const name = `Converged-${randomUUID()}`;
  const winner = randomUUID();
  const blocker = await admin.connect();

  try {
    await blocker.query("BEGIN");
    await blocker.query(
      "INSERT INTO jarvis.entities (tenant_id, id, name) VALUES ($1,$2,$3)",
      [f.tenant, winner, name],
    );
    const racers = Promise.all(
      Array.from({ length: 6 }, () =>
        f.ecs.transaction(
          f.rawContext,
          async (tx) => (await tx.entity(name)).id,
        ),
      ),
    );
    await waitForSessions(admin, f.applicationName, 6, "lock-wait");
    await blocker.query("COMMIT");
    assert.deepEqual(new Set(await racers), new Set([winner]));
  } finally {
    await blocker.query("ROLLBACK").catch(() => undefined);
    blocker.release();
  }
});

/**
 * @intent Six publishes to a view whose first event another session is still
 * inserting, all observed queued behind that uncommitted row inside Postgres,
 * land as positions 2..7 after it with no gaps, each `previous` equal to the
 * prior event's value.
 * @guards Per-view stream positions stay contiguous and the previous-value
 * chain stays intact when publishers race the creation of a view (the
 * ON CONFLICT path that must read its predecessor from the journal).
 */
void test("racing publishes to a new view keep positions contiguous and previous values chained", async () => {
  const f = await raceTenant();
  const view = `concurrent.view:${randomUUID()}`;
  const blocker = await admin.connect();

  try {
    await blocker.query("BEGIN");
    await blocker.query(
      "INSERT INTO jarvis.stream_views (tenant_id,view_key,value,position,replay_floor) VALUES ($1,$2,$3::jsonb,1,0)",
      [f.tenant, view, JSON.stringify({ seq: -1 })],
    );
    await blocker.query(
      "INSERT INTO jarvis.stream_events (tenant_id,view_key,position,previous,value) VALUES ($1,$2,1,NULL,$3::jsonb)",
      [f.tenant, view, JSON.stringify({ seq: -1 })],
    );
    const racers = Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        f.ecs.transaction(f.rawContext, async (tx) => {
          await tx.publishView(view, { seq: i });
        }),
      ),
    );
    await waitForSessions(admin, f.applicationName, 6, "lock-wait");
    await blocker.query("COMMIT");
    await racers;
  } finally {
    await blocker.query("ROLLBACK").catch(() => undefined);
    blocker.release();
  }

  const rows = await admin.query<{
    position: string;
    previous: unknown;
    value: unknown;
  }>(
    "SELECT position, previous, value FROM jarvis.stream_events WHERE tenant_id=$1 AND view_key=$2 ORDER BY position",
    [f.tenant, view],
  );
  assert.equal(rows.rowCount, 7);
  assert.equal(rows.rows[0]?.previous, null);

  for (let i = 1; i < rows.rows.length; i++) {
    assert.equal(Number(rows.rows[i]?.position), i + 1);
    assert.deepEqual(rows.rows[i]?.previous, rows.rows[i - 1]?.value);
  }
});
