import { cleanupTenant } from "./tenant-cleanup";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Pool } from "pg";
import { z } from "zod";
import { Registry, Wildcard } from "../src";
import { createEcs } from "../src/ecs/runtime";
import { PostgresAdapter } from "../src/postgres/adapter";
import { createSession } from "../src/ecs/session";
import { unwrapCapability } from "../src/ecs/transaction-capability";
import { internalReadsOf } from "../src/ecs/transaction-internals";
import type { Transaction } from "../src/ecs/transaction";
import { recordStatements } from "./postgres-provenance";
import type { Statement } from "./postgres-provenance";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const actor = randomUUID();
const rawPool = new Pool({ connectionString: runtimeUrl, max: 4 });
const statements: Statement[] = [];
const pool = recordStatements(rawPool, statements);
const admin = new Pool({ connectionString: adminUrl, max: 2 });
const adapter = new PostgresAdapter(pool, async () => actor);
const tenants: string[] = [];
const meta = { description: "test value", secondUse: "another test value" };

after(async () => {
  await cleanupTenant(admin, tenants);
  await rawPool.end();
  await admin.end();
});

/**
 * Seed a tenant membership and open a verified context for it.
 * @returns The tenant id and its adapter-issued context.
 */
async function openTenant() {
  const tenant = randomUUID();
  tenants.push(tenant);
  await admin.query("INSERT INTO jarvis.memberships VALUES ($1,$2,'{}')", [
    tenant,
    actor,
  ]);
  return { tenant, context: await adapter.authenticate("valid", tenant) };
}

/** Grant the actor `read` on resources, as the SQL push-down sees grants. */
async function grantRead(tenant: string, ids: readonly string[]) {
  for (const id of ids) {
    await admin.query(
      "INSERT INTO jarvis.resource_grants (tenant_id,actor_id,resource_id,permission) VALUES ($1,$2,$3,'read')",
      [tenant, actor, id],
    );
  }
}

/** Registry with an inheritable string, a pair component, a tag and a relationship. */
function fixture() {
  const registry = new Registry();
  const Inh = registry.component("Inh", z.string(), meta);
  registry.setInheritance(Inh, "inherit");
  const Amount = registry.component("Amount", z.number(), meta);
  const Owns = registry.relationship("Owns");
  const Base = registry.tag("Base");
  const ecs = createEcs({ registry, storage: adapter, guards: [] });
  return { registry, Inh, Amount, Owns, Base, ecs };
}

function raw(tx: object): Transaction {
  const unwrapped = unwrapCapability(tx);

  if (!unwrapped) {
    throw new Error("expected an unwrapped transaction");
  }

  return unwrapped;
}

/**
 * @intent Under SQL grant push-down a wildcard pair get, pairs() and wildcard has() answer only from targets the actor holds a grant on, and a subject without a grant reads as having nothing.
 * @guards D7 on Postgres: grant push-down filtered the query's entity but never its wildcard targets, and wildcard get bypassed the filter entirely.
 */
void test("grant push-down hides unreadable wildcard targets and subjects", async () => {
  const { Amount, Owns, ecs } = fixture();
  const { tenant, context } = await openTenant();
  const ids = await ecs.transaction(context, async (tx) => {
    const shown = await tx.entity();
    const hidden = await tx.entity();
    const source = await tx.entity();
    const stranger = await tx.entity();
    await source.set(Amount, hidden, 1);
    await source.set(Amount, shown, 2);
    await source.add(Owns, hidden);
    await stranger.add(Owns, shown);
    await stranger.set(Amount, shown, 3);
    return {
      shown: shown.id,
      hidden: hidden.id,
      source: source.id,
      stranger: stranger.id,
    };
  });
  await grantRead(tenant, [ids.shown, ids.source]);

  await ecs.transaction(context, async (tx) => {
    // Handles are issued before the filter: once it is installed a hidden entity cannot be
    // resolved by id at all (it reads as missing, D7).
    const source = await tx.entityById(ids.source);
    const stranger = await tx.entityById(ids.stranger);
    const readable = new Set([ids.shown, ids.source]);
    const pushed = raw(tx).restrictGrantPermission("read", async (id) =>
      readable.has(id),
    );

    assert.equal(pushed, true);
    assert.equal(await source.get(Amount, Wildcard), 2);
    assert.deepEqual(
      (await source.pairs(Amount)).map(({ target }) => target.id),
      [ids.shown],
    );
    assert.equal(
      await source.has(Owns, Wildcard),
      false,
      "only a hidden target",
    );
    assert.equal(await source.has(Amount, Wildcard), true);
    assert.deepEqual(await source.targets(Owns), []);
    assert.equal(await stranger.get(Amount, Wildcard), undefined);
    assert.equal(await stranger.has(Owns, Wildcard), false);
    assert.deepEqual(await stranger.targets(Owns), []);
  });
});

/**
 * @intent A wildcard query under SQL grant push-down returns no row for a target the actor cannot read, even though the SQL already filtered the row's entity, and an aggregate over the same terms counts exactly the rows the query returns.
 * @guards D7 on Postgres: the push-down skipped the JS filter entirely, so a hidden wildcard target still produced a row, and the SQL aggregate counted what each() hid.
 */
void test("grant push-down drops query rows and counts with an unreadable wildcard target", async () => {
  const { Owns, ecs } = fixture();
  const { tenant, context } = await openTenant();
  const ids = await ecs.transaction(context, async (tx) => {
    const shown = await tx.entity();
    const hidden = await tx.entity();
    const source = await tx.entity();
    await source.add(Owns, hidden);
    await source.add(Owns, shown);
    return { shown: shown.id, hidden: hidden.id, source: source.id };
  });
  await grantRead(tenant, [ids.shown, ids.source]);

  await ecs.transaction(context, async (tx) => {
    const readable = new Set([ids.shown, ids.source]);
    raw(tx).restrictGrantPermission("read", async (id) => readable.has(id));
    const query = tx.query([tx.pair(Owns, Wildcard)]);
    const seen: [string, string | undefined][] = [];
    await query.each(({ entity, fields }) => {
      seen.push([entity.id, fields[0]?.target?.id]);
    });

    assert.deepEqual(seen, [[ids.source, ids.shown]]);
    assert.equal(await query.count(), seen.length);
  });
});

/**
 * @intent A Session flush that creates an entity, tags another and destructs a third commits cleanly when the destruct guard queries storage, and that guard sees the creations and tags of the same flush.
 * @guards D3 prefix flush on Postgres: a flush that forgot what it had written would replay its creations when the destruct phase's guard read (a unique violation that aborts the commit).
 */
void test("a flush with a querying destruct guard commits without replaying its writes", async () => {
  const registry = new Registry();
  const Tagged = registry.tag("Tagged");
  const seen: number[] = [];
  const ecs = createEcs({
    registry,
    storage: adapter,
    guards: [
      async (_context, mutation, tx) => {
        if (mutation.type === "destruct") {
          seen.push(await tx.query([Tagged]).count());
        }
      },
    ],
  });
  const { context } = await openTenant();
  const existing = await ecs.transaction(context, async (tx) => ({
    keep: (await tx.entity()).id,
    drop: (await tx.entity()).id,
  }));

  const created = await ecs.transaction(context, async (tx) => {
    const session = createSession(tx);
    const keep = await session.load(existing.keep);
    const drop = await session.load(existing.drop);
    const fresh = session.create();
    fresh.add(Tagged);
    keep.add(Tagged);
    drop.destruct();
    await session.flush();
    return fresh.id;
  });

  assert.deepEqual(
    seen,
    [2],
    "the guard saw both tags written earlier in the flush",
  );
  await ecs.transaction(context, async (tx) => {
    assert.equal(await tx.entityExists(created), true);
    assert.equal(await tx.entityExists(existing.drop), false);
    assert.equal(await (await tx.entityById(existing.keep)).has(Tagged), true);
  });
});

/**
 * @intent With IsA edges added newest-first, an inherited query field resolves from the first base in creation order and its grand-base (Flecs pre-order), the same answer the direct read gives, not from the nearest or the first-added base.
 * @guards D7: the SQL traversal used to pick the nearest ancestor by hop count; the characterization diamond adds edges in creation order and so cannot tell creation order from insertion order.
 */
void test("the SQL traversal is depth-first in creation order", async () => {
  const { Inh, Base, registry, ecs } = fixture();
  const { context } = await openTenant();
  const make = () =>
    ecs.transaction(context, async (tx) => (await tx.entity()).id);
  const [a, b, c, d] = [await make(), await make(), await make(), await make()];
  await ecs.transaction(context, async (tx) => {
    const ea = await tx.entityById(a);
    const eb = await tx.entityById(b);
    const ec = await tx.entityById(c);
    const ed = await tx.entityById(d);

    await ea.set(Inh, "fromA");
    await ec.set(Inh, "fromC");
    await eb.add(registry.isA, ea);
    await ec.add(registry.isA, ea);
    await ed.add(registry.isA, ec);
    await ed.add(registry.isA, eb);
    await ed.add(Base);
  });

  await ecs.transaction(context, async (tx) => {
    const rows: unknown[] = [];
    await tx.query([Base, Inh]).each(({ entity, fields }) => {
      rows.push([entity.id, fields[1]?.value, fields[1]?.source?.id]);
    });

    assert.deepEqual(rows, [[d, "fromA", a]]);
    assert.equal(await (await tx.entityById(d)).get(Inh), "fromA");
  });
});

/**
 * @intent Under SQL grant push-down an unreadable base ends its branch inside the traversal: the walk skips the hidden first base and its grand-base and answers from the next readable branch, and with every branch hidden the required field is absent.
 * @guards D7 "an unreadable base ends its branch": the grant check used to apply only to the chosen ancestor, so a hidden nearest base hid a readable one behind another branch.
 */
void test("the SQL traversal prunes unreadable bases", async () => {
  const { Inh, Base, registry, ecs } = fixture();
  const { tenant, context } = await openTenant();
  const make = () =>
    ecs.transaction(context, async (tx) => (await tx.entity()).id);
  const [a, b, c, d] = [await make(), await make(), await make(), await make()];
  await ecs.transaction(context, async (tx) => {
    const ea = await tx.entityById(a);
    const eb = await tx.entityById(b);
    const ec = await tx.entityById(c);
    const ed = await tx.entityById(d);

    await ea.set(Inh, "fromA");
    await ec.set(Inh, "fromC");
    await eb.add(registry.isA, ea);
    await ec.add(registry.isA, ea);
    await ed.add(registry.isA, eb);
    await ed.add(registry.isA, ec);
    await ed.add(Base);
  });
  await grantRead(tenant, [d, c, a]);

  const read = (readable: readonly string[]) =>
    ecs.transaction(context, async (tx) => {
      raw(tx).restrictGrantPermission("read", async (id) =>
        readable.includes(id),
      );
      const found: unknown[] = [];
      await tx.query([Base, Inh]).each(({ entity, fields }) => {
        found.push([entity.id, fields[1]?.value, fields[1]?.source?.id]);
      });
      return found;
    });

  assert.deepEqual(
    await read([d, c, a]),
    [[d, "fromC", c]],
    "b hidden: its branch (and a behind it) ends, c answers",
  );
  await admin.query(
    "DELETE FROM jarvis.resource_grants WHERE tenant_id=$1 AND resource_id=ANY($2::uuid[])",
    [tenant, [c, a]],
  );
  assert.deepEqual(
    await read([d]),
    [],
    "every base hidden: the field is absent",
  );
});

/**
 * @intent The traversal query stays index-driven on a seeded tenant with noise, both open and under grant push-down (where every hop also checks resource_grants): no sequential scan of edges, entities, tags or resource_grants anywhere in the plan, and the edges table is read through an index.
 * @guards D7 traversal change: ordering by the creation-ordinal route (not hop count) must not turn the recursive walk into a scan of the tenant.
 */
void test("the depth-first traversal plan is index-driven", async () => {
  const { Inh, Base, ecs } = fixture();
  const { tenant, context } = await openTenant();
  const noise = [randomUUID(), randomUUID()];

  const seed = await admin.connect();

  try {
    await seed.query(
      `INSERT INTO jarvis.entities (tenant_id, id)
       SELECT $1, gen_random_uuid() FROM generate_series(1, 6000)`,
      [tenant],
    );
    await seed.query(
      `CREATE TEMP TABLE seeded AS
         SELECT id, row_number() OVER (ORDER BY creation_ordinal) AS n
         FROM jarvis.entities WHERE tenant_id = $1`,
      [tenant],
    );
    // Entities 1..40 are roots, 41..400 prototypes (each IsA one root), 401..6000 instances
    // (each IsA one prototype); only the roots carry the inheritable value, and only some
    // instances carry the marker tag.
    await seed.query(
      `INSERT INTO jarvis.edges (tenant_id, source, relationship, target)
       SELECT $1, s.id, 'IsA', p.id FROM seeded s JOIN seeded p
         ON p.n = 1 + (s.n % 40) WHERE s.n BETWEEN 41 AND 400`,
      [tenant],
    );
    await seed.query(
      `INSERT INTO jarvis.edges (tenant_id, source, relationship, target)
       SELECT $1, s.id, 'IsA', p.id FROM seeded s JOIN seeded p
         ON p.n = 41 + (s.n % 360) WHERE s.n > 400`,
      [tenant],
    );
    await seed.query(
      `INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
       SELECT $1, id, 'Inh', '"root"'::jsonb FROM seeded WHERE n <= 40`,
      [tenant],
    );
    await seed.query(
      `INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
       SELECT $1, id, 'Other', '1'::jsonb FROM seeded`,
      [tenant],
    );
    await seed.query(
      `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
       SELECT $1, id, 'Base' FROM seeded WHERE n > 5000 AND n % 37 = 0`,
      [tenant],
    );
  } finally {
    seed.release();
  }

  tenants.push(...noise);

  for (const other of noise) {
    await admin.query(
      `INSERT INTO jarvis.entities (tenant_id, id)
       SELECT $1, gen_random_uuid() FROM generate_series(1, 6000)`,
      [other],
    );
    await admin.query(
      `INSERT INTO jarvis.tags (tenant_id, entity_id, name)
       SELECT tenant_id, id, 'Base' FROM jarvis.entities WHERE tenant_id = $1`,
      [other],
    );
    await admin.query(
      `INSERT INTO jarvis.components (tenant_id, entity_id, name, value)
       SELECT tenant_id, id, 'Inh', '"noise"'::jsonb FROM jarvis.entities WHERE tenant_id = $1`,
      [other],
    );
  }

  await admin.query(
    `INSERT INTO jarvis.resource_grants (tenant_id, actor_id, resource_id, permission)
     SELECT tenant_id, $2, id, 'read' FROM jarvis.entities WHERE tenant_id = $1`,
    [tenant, actor],
  );
  await admin.query(
    "ANALYZE jarvis.entities, jarvis.edges, jarvis.tags, jarvis.components, jarvis.resource_grants",
  );

  const planOf = async (restrict: boolean) => {
    statements.length = 0;
    const found: string[] = [];
    await ecs.transaction(context, async (tx) => {
      if (restrict) {
        raw(tx).restrictGrantPermission("read", async () => true);
      }

      await tx.query([Base, Inh]).each(({ entity }) => {
        found.push(entity.id);
      });
    });
    assert.ok(
      found.length > 0,
      "the seeded instances inherit through two hops",
    );
    // Select (not assert on) the statement to EXPLAIN: the recursive IsA walk.
    const query = statements
      .filter(({ text }) => /WITH\s+RECURSIVE/i.test(text))
      .at(-1);
    assert.ok(query, "the traversal statement was recorded");
    return explainAsRuntime(tenant, query);
  };

  for (const [label, nodes] of [
    ["open read", await planOf(false)],
    ["grant push-down (the pruned walk)", await planOf(true)],
  ] as const) {
    const scans = nodes.filter((node) => node["Relation Name"] !== undefined);
    // The recursive walk reads edges and entities (and, pruned, resource_grants); the tag
    // drives the outer scan.
    const heavy = ["edges", "entities", "tags", "resource_grants"];

    assert.deepEqual(
      scans
        .filter(
          (node) =>
            heavy.includes(node["Relation Name"] ?? "") &&
            node["Node Type"] === "Seq Scan",
        )
        .map((node) => node["Relation Name"]),
      [],
      `${label}: no sequential scan of the walked tables`,
    );
    assert.ok(
      scans.some(
        (node) =>
          node["Relation Name"] === "edges" &&
          /Index/.test(node["Node Type"] ?? ""),
      ),
      `${label}: the edges table is walked through an index`,
    );
  }
});

/** EXPLAIN a recorded statement as the runtime role, inside a rolled-back transaction. */
async function explainAsRuntime(tenant: string, statement: Statement) {
  const client = await admin.connect();

  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL ROLE jarvis_runtime");
    await client.query(
      "SELECT set_config('jarvis.tenant_id',$1,true), set_config('jarvis.actor_id',$2,true)",
      [tenant, actor],
    );
    const { rows } = await client.query<{
      "QUERY PLAN": [{ Plan: PlanNode }];
    }>(`EXPLAIN (FORMAT JSON) ${statement.text}`, [...statement.parameters]);
    return collectPlanNodes(rows[0]?.["QUERY PLAN"][0].Plan);
  } finally {
    await client.query("ROLLBACK").catch(() => undefined);
    client.release();
  }
}

/**
 * @intent On Postgres every before-read hook runs once per read, including the push-down aggregate, and the row-filtered aggregate fallback does not run it a second time.
 * @guards D3: the gateway runs hooks inside each storage read, so the fallback (which reads rows and aggregates in JS) cannot repeat them.
 */
void test("hooks run once per read on Postgres", async () => {
  const { Base, ecs } = fixture();
  const { context } = await openTenant();
  await ecs.transaction(context, async (tx) => {
    await (await tx.entity()).add(Base);
  });

  await ecs.transaction(context, async (tx) => {
    let calls = 0;
    internalReadsOf(raw(tx)).onBeforeRead(async () => {
      calls++;
    });

    assert.equal(await tx.query([Base]).count(), 1);
    assert.equal(calls, 1, "SQL aggregate");
    raw(tx).restrictRows(async () => true);
    assert.equal(await tx.query([Base]).count(), 1);
    assert.equal(calls, 2, "row-filtered fallback");
  });
});

type PlanNode = {
  "Node Type"?: string;
  "Relation Name"?: string;
  Plans?: PlanNode[];
};

function collectPlanNodes(root: PlanNode | undefined, out: PlanNode[] = []) {
  if (!root) {
    return out;
  }

  out.push(root);

  for (const child of root.Plans ?? []) {
    collectPlanNodes(child, out);
  }

  return out;
}
