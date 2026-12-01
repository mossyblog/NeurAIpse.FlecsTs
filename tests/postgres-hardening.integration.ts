import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Pool } from "pg";
import { z } from "zod";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { PostgresAdapter } from "../src/postgres/adapter";
import { openRuntimePool } from "../src/postgres/runtime-pool";
import { Registry } from "../src/ecs/registry";
import { createEcsEngine, defineSlice } from "../src";
import { createPostgresTestEngine } from "../src/testing/postgres";
import { createEcs, createPolicyEcs } from "../src/ecs/runtime";
import { authorizeRead } from "../src/ecs/authorize-read";
import {
  AccessError,
  InvariantError,
  ValidationError,
} from "../src/ecs/errors";
import { seedTenant } from "./tenant-fixture";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const runtime = new Pool({ connectionString: runtimeUrl, max: 6 });
const admin = new Pool({ connectionString: adminUrl, max: 2 });

after(async () => {
  await Promise.all([runtime.end(), admin.end()]);
});

const readPerm = "hardening.read";
const writePerm = "hardening.write";
const feature = "hardening.enabled";

async function openWorld() {
  const { tenant, actor } = await seedTenant(admin, {
    permissions: [readPerm, writePerm],
    features: [feature],
  });
  const adapter = new PostgresAdapter(runtime, async (token) =>
    token === "member" ? actor : null,
  );
  const ctx = await adapter.authenticate("member", tenant);
  return { tenant, actor, adapter, ctx };
}

async function grant(
  tenant: string,
  actor: string,
  resourceId: string,
  permission = readPerm,
) {
  await admin.query(
    "INSERT INTO jarvis.resource_grants (tenant_id,actor_id,resource_id,permission) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
    [tenant, actor, resourceId, permission],
  );
}

/**
 * @intent Under SQL grant push-down, traversalMatch never climbs through an unreadable
 * ancestor or fixed source entity, and nearest skips ancestors whose only wildcard target
 * is unreadable so a readable target on an outer base is still found.
 * @guards Security redaction in traversalMatch SQL: unreadable intermediate nodes cannot
 * leak inherited facts, and unreadable wildcard targets cannot leak or mask readable bases.
 */
void test("traversalMatch redacts hidden ancestors and unreadable wildcard targets in SQL", async () => {
  const { tenant, actor, adapter, ctx } = await openWorld();
  const registry = new Registry();
  const item = registry.tag("Item");
  const secretComp = registry.component("SecretComp", z.string(), {
    description: "Inherited secret text",
    secondUse: "Inherited label text",
  });
  registry.setInheritance(secretComp, "inherit");
  const links = registry.relationship("Links");
  const ecs = createPolicyEcs({ registry, storage: adapter, guards: [] });

  const ids = await adapter.transaction(ctx, async (tx) => {
    const grandBase = await tx.createEntity();
    const hiddenMid = await tx.createEntity();
    const childBlocked = await tx.createEntity();
    const hiddenSource = await tx.createEntity();
    const readableSource = await tx.createEntity();
    const readableBase = await tx.createEntity();
    const childWildcard = await tx.createEntity();
    const hiddenTarget = await tx.createEntity();
    const readableTarget = await tx.createEntity();

    await tx.setComponent(grandBase, secretComp.name, "from-grandbase");
    await tx.addEdge(hiddenMid, "IsA", grandBase);
    await tx.addEdge(childBlocked, "IsA", hiddenMid);
    await tx.addTag(childBlocked, item.name);

    await tx.addEdge(hiddenSource, "IsA", grandBase);
    await tx.addEdge(readableSource, "IsA", grandBase);

    await tx.addEdge(readableBase, links.name, readableTarget);
    await tx.addEdge(childWildcard, links.name, hiddenTarget);
    await tx.addEdge(childWildcard, "IsA", readableBase);
    await tx.addTag(childWildcard, item.name);

    return {
      grandBase,
      hiddenMid,
      childBlocked,
      hiddenSource,
      readableSource,
      readableBase,
      childWildcard,
      hiddenTarget,
      readableTarget,
    };
  });

  // Grant childBlocked, grandBase, and readableSource, but NOT hiddenMid or hiddenSource.
  await grant(tenant, actor, ids.grandBase);
  await grant(tenant, actor, ids.childBlocked);
  await grant(tenant, actor, ids.readableSource);
  // Grant childWildcard, readableBase, and readableTarget, but NOT hiddenTarget.
  await grant(tenant, actor, ids.childWildcard);
  await grant(tenant, actor, ids.readableBase);
  await grant(tenant, actor, ids.readableTarget);

  const inheritedQuery = ecs.readQuery({
    permission: readPerm,
    feature,
    terms: [item, secretComp],
  });
  assert.deepEqual(await authorizeRead(ctx, inheritedQuery), []);

  // Direct fixed-source traversal starting from ungranted hiddenSource must not climb to granted grandBase,
  // even when the outer subject entity is granted.
  const fixedSourceRows = await adapter.transaction(ctx, (tx) =>
    tx.query(
      [
        { kind: "tag", name: item.name, mode: "required" },
        {
          kind: "component",
          name: secretComp.name,
          mode: "required",
          source: ids.hiddenSource,
          traversal: { relationship: "IsA", includeSelf: true },
        },
      ],
      false,
      undefined,
      { resourcePermission: readPerm },
    ),
  );
  assert.deepEqual(fixedSourceRows, []);

  // Control: fixed-source traversal from granted readableSource climbs to granted grandBase.
  const grantedFixedSourceRows = await adapter.transaction(ctx, (tx) =>
    tx.query(
      [
        { kind: "tag", name: item.name, mode: "required" },
        {
          kind: "component",
          name: secretComp.name,
          mode: "required",
          source: ids.readableSource,
          traversal: { relationship: "IsA", includeSelf: true },
        },
      ],
      false,
      undefined,
      { resourcePermission: readPerm },
    ),
  );
  assert.equal(grantedFixedSourceRows.length, 2);
  assert.equal(grantedFixedSourceRows[0]?.fields[1]?.source, ids.grandBase);
  assert.equal(grantedFixedSourceRows[0]?.fields[1]?.value, "from-grandbase");

  // Wildcard traversal: childWildcard has ungranted hiddenTarget, readableBase has granted readableTarget.
  // nearest must enforce targetGrant in EXISTS so it falls through to readableBase -> readableTarget.
  const wildcardRows = await adapter.transaction(ctx, (tx) =>
    tx.query(
      [
        { kind: "tag", name: item.name, mode: "required" },
        {
          kind: "relationship",
          name: links.name,
          mode: "required",
          target: "*",
          traversal: { relationship: "IsA", includeSelf: true },
        },
      ],
      false,
      undefined,
      { resourcePermission: readPerm },
    ),
  );
  assert.equal(wildcardRows.length, 1);
  assert.equal(wildcardRows[0]?.entity, ids.childWildcard);
  assert.equal(wildcardRows[0]?.fields[1]?.target, ids.readableTarget);
  assert.equal(wildcardRows[0]?.fields[1]?.source, ids.readableBase);
});

/**
 * @intent aggregateQueryStorage honors hiddenSources for both direct entities and
 * inherited traversal bases, and rejects aggregate numeric totals that exceed the
 * safe JavaScript numeric range instead of returning corrupt or non-finite values.
 * @guards Hidden entities never leak into pushed-down SQL sums/counts/min/max, and
 * unsafe numeric aggregates fail closed with InvariantError.
 */
void test("aggregateQueryStorage filters hiddenSources and rejects unsafe numeric totals", async () => {
  const { adapter, ctx } = await openWorld();

  const ids = await adapter.transaction(ctx, async (tx) => {
    const hiddenBase = await tx.createEntity();
    const visibleBase = await tx.createEntity();
    const inheriting = await tx.createEntity();
    const hiddenDirect = await tx.createEntity();
    const visibleDirect = await tx.createEntity();

    await tx.setComponent(hiddenBase, "Amount", 500);
    await tx.setComponent(visibleBase, "Amount", 25);
    await tx.addEdge(inheriting, "IsA", hiddenBase);
    await tx.addEdge(inheriting, "IsA", visibleBase);
    await tx.addTag(inheriting, "Scored");

    await tx.addTag(hiddenDirect, "Scored");
    await tx.setComponent(hiddenDirect, "Amount", 1000);
    await tx.addTag(visibleDirect, "Scored");
    await tx.setComponent(visibleDirect, "Amount", 75);

    return {
      hiddenBase,
      visibleBase,
      inheriting,
      hiddenDirect,
      visibleDirect,
    };
  });

  const result = await adapter.transaction(ctx, (tx) =>
    tx.aggregateQuery(
      [
        { kind: "tag", name: "Scored", mode: "required" },
        {
          kind: "component",
          name: "Amount",
          mode: "required",
          traversal: { relationship: "IsA", includeSelf: true },
        },
      ],
      { count: true, sumTermIndex: 1, minTermIndex: 1, maxTermIndex: 1 },
      undefined,
      { hiddenSources: [ids.hiddenBase, ids.hiddenDirect] },
    ),
  );
  assert.deepEqual(result, { count: 2, sum: 100, min: 25, max: 75 });

  // Unsafe sum exceeding Number.MAX_SAFE_INTEGER must fail closed.
  await adapter.transaction(ctx, async (tx) => {
    const big1 = await tx.createEntity();
    const big2 = await tx.createEntity();
    await tx.addTag(big1, "Huge");
    await tx.addTag(big2, "Huge");
    await tx.setComponent(big1, "BigAmount", Number.MAX_SAFE_INTEGER);
    await tx.setComponent(big2, "BigAmount", 10);
  });

  await assert.rejects(
    adapter.transaction(ctx, (tx) =>
      tx.aggregateQuery(
        [
          { kind: "tag", name: "Huge", mode: "required" },
          { kind: "component", name: "BigAmount", mode: "required" },
        ],
        { count: true, sumTermIndex: 1 },
      ),
    ),
    InvariantError,
  );
});

/**
 * @intent Text ordering, text comparison filters, and keyset cursor pagination use
 * explicit C collation so SQL order matches JS UTF-16 code-unit order across case and
 * punctuation boundaries, and missing sortValue on an ordered cursor throws ValidationError.
 * @guards Locale-independent deterministic ordering and strict cursor validation on Postgres.
 */
void test("text ordering and keyset cursors follow C collation and reject missing sortValue", async () => {
  const { adapter, ctx } = await openWorld();
  const labels = ["beta", "Alpha", "_under", "Zebra", "alpha"];
  const expectedAsc = [...labels].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  await adapter.transaction(ctx, async (tx) => {
    for (const value of labels) {
      const id = await tx.createEntity();
      await tx.addTag(id, "Word");
      await tx.setComponent(id, "Label", value);
    }
  });

  const terms = [
    { kind: "tag", name: "Word", mode: "required" },
    { kind: "component", name: "Label", mode: "required" },
  ] as const;

  for (const direction of ["asc", "desc"] as const) {
    const collected: string[] = [];
    let afterCursor:
      | {
          id: string;
          ordinal: string | null;
          sortValue: string | number | null;
        }
      | undefined;

    for (;;) {
      const page = await adapter.transaction(ctx, (tx) =>
        tx.query(terms, false, undefined, {
          orderBy: { termIndex: 1, direction, valueType: "text" },
          limit: 2,
          ...(afterCursor ? { after: afterCursor } : {}),
        }),
      );

      for (const row of page) {
        collected.push(String(row.fields[1]?.value));
      }

      const last = page.at(-1);

      if (page.length < 2 || !last?.entity) {
        break;
      }

      afterCursor = {
        id: last.entity,
        ordinal: last.ordinal ?? null,
        sortValue: last.sortValue ?? null,
      };
    }

    assert.deepEqual(
      collected,
      direction === "asc" ? expectedAsc : [...expectedAsc].reverse(),
      direction,
    );
  }

  // Range predicate under C collation: "Zebra" < "_under" < "alpha" < "beta".
  const filtered = await adapter.transaction(ctx, (tx) =>
    tx.query(terms, false, undefined, {
      filters: [{ termIndex: 1, predicate: { gt: "Zebra", lt: "beta" } }],
      orderBy: { termIndex: 1, direction: "asc", valueType: "text" },
    }),
  );
  assert.deepEqual(
    filtered.map((row) => row.fields[1]?.value),
    ["_under", "alpha"],
  );

  // Missing sortValue on an ordered query must reject with ValidationError.
  await assert.rejects(
    adapter.transaction(ctx, (tx) =>
      tx.query(terms, false, undefined, {
        orderBy: { termIndex: 1, direction: "asc", valueType: "text" },
        after: { id: randomUUID(), ordinal: "1" },
      }),
    ),
    ValidationError,
  );
});

/**
 * @intent A command returning CommandResult<null> commits and replays as
 * `{ id, payload: null }` with checkResult receiving `null`, whereas a command returning
 * a plain entity id replays as that bare string id with checkResult receiving `undefined`.
 * @guards SQL boolean has_payload disambiguates JSONB null from SQL NULL on receipt replay.
 */
void test("CommandResult<null> receipt replay preserves null payload distinct from bare entity id", async () => {
  const { adapter, ctx } = await openWorld();
  const keyNull = randomUUID();
  const keyBare = randomUUID();
  let nullExecutions = 0;
  const nullChecked: unknown[] = [];

  const runNullCommand = () =>
    adapter.command(
      ctx,
      {
        permission: writePerm,
        feature,
        command: "hardening.nullPayload",
        key: keyNull,
        input: { kind: "null" },
        checkInput: async () => true,
        checkResult: async (tx, id, payload) => {
          nullChecked.push(payload);
          return tx.entityExists(id);
        },
      },
      async (tx) => {
        nullExecutions++;
        const id = await tx.createEntity();
        return { id, payload: null };
      },
    );

  const firstNull = await runNullCommand();
  const replayedNull = await runNullCommand();
  assert.equal(nullExecutions, 1);
  assert.deepEqual(replayedNull, firstNull);
  assert.equal(replayedNull.payload, null);
  assert.deepEqual(nullChecked, [null, null]);

  const bareChecked: unknown[] = [];
  const runBareCommand = () =>
    adapter.command(
      ctx,
      {
        permission: writePerm,
        feature,
        command: "hardening.bareId",
        key: keyBare,
        input: { kind: "bare" },
        checkInput: async () => true,
        checkResult: async (tx, id, payload) => {
          bareChecked.push(payload);
          return tx.entityExists(id);
        },
      },
      async (tx) => tx.createEntity(),
    );

  const firstBare = await runBareCommand();
  const replayedBare = await runBareCommand();
  assert.equal(typeof replayedBare, "string");
  assert.equal(replayedBare, firstBare);
  assert.deepEqual(bareChecked, [undefined, undefined]);

  // Different input with same key still rejects as idempotency_conflict.
  await assert.rejects(
    adapter.command(
      ctx,
      {
        permission: writePerm,
        feature,
        command: "hardening.nullPayload",
        key: keyNull,
        input: { kind: "changed" },
        checkInput: async () => true,
        checkResult: async () => true,
      },
      async () => {
        assert.fail("must not execute");
      },
    ),
    (error) =>
      error instanceof AccessError && error.code === "idempotency_conflict",
  );
});

/**
 * @intent Foreign-key violations (SQLSTATE 23503) and reparenting under a non-existent
 * parent entity both surface as ValidationError without leaking PostgreSQL constraint
 * names or SQLSTATE codes.
 * @guards Adapter error translation and empty ancestor-chain checks reject invalid entity
 * references cleanly.
 */
void test("foreign key violations and missing ChildOf parents translate to ValidationError", async () => {
  const { adapter, ctx } = await openWorld();
  const missing = randomUUID();

  await assert.rejects(
    adapter.transaction(ctx, (tx) => tx.addTag(missing, "Orphan")),
    (error) =>
      error instanceof ValidationError &&
      !/23503|tags_|entities/.test(error.message),
  );

  const child = await adapter.transaction(ctx, (tx) => tx.createEntity());
  await assert.rejects(
    adapter.transaction(ctx, (tx) => tx.addEdge(child, "ChildOf", missing)),
    (error) =>
      error instanceof ValidationError &&
      error.message === "invalid ChildOf parent",
  );
});

/**
 * @intent Re-issuing a stream cursor for the same (view, visibility, position) refreshes
 * issued_at so the cursor stays resumable, and openRuntimePool rejects the owner role
 * with neutral infrastructure wording.
 * @guards Stream cursor upsert updates issued_at on conflict and runtime-pool stays
 * free of domain-specific wording.
 */
void test("stream cursor re-issuance refreshes issued_at and runtime pool enforces neutral error wording", async () => {
  const { tenant, actor, adapter, ctx } = await openWorld();
  const viewKey = `view:${randomUUID()}`;

  const firstCursor = await adapter.transaction(ctx, async (tx) => {
    const journal = tx.capabilities.streamJournal;

    if (!journal) {
      throw new Error("expected streamJournal");
    }

    await journal.publishView(viewKey, { step: 1 });
    const head = await journal.readStreamHead(viewKey);
    return journal.issueStreamCursor(viewKey, head);
  });

  // Age the cursor to 23 hours ago (still inside the 24h window so DELETE leaves it),
  // then re-issue at the same position and verify issued_at was refreshed.
  await admin.query(
    "UPDATE jarvis.stream_cursors SET issued_at = now() - interval '23 hours' WHERE tenant_id=$1 AND actor_id=$2 AND view_key=$3",
    [tenant, actor, viewKey],
  );
  const { rows: beforeRows } = await admin.query<{ issued_at: Date }>(
    "SELECT issued_at FROM jarvis.stream_cursors WHERE tenant_id=$1 AND actor_id=$2 AND view_key=$3",
    [tenant, actor, viewKey],
  );
  const beforeIssuedAt = beforeRows[0]?.issued_at;
  assert.ok(beforeIssuedAt instanceof Date);

  const secondCursor = await adapter.transaction(ctx, async (tx) => {
    const journal = tx.capabilities.streamJournal;

    if (!journal) {
      throw new Error("expected streamJournal");
    }

    const head = await journal.readStreamHead(viewKey);
    return journal.issueStreamCursor(viewKey, head);
  });
  assert.equal(secondCursor, firstCursor);

  const { rows: afterRows } = await admin.query<{ issued_at: Date }>(
    "SELECT issued_at FROM jarvis.stream_cursors WHERE tenant_id=$1 AND actor_id=$2 AND view_key=$3",
    [tenant, actor, viewKey],
  );
  const afterIssuedAt = afterRows[0]?.issued_at;
  assert.ok(afterIssuedAt instanceof Date);
  assert.ok(afterIssuedAt.getTime() > beforeIssuedAt.getTime());

  // openRuntimePool must reject the owner role with neutral wording (no invoice reference).
  await assert.rejects(
    openRuntimePool(adminUrl),
    (error) =>
      error instanceof InvariantError &&
      !/invoice/i.test(error.message) &&
      /restricted runtime database role/.test(error.message),
  );
});

/**
 * @intent Concurrent multi-row flushBatch updates and deletes targeting the same entities,
 * tags, components, pairs, and edges in opposite input order complete without deadlocking.
 * @guards Deterministic UTF-16 sorting and explicit PK-ordered pre-locks in flushBatch.
 */
void test("concurrent reversed-order multi-row flushBatch writes complete without deadlocking", async () => {
  const { adapter, ctx } = await openWorld();
  const [a, b, c] = [randomUUID(), randomUUID(), randomUUID()];

  await adapter.transaction(ctx, (tx) =>
    tx.flushBatch({
      createEntities: [
        { id: a, name: "a0", parentId: null },
        { id: b, name: "b0", parentId: null },
        { id: c, name: "c0", parentId: null },
      ],
      addTags: [
        { entityId: a, name: "T1" },
        { entityId: b, name: "T2" },
      ],
      setComponents: [
        { entityId: a, name: "Score", value: 1 },
        { entityId: b, name: "Score", value: 2 },
      ],
      setPairs: [
        { source: a, component: "Weight", target: c, value: 10 },
        { source: b, component: "Weight", target: c, value: 20 },
      ],
      addEdges: [
        { source: a, relationship: "Ref", target: c },
        { source: b, relationship: "Ref", target: c },
      ],
    }),
  );

  // Two concurrent multi-row batches touching the same rows in reversed input order.
  const tx1 = adapter.transaction(ctx, (tx) =>
    tx.flushBatch({
      renames: [
        { id: a, name: "a1" },
        { id: b, name: "b1" },
      ],
      setComponents: [
        { entityId: a, name: "Score", value: 11 },
        { entityId: b, name: "Score", value: 21 },
      ],
      setPairs: [
        { source: a, component: "Weight", target: c, value: 110 },
        { source: b, component: "Weight", target: c, value: 210 },
      ],
    }),
  );
  const tx2 = adapter.transaction(ctx, (tx) =>
    tx.flushBatch({
      renames: [
        { id: b, name: "b2" },
        { id: a, name: "a2" },
      ],
      setComponents: [
        { entityId: b, name: "Score", value: 22 },
        { entityId: a, name: "Score", value: 12 },
      ],
      setPairs: [
        { source: b, component: "Weight", target: c, value: 220 },
        { source: a, component: "Weight", target: c, value: 120 },
      ],
    }),
  );
  await Promise.all([tx1, tx2]);

  // Multi-row deletions in reversed input order also complete cleanly.
  await Promise.all([
    adapter.transaction(ctx, (tx) =>
      tx.flushBatch({
        removeTags: [
          { entityId: a, name: "T1" },
          { entityId: b, name: "T2" },
        ],
        removePairs: [
          { source: a, component: "Weight", target: c },
          { source: b, component: "Weight", target: c },
        ],
        removeEdges: [
          { source: a, relationship: "Ref", target: c },
          { source: b, relationship: "Ref", target: c },
        ],
      }),
    ),
    adapter.transaction(ctx, (tx) =>
      tx.flushBatch({
        removeTags: [
          { entityId: b, name: "T2" },
          { entityId: a, name: "T1" },
        ],
        removePairs: [
          { source: b, component: "Weight", target: c },
          { source: a, component: "Weight", target: c },
        ],
        removeEdges: [
          { source: b, relationship: "Ref", target: c },
          { source: a, relationship: "Ref", target: c },
        ],
      }),
    ),
  ]);

  const remaining = await adapter.transaction(ctx, async (tx) => ({
    tagA: await tx.hasTag(a, "T1"),
    tagB: await tx.hasTag(b, "T2"),
    edgeA: await tx.hasEdge(a, "Ref", c),
    edgeB: await tx.hasEdge(b, "Ref", c),
    pairA: await tx.getPair(a, "Weight", c),
    pairB: await tx.getPair(b, "Weight", c),
  }));
  assert.deepEqual(remaining, {
    tagA: false,
    tagB: false,
    edgeA: false,
    edgeB: false,
    pairA: undefined,
    pairB: undefined,
  });
});

/**
 * @intent flushBatch on Postgres writes pair rows from `setPairs` (insert or replace) and deletes them
 * from `removePairs`, removals first so a key in both ends set, and a
 * pair and a component over 4 KB round-trip as the non-owner runtime role.
 * @guards A replacement in the same batch wins over removal, and the btree tuple
 * limit cannot block writes of unbounded JSONB in component or pair rows.
 */
void test("large JSONB survives component and pair writes and batched replacements win", async () => {
  const { adapter, ctx } = await openWorld();
  const [a, b, c] = [randomUUID(), randomUUID(), randomUUID()];
  // Incompressible, so TOAST cannot shrink it below a btree tuple (a run of one letter would).
  const big = { text: randomBytes(4096).toString("hex") };
  const result = await adapter.transaction(ctx, async (tx) => {
    await tx.flushBatch({
      createEntities: [
        { id: a, name: null, parentId: null },
        { id: b, name: null, parentId: null },
        { id: c, name: null, parentId: null },
      ],
      setComponents: [{ entityId: a, name: "BatchBlob", value: big }],
      setPairs: [
        { source: a, component: "P", target: b, value: 1 },
        { source: a, component: "P", target: c, value: big },
      ],
    });
    assert.deepEqual(await tx.getPair(a, "P", c), big);
    assert.deepEqual(await tx.getComponent(a, "BatchBlob"), big);
    await tx.setComponent(a, "DirectBlob", big);
    assert.deepEqual(await tx.getComponent(a, "DirectBlob"), big);
    await tx.flushBatch({
      removePairs: [
        { source: a, component: "P", target: b },
        { source: a, component: "P", target: c },
      ],
      setPairs: [{ source: a, component: "P", target: c, value: 2 }],
    });
    return {
      removed: await tx.getPair(a, "P", b),
      kept: await tx.getPair(a, "P", c),
      rows: await tx.queryPairs("P"),
    };
  });
  assert.equal(result.removed, undefined);
  assert.equal(result.kept, 2, "a key in both lists ends set");
  assert.deepEqual(
    result.rows.filter((row) => row.source === a),
    [{ source: a, target: c, value: 2 }],
  );
});

/**
 * @intent Numeric keyset paging distinguishes adjacent values above 2^53 in both sort directions.
 * @guards Cursor sort values must round-trip as exact text and compare as numeric in SQL.
 */
void test("keyset paging keeps numeric order beyond 2^53", async () => {
  const { tenant, adapter, ctx } = await openWorld();
  const registry = new Registry();
  const rank = registry.component("RankScore", z.number(), {
    description: "Numeric sort score",
    secondUse: "Priority score",
  });
  const ecs = createEcs({ registry, storage: adapter, guards: [] });
  const ids = await adapter.transaction(ctx, async (tx) => {
    const first = await tx.createEntity();
    const second = await tx.createEntity();
    await tx.setComponent(first, rank.name, 0);
    await tx.setComponent(second, rank.name, 0);
    return [first, second];
  });
  // Seed exact JSONB numbers that JavaScript cannot distinguish.
  await admin.query(
    `UPDATE jarvis.components SET value = CASE WHEN entity_id = $2 THEN '9007199254740992'::jsonb ELSE '9007199254740993'::jsonb END
     WHERE tenant_id = $1 AND name = $3 AND entity_id = ANY($4::uuid[])`,
    [tenant, ids[0], rank.name, ids],
  );

  await ecs.transaction(ctx, async (tx) => {
    for (const direction of ["asc", "desc"] as const) {
      const query = tx.query([rank]).orderBy(rank, direction).limit(1);
      const first = await query.page();
      assert.ok(first.nextCursor);
      const second = await query.after(first.nextCursor).page();
      assert.deepEqual(
        [...first.rows, ...second.rows].map((row) => row.entity.id),
        direction === "asc" ? ids : [...ids].reverse(),
      );
      assert.equal(second.nextCursor, undefined);
    }
  });
});

/**
 * @intent A policy command can replay its destructed result payload only with an explicit opt-in and the original input.
 * @guards A receipt with a cleared result id must neither re-execute the deletion nor disclose the result to an unopted caller.
 */
void test("a destructed policy result replays only with the original input and opt-in", async () => {
  const { adapter, ctx } = await openWorld();
  const slice = defineSlice({
    name: "receiptHardening",
    definitions: (registry) => ({ Item: registry.tag("ReceiptItem") }),
    guards: () => [() => true],
  });
  const engine = createEcsEngine({ storage: adapter, modules: [slice] });
  const workspace = await engine.workspace("member", ctx.tenantId);
  const { Item } = engine.definitions<ReturnType<typeof slice.definitions>>(
    slice.name,
  );
  const options = {
    name: "hardening.destruct",
    permission: writePerm,
    feature,
    idempotencyKey: randomUUID(),
    input: { reason: "cleanup" },
    allowDestructedResult: true,
  };
  const id = await workspace.command(
    { ...options, name: "hardening.seed" },
    async (session) => session.create().add(Item).id,
  );

  const result = await workspace.command(options, async (session) => {
    (await session.load(id)).destruct();
    return { entityId: id, deleted: true };
  });

  assert.deepEqual(result, { entityId: id, deleted: true });
  const replay = (overrides: Partial<typeof options> = {}) =>
    workspace.command({ ...options, ...overrides }, async () => {
      assert.fail("a committed key must never re-execute");
    });
  assert.deepEqual(await replay(), result);

  for (const override of [
    { allowDestructedResult: false },
    { input: { reason: "different input" } },
  ]) {
    await assert.rejects(replay(override), { code: "idempotency_conflict" });
  }
});

/**
 * @intent A host Postgres extension runs inside the runtime transaction scope under RLS, denies unauthorized slices cleanly, and rejects escaped extension calls after the transaction closes.
 * @guards Postgres extension boundary and lifetime: custom storage hooks cannot outlive `scopedStorage` or bypass `extensionAccess`.
 */
void test("postgres storage extensions run inside transaction scope and expire on close", async () => {
  type DbProbeExt = Readonly<{
    activeTenant(): Promise<string | null>;
  }>;
  let escaped: DbProbeExt | undefined;

  const allowedSlice = defineSlice({
    name: "probeAllowed",
    extensions: ["dbProbe"],
    permissions: [{ action: readPerm, label: "Read hardening probe" }],
    definitions: () => ({}),
    setup: (ctx) => ({
      tryReadTenant: (context: VerifiedTenantContext) =>
        ctx.read(
          context,
          { permission: readPerm, feature },
          async (session) => {
            const ext = ctx.extension<DbProbeExt>(session, "dbProbe");
            assert.ok(ext);
            escaped = ext;
            return ext.activeTenant();
          },
        ),
    }),
  });

  const deniedSlice = defineSlice({
    name: "probeDenied",
    extensions: ["dbProbe"],
    permissions: [{ action: readPerm, label: "Read hardening probe" }],
    definitions: () => ({}),
    setup: (ctx) => ({
      tryReadTenant: (context: VerifiedTenantContext) =>
        ctx.read(context, { permission: readPerm, feature }, async (session) =>
          ctx.extension<DbProbeExt>(session, "dbProbe"),
        ),
    }),
  });

  const world = await createPostgresTestEngine({
    slices: [allowedSlice, deniedSlice],
    actors: { reader: [readPerm] },
    features: [feature],
    extensions: {
      dbProbe: (scope) => ({
        activeTenant: async () => {
          const { rows } = await scope.client.query<{ tenant: string | null }>(
            "SELECT nullif(current_setting('jarvis.tenant_id', true), '') AS tenant",
          );
          return rows[0]?.tenant ?? null;
        },
      }),
    },
    extensionAccess: {
      dbProbe: ["probeAllowed"],
    },
  });

  try {
    const reader = await world.as("reader");
    const allowedApi = world.api<{
      tryReadTenant(ctx: VerifiedTenantContext): Promise<string | null>;
    }>("probeAllowed");
    const deniedApi = world.api<{
      tryReadTenant(ctx: VerifiedTenantContext): Promise<unknown>;
    }>("probeDenied");

    await assert.rejects(
      deniedApi.tryReadTenant(reader),
      (err: unknown) =>
        err instanceof InvariantError &&
        /is not authorized to access storage extension dbProbe/.test(
          err.message,
        ),
    );

    const observedTenant = await allowedApi.tryReadTenant(reader);
    assert.equal(observedTenant, world.tenant);

    const handle = escaped;
    assert.ok(handle);
    await assert.rejects(() => handle.activeTenant(), InvariantError);
  } finally {
    await world.end();
  }
});
