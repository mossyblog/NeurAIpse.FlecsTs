import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { Pool, PoolClient } from "pg";
import { PostgresAdapter } from "../src/postgres/adapter";
import { translatePostgresError } from "../src/postgres/errors";
import {
  cursorClause,
  parseAggregateCount,
  parseAggregateNumber,
} from "../src/postgres/query-sql";
import { executeReceipt } from "../src/postgres/receipts";
import { hierarchyStorage } from "../src/postgres/storage-hierarchy";
import { streamJournal } from "../src/postgres/stream";
import {
  AccessError,
  EntityPathConflictError,
  InvariantError,
  StorageConflict,
  ValidationError,
} from "../src/ecs/errors";
import { retryStreamPage } from "../src/ecs/stream";
import { requestSpan, span, type TraceRecord } from "../src/ecs/telemetry";

/**
 * @intent A serialization failure at COMMIT is rolled back, retried by the
 * neutral stream retry, and recorded in traces as a "conflict" for both the sql
 * and transaction spans without exposing the driver's code or message.
 * @guards Retryable commit conflicts surface as typed, sanitized telemetry
 * (no SQLSTATE or driver text leaks into traces).
 */
void test("commit conflicts cross the adapter as retryable errors and sanitized traces", async () => {
  const statements: string[] = [];
  const records: TraceRecord[] = [];
  const driverError = Object.assign(new Error("private driver details"), {
    code: "40001",
  });
  let commits = 0;
  const client = {
    async query(sql: string) {
      statements.push(sql);

      if (sql === "COMMIT" && ++commits === 1) {
        throw driverError;
      }

      return { rowCount: 1, rows: [] };
    },
    release() {},
  };
  const adapter = new PostgresAdapter(
    { connect: async () => client } as unknown as Pool,
    async () => randomUUID(),
  );
  const context = await adapter.authenticate("credential", randomUUID());
  const response = await requestSpan(
    "read",
    undefined,
    new AbortController().signal,
    (record) => {
      records.push(record);
    },
    async () => {
      const result = await retryStreamPage(() =>
        adapter.transaction(context, async () => 42),
      );
      return Response.json(result);
    },
  );
  assert.equal(await response.json(), 42);
  assert.equal(commits, 2);
  assert.equal(statements.filter((sql) => sql === "ROLLBACK").length, 1);
  assert.deepEqual(
    records
      .filter((record) => record.reason === "conflict")
      .map((record) => record.kind),
    ["sql", "transaction"],
  );
  assert.doesNotMatch(JSON.stringify(records), /40001|private driver details/);
});

/**
 * @intent Only deadlocks and history-sequence unique races are translated into
 * StorageConflict (keeping the raw error as the cause); foreign-key violations
 * become ValidationError without exposing driver details; other unique
 * violations pass through unchanged, and the scoped-name constraint becomes
 * EntityPathConflictError.
 * @guards Retry classification must be narrow: masking a genuine constraint
 * failure as retryable would loop on a deterministic error, and raw FK errors
 * must not leak across the adapter boundary.
 */
void test("the adapter only normalizes classified retryable driver errors", () => {
  for (const [code, constraint] of [
    ["40P01", undefined],
    ["23505", "entity_history_tenant_id_entity_id_sequence_key"],
  ] as const) {
    const raw = { code, constraint };
    const conflict = translatePostgresError(raw);
    assert.ok(conflict instanceof StorageConflict);
    assert.equal(conflict.cause, raw);
  }

  const fkRaw = Object.assign(
    new Error('insert violates foreign key constraint "tags_tenant_id_fkey"'),
    { code: "23503", constraint: "tags_tenant_id_fkey" },
  );
  const fkTranslated = translatePostgresError(fkRaw);
  assert.ok(fkTranslated instanceof ValidationError);
  assert.equal(fkTranslated.cause, fkRaw);
  assert.doesNotMatch(fkTranslated.message, /23503|tags_tenant_id_fkey/);

  const otherUnique = { code: "23505", constraint: "another_key" };
  assert.equal(translatePostgresError(otherUnique), otherUnique);
  assert.ok(
    translatePostgresError({
      code: "23505",
      constraint: "entities_scoped_name",
    }) instanceof EntityPathConflictError,
  );
});

/**
 * @intent The neutral stream retry retries a StorageConflict and rethrows any
 * other error after a single attempt.
 * @guards Retry decisions depend on the storage error type, not on driver codes.
 */
void test("neutral retries depend on the storage error type", async () => {
  let attempts = 0;
  assert.equal(
    await retryStreamPage(async () => {
      if (++attempts === 1) {
        throw new StorageConflict();
      }

      return "success";
    }),
    "success",
  );
  const raw = { code: "40001" };
  attempts = 0;
  await assert.rejects(
    retryStreamPage(async () => {
      attempts++;
      throw raw;
    }),
    (error) => error === raw,
  );
  assert.equal(attempts, 1);
});

/**
 * @intent A feature conflict keeps its public error code for the caller while
 * its trace record carries only the neutral reason "conflict".
 * @guards Telemetry must not leak feature-specific error codes.
 */
void test("feature conflict keeps its public error code and emits a neutral reason", async () => {
  const records: TraceRecord[] = [];
  const conflict = new AccessError("order_line_conflict", "conflict");
  await requestSpan(
    "write",
    undefined,
    new AbortController().signal,
    (record) => {
      records.push(record);
    },
    async () => {
      await assert.rejects(
        span("command", "transfer", async () => {
          throw conflict;
        }),
        { code: "order_line_conflict" },
      );
      return new Response(null, { status: 409 });
    },
  );
  assert.equal(
    records.find((record) => record.kind === "command")?.reason,
    "conflict",
  );
  assert.doesNotMatch(JSON.stringify(records), /order_line_conflict/);
});

/**
 * @intent A non-transient StorageConflict is never retried by PostgresAdapter.command,
 * while a transient StorageConflict is retried up to the bounded attempt limit.
 * @guards adapter.command must check StorageConflict.transient so permanent conflicts
 * surface immediately instead of wasting backoff retries.
 */
void test("permanent storage conflicts are not retried by adapter commands", async () => {
  const delays: number[] = [];
  let attempts = 0;
  const permanent = new StorageConflict(undefined, {
    transient: false,
    detail: "permanent conflict",
  });
  const client = {
    async query(sql: string) {
      if (sql.startsWith("SELECT set_config")) {
        attempts++;
        throw permanent;
      }

      return { rowCount: 1, rows: [] };
    },
    release() {},
  };
  const adapter = new PostgresAdapter(
    { connect: async () => client } as unknown as Pool,
    async () => randomUUID(),
    undefined,
    {
      delay: async (ms: number) => {
        delays.push(ms);
      },
      random: () => 0.5,
    },
  );
  const context = await adapter.authenticate("credential", randomUUID());
  await assert.rejects(
    adapter.command(
      context,
      {
        permission: "p",
        feature: "f",
        command: "c",
        key: "non-transient-key",
        input: {},
        checkInput: async () => true,
        checkResult: async () => true,
      },
      async () => "id",
    ),
    (error) => error === permanent,
  );
  assert.equal(attempts, 1);
  assert.deepEqual(delays, []);
});

/**
 * @intent When a receipt replay finds no row (e.g. a concurrent claim rolled back),
 * executeReceipt throws a transient StorageConflict rather than a TypeError; and when
 * has_payload is true with a null JSONB value, replay returns CommandResult<null>
 * rather than stripping the payload to a bare string id.
 * @guards Receipt replay handles empty-row races safely and disambiguates
 * CommandResult<null> from plain entity-id results.
 */
void test("receipt replay handles empty rows as a transient race and preserves null payloads", async () => {
  const tenant = randomUUID();
  const actor = randomUUID();
  const entityId = randomUUID();
  const baseOptions = {
    permission: "p",
    feature: "f",
    command: "c",
    key: "k",
    input: {},
    checkInput: async () => true,
    checkResult: async () => true,
  };

  const emptyClient = {
    async query() {
      return { rowCount: 0, rows: [] };
    },
  } as unknown as PoolClient;
  await assert.rejects(
    executeReceipt(
      emptyClient,
      tenant,
      actor,
      baseOptions,
      "hash-1",
      async () => entityId,
    ),
    (error) =>
      error instanceof StorageConflict &&
      error.transient === true &&
      /disappeared/.test(error.detail ?? ""),
  );

  const seenPayloads: unknown[] = [];
  const nullPayloadClient = {
    async query(sql: string) {
      if (sql.includes("INSERT INTO jarvis.receipts")) {
        return { rowCount: 0, rows: [] };
      }

      return {
        rowCount: 1,
        rows: [
          {
            input_hash: "hash-null",
            result_id: entityId,
            result_payload: null,
            has_payload: true,
          },
        ],
      };
    },
  } as unknown as PoolClient;
  const replayed = await executeReceipt(
    nullPayloadClient,
    tenant,
    actor,
    {
      ...baseOptions,
      checkResult: async (_tx, _id, payload) => {
        seenPayloads.push(payload);
        return true;
      },
    },
    "hash-null",
    async () => ({ id: entityId, payload: null }),
  );
  assert.deepEqual(replayed, { id: entityId, payload: null });
  assert.deepEqual(seenPayloads, [null]);
});

/**
 * @intent Reparenting when ancestorChain returns an empty chain throws ValidationError,
 * and stream cursor issuance returning no row throws a transient StorageConflict.
 * @guards Empty query results on hierarchy walks and cursor upserts fail closed with
 * typed errors instead of indexing undefined or leaking driver errors.
 */
void test("empty hierarchy chains raise ValidationError and empty cursor upserts raise StorageConflict", async () => {
  const emptyClient = {
    async query() {
      return { rowCount: 0, rows: [] };
    },
  } as unknown as PoolClient;
  const hierarchy = hierarchyStorage({
    client: emptyClient,
    tenant: randomUUID(),
  });
  await assert.rejects(
    hierarchy.reparent(randomUUID(), randomUUID()),
    (error) =>
      error instanceof ValidationError &&
      error.message === "invalid ChildOf parent",
  );

  const journal = streamJournal(emptyClient, randomUUID());
  await assert.rejects(
    journal.issueStreamCursor("view:test", {
      visibility: "1",
      position: "1",
    }),
    (error) => error instanceof StorageConflict && error.transient === true,
  );
});

/**
 * @intent Keyset cursor compilation rejects missing sortValue on ordered queries and
 * rejects extraneous sortValue on unordered queries with ValidationError.
 * @guards Direct storage callers cannot bypass cursor/order mismatch validation and
 * silently skip non-null rows.
 */
void test("cursorClause rejects mismatched sortValue presence with ValidationError", () => {
  const params: unknown[] = [];
  const bind = (value: unknown) => `$${params.push(value)}`;
  const id = randomUUID();

  assert.throws(
    () =>
      cursorClause(
        { id, ordinal: "1" },
        { termIndex: 0, direction: "asc", valueType: "text" },
        { expr: "sort_expr", type: "text" },
        [],
        bind,
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      cursorClause(
        { id, ordinal: "1", sortValue: "alpha" },
        undefined,
        { expr: undefined, type: undefined },
        [],
        bind,
      ),
    ValidationError,
  );
});

/**
 * @intent Aggregate numeric parsers accept safe integers and finite decimals, normalize
 * negative zero, and reject non-numeric, non-finite, or unsafe-integer strings.
 * @guards SQL aggregates never surface NaN, Infinity, or precision-corrupted totals.
 */
void test("aggregate numeric parsers reject non-finite and unsafe numeric strings", () => {
  assert.equal(parseAggregateCount("0"), 0);
  assert.equal(parseAggregateCount("42"), 42);
  assert.equal(parseAggregateNumber("-0", "sum"), 0);
  assert.equal(parseAggregateNumber("12.50", "sum"), 12.5);
  assert.equal(
    parseAggregateNumber(String(Number.MAX_SAFE_INTEGER), "sum"),
    Number.MAX_SAFE_INTEGER,
  );

  for (const badCount of ["", "-1", "1.5", "NaN", "9007199254740992"]) {
    assert.throws(() => parseAggregateCount(badCount), InvariantError);
  }

  for (const badNum of [
    "",
    " ",
    "NaN",
    "Infinity",
    "-Infinity",
    "1e309",
    "-1e309",
    "9007199254740992",
    "9007199254740993",
  ]) {
    assert.throws(() => parseAggregateNumber(badNum, "sum"), InvariantError);
  }
});
