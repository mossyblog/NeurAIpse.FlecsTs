import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { defineSlice, InvariantError } from "../src";
import type { ReadSession, Session } from "../src";
import { createTestEngine } from "../src/testing";

type AuditExt = Readonly<{
  list(limit?: number): Promise<readonly { id: string; at: Date }[]>;
}>;

const sampleRows = [
  { id: "row-1", at: new Date("2026-01-01T00:00:00.000Z") },
  { id: "row-2", at: new Date("2026-01-02T00:00:00.000Z") },
];

/**
 * @intent Negative extension tests run first: a slice that does not declare an extension is denied even when authorized by engine config; a slice omitted from extensionAccess is denied even when it declares the extension; prototype keys never resolve; and an undeclared-in-storage extension returns undefined.
 * @guards Fail-closed host storage extensions (ecs-core.md): neither slice code nor storage may bypass double-keyed allowlists (`slice.extensions` AND `extensionAccess`).
 */
void test("host storage extensions fail closed for undeclared slices, unapproved slices, prototype keys, and absent extensions", async () => {
  const undeclaredSlice = defineSlice({
    name: "undeclared",
    permissions: [{ action: "probe.read", label: "Probe read" }],
    definitions: () => ({}),
    setup: (ctx) => ({
      tryProbe: (context: VerifiedTenantContext) =>
        ctx.read(
          context,
          { permission: "probe.read", feature: "probe.enabled" },
          async (session) => ctx.extension<AuditExt>(session, "audit"),
        ),
    }),
  });

  const declaredUnauthorizedSlice = defineSlice({
    name: "unauthorized",
    extensions: ["audit", "absent", "toString", "constructor"],
    permissions: [{ action: "probe.read", label: "Probe read" }],
    definitions: () => ({}),
    setup: (ctx) => ({
      tryReadAudit: (context: VerifiedTenantContext) =>
        ctx.read(
          context,
          { permission: "probe.read", feature: "probe.enabled" },
          async (session) => ctx.extension<AuditExt>(session, "audit"),
        ),
      tryReadAbsent: (context: VerifiedTenantContext) =>
        ctx.read(
          context,
          { permission: "probe.read", feature: "probe.enabled" },
          async (session) => ctx.extension<AuditExt>(session, "absent"),
        ),
      tryProbeProto: (context: VerifiedTenantContext) =>
        ctx.read(
          context,
          { permission: "probe.read", feature: "probe.enabled" },
          async (session) => ({
            toStringExt: ctx.extension(session, "toString"),
            ctorExt: ctx.extension(session, "constructor"),
          }),
        ),
    }),
  });

  const world = createTestEngine({
    slices: [undeclaredSlice, declaredUnauthorizedSlice],
    actors: { alice: "all" },
    features: "all",
    extensions: () => ({
      audit: {
        list: async () => sampleRows,
      },
    }),
    extensionAccess: {
      audit: ["undeclared", "otherSlice"],
    },
  });

  const caller = await world.as("alice");

  // 1. Slice omitted `extensions: ["audit"]`, even though engine extensionAccess lists it.
  await assert.rejects(
    world
      .api<{
        tryProbe(ctx: VerifiedTenantContext): Promise<unknown>;
      }>("undeclared")
      .tryProbe(caller),
    (error: unknown) =>
      error instanceof InvariantError &&
      /did not declare storage extension audit/.test(error.message),
  );

  // 2. Slice declared `extensions: ["audit"]`, but extensionAccess omits "unauthorized".
  const unauthApi = world.api<{
    tryReadAudit(ctx: VerifiedTenantContext): Promise<unknown>;
    tryReadAbsent(ctx: VerifiedTenantContext): Promise<unknown>;
    tryProbeProto(
      ctx: VerifiedTenantContext,
    ): Promise<{ toStringExt: unknown; ctorExt: unknown }>;
  }>("unauthorized");

  await assert.rejects(
    unauthApi.tryReadAudit(caller),
    (error: unknown) =>
      error instanceof InvariantError &&
      /is not authorized to access storage extension audit/.test(error.message),
  );

  // 3. Prototype property keys never resolve through `capabilities.extensions`.
  const protoResult = await unauthApi.tryProbeProto(caller);
  assert.deepEqual(protoResult, {
    toStringExt: undefined,
    ctorExt: undefined,
  });

  // 4. Extension declared on slice but absent in storage returns undefined cleanly.
  assert.equal(await unauthApi.tryReadAbsent(caller), undefined);
});

/**
 * @intent An authorized slice reads an attached storage extension inside both read and command transactions with arrays/Dates preserved intact, and any escaped extension handle rejects once the transaction closes.
 * @guards Transaction-scoped lifetime of host extensions: extension callbacks execute inside the active transaction scope and cannot be retained past commit/abort.
 */
void test("authorized slice reads extension across read and command and rejects escaped handles", async () => {
  let escaped: AuditExt | undefined;

  const readerSlice = defineSlice({
    name: "reader",
    extensions: ["audit"],
    permissions: [
      { action: "audit.read", label: "Audit read" },
      { action: "audit.write", label: "Audit write" },
    ],
    definitions: () => ({}),
    guards: () => [() => true],
    setup: (ctx) => ({
      tryQueryAudit: (context: VerifiedTenantContext, limit?: number) =>
        ctx.read(
          context,
          { permission: "audit.read", feature: "audit.enabled" },
          async (session: ReadSession) => {
            const ext = ctx.extension<AuditExt>(session, "audit");
            assert.ok(ext);
            escaped = ext;
            return ext.list(limit);
          },
        ),
      tryWriteWithAudit: (
        context: VerifiedTenantContext,
        idempotencyKey: string,
      ) =>
        ctx.command(
          context,
          {
            command: "audit.mark",
            permission: "audit.write",
            feature: "audit.enabled",
            key: idempotencyKey,
            input: null,
            checkInput: async () => true,
            checkResult: async () => true,
          },
          async (session: Session) => {
            const ext = ctx.extension<AuditExt>(session, "audit");
            assert.ok(ext);
            const entries = await ext.list(1);
            assert.equal(entries.length, 1);
            assert.ok(entries[0]?.at instanceof Date);
            const entity = session.create({ name: `audit-${entries[0].id}` });
            return entity.id;
          },
        ),
    }),
  });

  const world = createTestEngine({
    slices: [readerSlice],
    actors: { alice: "all" },
    features: "all",
    extensions: () => ({
      audit: {
        list: async (limit?: number) => sampleRows.slice(0, limit ?? 10),
      },
    }),
    extensionAccess: {
      audit: ["reader"],
    },
  });

  const api = world.api<{
    tryQueryAudit(
      ctx: VerifiedTenantContext,
      limit?: number,
    ): Promise<readonly { id: string; at: Date }[]>;
    tryWriteWithAudit(ctx: VerifiedTenantContext, key: string): Promise<string>;
  }>("reader");
  const caller = await world.as("alice");

  const rows = await api.tryQueryAudit(caller, 2);
  assert.equal(rows.length, 2);
  assert.equal(rows[0]?.id, "row-1");
  assert.ok(rows[0]?.at instanceof Date);

  const entityId = await api.tryWriteWithAudit(caller, randomUUID());
  assert.ok(entityId);

  const handle = escaped;
  assert.ok(handle);
  await assert.rejects(() => handle.list(1), InvariantError);
});
