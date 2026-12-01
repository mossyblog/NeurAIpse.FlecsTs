import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { Pool } from "pg";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { createPostgresTestEngine } from "../src/testing/postgres";
import {
  AccessError,
  InvariantError,
  createEcsEngine,
  defineSlice,
} from "../src";
import type { Guard } from "../src";
import { postgresAdapter } from "../src/postgres";
import {
  securitySlice,
  securityVocabulary,
  type SecurityFeature,
} from "../src/security-entry";
import { securitySubjectPath } from "../src/security/data";
import { createEcs } from "../src/ecs/runtime";
import { Registry } from "../src/ecs/registry";
import { registerSecurityDefinitions } from "../src/security/data";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required for custom guard integration",
  );
}

const isForbidden = (error: unknown) =>
  error instanceof AccessError && error.code === "forbidden";

const permissive: Guard = () => {};

const restrictive: Guard = () => {
  throw new AccessError("forbidden");
};

const itemsSlice = defineSlice({
  name: "items",
  permissions: [
    { action: "items.read", label: "Read items", feature: "items.enabled" },
    { action: "items.save", label: "Save items", feature: "items.enabled" },
  ],
  definitions: (registry) => ({
    item: registry.tag("Item"),
  }),
  guards: (defs) => [
    (ctx) => {
      if (
        ctx.mutation.type === "create" ||
        (ctx.mutation.type === "addTag" && ctx.mutation.tag === defs.item)
      ) {
        return ctx.read.hasOperationAccess("items.save", "items.enabled");
      }

      return false;
    },
  ],
  setup(ctx) {
    return Object.freeze({
      trySave: (context: VerifiedTenantContext, idempotencyKey: string) =>
        ctx.command(
          context,
          {
            command: "items.save",
            permission: "items.save",
            feature: "items.enabled",
            key: idempotencyKey,
            input: null,
            checkInput: async () => true,
            checkResult: async () => true,
          },
          async (session) => {
            const entity = session.create();
            entity.add(ctx.definitions.item);
            return entity.id;
          },
        ),
    });
  },
});

function buildGuardedEngine(
  pool: Pool,
  verifyIdentity: (credential: string) => Promise<string | null>,
  customGuards?: readonly Guard[],
) {
  if (customGuards && customGuards.length === 0) {
    throw new InvariantError("custom guards list must not be empty");
  }

  return createEcsEngine({
    storage: postgresAdapter(pool, verifyIdentity),
    vocabulary: securityVocabulary,
    modules: [securitySlice, itemsSlice],
    guards: customGuards,
  }).seal();
}

/** Seed an operator who may suspend a subject but holds no delegated security scope. */
async function seedUndelegatedOperator(runtime: Pool, admin: Pool) {
  const tenant = randomUUID();
  const operator = randomUUID();
  const target = randomUUID();
  const verify = async (credential: string) =>
    credential === "operator" ? operator : null;

  await admin.query(
    "INSERT INTO jarvis.memberships VALUES ($1,$2,ARRAY['security.suspend'])",
    [tenant, operator],
  );
  await admin.query(
    "INSERT INTO jarvis.features VALUES ($1,'security.enabled',true)",
    [tenant],
  );

  const registry = new Registry();
  const d = registerSecurityDefinitions(registry);
  const fixture = postgresAdapter(runtime, verify);
  const seed = createEcs({ registry, storage: fixture, guards: [] });
  const setup = await fixture.authenticate("operator", tenant);
  const subject = await seed.transaction(setup, async (tx) => {
    const entity = await tx.entity(securitySubjectPath(target));
    await entity.add(d.subject);
    await entity.set(d.state, "active");
    return entity.id;
  });

  await admin.query(
    "INSERT INTO jarvis.resource_grants (tenant_id,actor_id,resource_id,permission) VALUES ($1,$2,$3,'security.suspend')",
    [tenant, operator, subject],
  );
  return { tenant, target, subject, verify };
}

async function suspensionState(admin: Pool, tenant: string, subject: string) {
  const { rows } = await admin.query<{ count: string }>(
    "SELECT count(*) FROM jarvis.components WHERE tenant_id=$1 AND entity_id=$2 AND value #>> '{}' = 'suspended'",
    [tenant, subject],
  );
  return Number(rows[0]?.count);
}

/**
 * @intent A custom guard that always allows cannot approve a request the slice's own guards deny: an operator with no delegated security scope stays forbidden and nothing changes.
 * @guards Custom guards are AND-only extras; they must never replace or widen the default slice guards (deny-by-default).
 */
void test("custom guards are AND-only: a permissive guard cannot approve what the slice guards deny", async () => {
  const runtime = new Pool({ connectionString: runtimeUrl });
  const admin = new Pool({ connectionString: adminUrl });

  try {
    const { tenant, target, subject, verify } = await seedUndelegatedOperator(
      runtime,
      admin,
    );
    const plan = { actor: target, version: 0, suspended: true };

    const defaults = buildGuardedEngine(runtime, verify);
    const defaultSecurity = defaults.slice<SecurityFeature>("security");
    assert.ok(defaultSecurity);
    await assert.rejects(
      defaultSecurity.subjects.trySuspend(
        await defaults.authenticate("operator", tenant),
        plan,
        randomUUID(),
      ),
      isForbidden,
    );
    assert.equal(await suspensionState(admin, tenant, subject), 0);

    const custom = buildGuardedEngine(runtime, verify, [permissive]);
    const customSecurity = custom.slice<SecurityFeature>("security");
    assert.ok(customSecurity);
    await assert.rejects(
      customSecurity.subjects.trySuspend(
        await custom.authenticate("operator", tenant),
        plan,
        randomUUID(),
      ),
      isForbidden,
    );
    assert.equal(await suspensionState(admin, tenant, subject), 0);
  } finally {
    await admin.end();
    await runtime.end();
  }
});

/** Seed a tenant and member with items permissions. */
async function seedItemsMember(admin: Pool) {
  const tenant = randomUUID();
  const actor = randomUUID();
  const verify = async (credential: string) =>
    credential === "fixture" ? actor : null;

  await admin.query(
    "INSERT INTO jarvis.memberships (tenant_id,actor_id,permissions) VALUES ($1,$2,$3)",
    [tenant, actor, ["items.save", "items.read"]],
  );
  await admin.query(
    "INSERT INTO jarvis.features (tenant_id,name,enabled) VALUES ($1,'items.enabled',true)",
    [tenant],
  );
  const count = async () =>
    Number(
      (
        await admin.query<{ count: string }>(
          "SELECT count(*) FROM jarvis.tags WHERE tenant_id=$1 AND name='Item'",
          [tenant],
        )
      ).rows[0]?.count,
    );
  return { tenant, verify, count };
}

/**
 * @intent A custom guard that allows everything leaves a request the slice guards allow succeeding, exactly as with the default guards.
 * @guards Adding a permissive custom guard must not break or block legitimate requests.
 */
void test("a permissive custom guard does not block a request the slice guards allow", async () => {
  const runtime = new Pool({ connectionString: runtimeUrl });
  const admin = new Pool({ connectionString: adminUrl });

  try {
    const { tenant, verify, count } = await seedItemsMember(admin);
    const defaults = buildGuardedEngine(runtime, verify);
    const itemsDefault = defaults.slice<{
      trySave(ctx: VerifiedTenantContext, key: string): Promise<string>;
    }>("items");
    assert.ok(itemsDefault);
    await itemsDefault.trySave(
      await defaults.authenticate("fixture", tenant),
      randomUUID(),
    );
    assert.equal(await count(), 1);

    const permitted = buildGuardedEngine(runtime, verify, [permissive]);
    const itemsPermitted = permitted.slice<{
      trySave(ctx: VerifiedTenantContext, key: string): Promise<string>;
    }>("items");
    assert.ok(itemsPermitted);
    await itemsPermitted.trySave(
      await permitted.authenticate("fixture", tenant),
      randomUUID(),
    );
    assert.equal(await count(), 2);
  } finally {
    await admin.end();
    await runtime.end();
  }
});

/**
 * @intent A custom guard that denies vetoes a request the slice guards would allow, even alongside a permissive guard, and nothing is written.
 * @guards Custom guards are AND-ed with the slice guards, so any single denial must stop the command.
 */
void test("a restrictive custom guard vetoes a request the slice guards allow", async () => {
  const runtime = new Pool({ connectionString: runtimeUrl });
  const admin = new Pool({ connectionString: adminUrl });

  try {
    const { tenant, verify, count } = await seedItemsMember(admin);
    const defaults = buildGuardedEngine(runtime, verify);
    const itemsDefault = defaults.slice<{
      trySave(ctx: VerifiedTenantContext, key: string): Promise<string>;
    }>("items");
    assert.ok(itemsDefault);
    await itemsDefault.trySave(
      await defaults.authenticate("fixture", tenant),
      randomUUID(),
    );
    assert.equal(await count(), 1);

    const restricted = buildGuardedEngine(runtime, verify, [
      permissive,
      restrictive,
    ]);
    const itemsRestricted = restricted.slice<{
      trySave(ctx: VerifiedTenantContext, key: string): Promise<string>;
    }>("items");
    assert.ok(itemsRestricted);
    await assert.rejects(
      itemsRestricted.trySave(
        await restricted.authenticate("fixture", tenant),
        randomUUID(),
      ),
      isForbidden,
    );
    assert.equal(await count(), 1);
  } finally {
    await admin.end();
    await runtime.end();
  }
});

/**
 * @intent A slice returning an empty guard array denies writes by default on Postgres, and an engine composition wrapper rejecting empty custom guard lists fails closed before touching Postgres.
 * @guards Zero-guard deny-by-default invariant: missing custom or slice guards must never leave writes unguarded.
 */
void test("an empty custom guard list fails closed and zero-guard slices deny by default", async () => {
  const runtime = new Pool({ connectionString: runtimeUrl });

  try {
    assert.throws(
      () => buildGuardedEngine(runtime, async () => null, []),
      /custom guards list must not be empty/,
    );
  } finally {
    await runtime.end();
  }

  const zeroGuardSlice = defineSlice({
    name: "zeroGuard",
    definitions: (reg) => ({ Mark: reg.tag("ZeroGuardMark") }),
    guards: () => [],
  });
  const world = await createPostgresTestEngine({
    slices: [securitySlice, zeroGuardSlice],
    vocabulary: securityVocabulary,
    actors: { admin: ["zero.save"] },
    features: ["zero.enabled"],
  });

  try {
    const ws = await world.workspace("admin");
    const defs = world.defs<{ Mark: ReturnType<Registry["tag"]> }>("zeroGuard");
    await assert.rejects(
      ws.command(
        {
          name: "zero.save",
          permission: "zero.save",
          feature: "zero.enabled",
          idempotencyKey: randomUUID(),
        },
        async (session) => session.create().add(defs.Mark).id,
      ),
      isForbidden,
    );
  } finally {
    await world.end();
  }
});
