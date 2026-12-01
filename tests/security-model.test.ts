import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { z } from "zod";
import {
  assignmentSchema,
  defaultAssignment,
  defaultGrant,
  grantSchema,
  isSuperuserAssignment,
  labelSchema,
  resolveAssignment,
  resolveGrant,
  superuserAssignmentSchema,
} from "../src/contracts/security-model";
import {
  AccessError,
  InvariantError,
  Registry,
  ValidationError,
  Wildcard,
} from "../src";
import { composeSlices } from "../src/ecs/slice";
import { createEcs } from "../src/ecs/runtime";
import { createReadSession } from "../src/ecs/session";
import {
  registerSecurityDefinitions,
  securityPermissionPath,
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
  securitySlice,
} from "../src/security";
import type { SecurityDefinitions } from "../src/security";
import { explainPermissions } from "../src/security/policy/resolve";
import { createTestEngine } from "../src/testing";
import { securityVocabulary } from "../src/vocabulary/security";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { Double } from "./ecs-tx-double";
import {
  feature,
  later,
  pairLifecycle,
  probeSlice,
  readOptions,
} from "./security-model-fixture";

const at = "2030-01-01T00:00:00.000Z";
const earlier = "2029-06-01T00:00:00.000Z";

const forbidden = (error: unknown) =>
  error instanceof AccessError && error.code === "forbidden";

/** Whether `schema` rejects `value`, and so a stored value of that shape can never exist. */
function rejects(schema: z.ZodType, value: unknown): boolean {
  return !schema.safeParse(value).success;
}

/* ------------------------------------------------------------------ negatives: the stored shapes */

/**
 * @intent An assignment or grant carrying a key outside its shape (a role id, an owner, a second effect) is rejected, so a pair value cannot smuggle an entity reference or extra authority.
 * @guards Strict schemas: pair values are data of the edge only, never an entity id in a component (docs/modules.md "never store an entity id in a component").
 */
void test("pair value schemas reject unknown keys", () => {
  assert.ok(
    rejects(assignmentSchema, {
      kind: "manual",
      enabled: true,
      roleId: randomUUID(),
    }),
  );
  assert.ok(
    rejects(assignmentSchema, { kind: "manual", enabled: true, owner: "x" }),
  );
  assert.ok(
    rejects(grantSchema, { effect: "allow", enabled: true, action: "a.b" }),
  );
  assert.ok(rejects(grantSchema, { effect: "allow", enabled: true, extra: 1 }));
});

/**
 * @intent An expiry that is not canonical ISO-8601 UTC text (plain dates, local offsets, missing milliseconds, impossible dates, numbers) is rejected for both shapes.
 * @guards Expiry integrity: only a byte-stable UTC instant is stored, so text order is time order and a non-UTC or ambiguous expiry cannot silently shift when a grant lapses.
 */
void test("expiresAt must be a canonical UTC instant", () => {
  for (const bad of [
    "2030-01-01",
    "2030-01-01T00:00:00Z",
    "2030-01-01T00:00:00+10:00",
    "2030-01-01T00:00:00.000+00:00",
    "2030-01-01T10:00:00.000-05:00",
    "2030-02-30T00:00:00.000Z",
    "2030-13-01T00:00:00.000Z",
    "2030-01-01T25:00:00.000Z",
    "+275760-09-13T00:00:00.000Z",
    "-000001-01-01T00:00:00.000Z",
    "tomorrow",
    "",
    1_893_456_000_000,
    null,
  ]) {
    assert.ok(
      rejects(assignmentSchema, {
        kind: "manual",
        enabled: true,
        expiresAt: bad,
      }),
      `assignment accepted ${String(bad)}`,
    );
    assert.ok(
      rejects(grantSchema, { effect: "allow", enabled: true, expiresAt: bad }),
      `grant accepted ${String(bad)}`,
    );
  }
});

/**
 * @intent A choice assignment with no explicit choice, or the choice none, is rejected; so are a manual assignment that claims an approval or a request time, and an opt-in with no request time.
 * @guards The choice invariants ported from synapse.api AssignedRoleData: a membership choice must be explicit and a manual grant cannot masquerade as a pending opt-in.
 */
void test("a choice assignment needs an explicit choice and consistent approval fields", () => {
  assert.ok(rejects(assignmentSchema, { kind: "choice", enabled: true }));
  assert.ok(
    rejects(assignmentSchema, {
      kind: "choice",
      enabled: true,
      choice: "none",
    }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      kind: "manual",
      enabled: true,
      approval: "pending",
    }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      kind: "manual",
      enabled: true,
      requestedAt: at,
    }),
  );
  assert.ok(
    rejects(assignmentSchema, { kind: "manual", enabled: true, decidedAt: at }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      kind: "choice",
      enabled: true,
      choice: "optIn",
    }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      kind: "choice",
      enabled: true,
      choice: "optOut",
      requestedAt: at,
    }),
  );
});

/**
 * @intent An opt-in that is decided without a decision time, undecided with one, decided before it was requested, or expiring before it was requested is rejected.
 * @guards The approval timeline: a decision cannot precede its request and an expiry must follow the request, so an approval cannot be backdated into validity.
 */
void test("an opt-in timeline must be ordered", () => {
  const optIn = {
    kind: "choice",
    enabled: true,
    choice: "optIn",
    requestedAt: at,
  } as const;
  assert.ok(rejects(assignmentSchema, { ...optIn, approval: "approved" }));
  assert.ok(rejects(assignmentSchema, { ...optIn, approval: "rejected" }));
  assert.ok(
    rejects(assignmentSchema, {
      ...optIn,
      approval: "pending",
      decidedAt: later,
    }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      ...optIn,
      approval: "approved",
      decidedAt: earlier,
    }),
  );
  assert.ok(
    rejects(assignmentSchema, {
      ...optIn,
      approval: "pending",
      expiresAt: earlier,
    }),
  );
  assert.ok(
    rejects(assignmentSchema, { ...optIn, approval: "pending", expiresAt: at }),
  );
});

/**
 * @intent A grant effect outside allow and deny, a non-boolean enabled flag and a missing field are rejected for both shapes.
 * @guards Deny-by-default: an unknown effect must not parse, because a resolver that reads it as "not deny" would grant it.
 */
void test("grant effect and flags are closed", () => {
  for (const effect of ["permit", "ALLOW", "Deny", "", undefined, 1, null]) {
    assert.ok(rejects(grantSchema, { effect, enabled: true }), String(effect));
  }

  assert.ok(rejects(grantSchema, { effect: "allow", enabled: "yes" }));
  assert.ok(rejects(grantSchema, { effect: "allow" }));
  assert.ok(rejects(grantSchema, { enabled: true }));
  assert.ok(rejects(assignmentSchema, { kind: "manual" }));
  assert.ok(rejects(assignmentSchema, { kind: "owner", enabled: true }));
  assert.ok(rejects(assignmentSchema, { enabled: true }));
});

/**
 * @intent A Superuser assignment with an expiry, a disabled one, and a choice one are refused, an absent value counts through the default, and only a manual enabled permanent assignment counts as holding Superuser.
 * @guards D-1/D-11: a Superuser assignment cannot expire or be self-chosen, which keeps the last-Superuser count well defined and blocks self-elevation by opt-in.
 */
void test("a Superuser assignment must be manual, enabled and permanent", () => {
  assert.ok(
    rejects(superuserAssignmentSchema, {
      kind: "manual",
      enabled: true,
      expiresAt: at,
    }),
  );
  assert.ok(
    rejects(superuserAssignmentSchema, { kind: "manual", enabled: false }),
  );
  assert.ok(
    rejects(superuserAssignmentSchema, {
      kind: "choice",
      enabled: true,
      choice: "optOut",
    }),
  );
  assert.equal(
    isSuperuserAssignment({ kind: "manual", enabled: true, expiresAt: at }),
    false,
  );
  assert.equal(
    isSuperuserAssignment({ kind: "manual", enabled: false }),
    false,
  );
  assert.equal(
    isSuperuserAssignment({ kind: "choice", enabled: true, choice: "optOut" }),
    false,
  );
  assert.equal(isSuperuserAssignment({ kind: "manual", enabled: true }), true);
  assert.equal(isSuperuserAssignment(undefined), true);
});

/**
 * @intent A label that is blank, whitespace-only, over 200 characters, or not text is rejected, and an oversized label (5000 characters) never reaches storage.
 * @guards Physical limits: a component value is bounded by its schema so a label cannot grow a row toward the JSONB limits.
 */
void test("a label is bounded text", () => {
  assert.ok(rejects(labelSchema, ""));
  assert.ok(rejects(labelSchema, "   "));
  assert.ok(rejects(labelSchema, "x".repeat(201)));
  assert.ok(rejects(labelSchema, "x".repeat(5000)));
  assert.ok(rejects(labelSchema, 7));
  assert.equal(labelSchema.parse("  Finance  "), "Finance");
  assert.equal(labelSchema.parse("x".repeat(200)).length, 200);
});

/* ------------------------------------------------------------------ negatives: reviewed vocabulary */

/**
 * @intent A catalogue whose Assignment, Grant or Label entry has the same text for both contexts, a blank context, or no units is refused by the registry, while the shipped catalogue accepts.
 * @guards Vocabulary governance: a reviewed component needs two distinct reuse contexts; a term reviewed for one context only defeats the reuse review.
 */
void test("a reviewed component with one context is refused", () => {
  assert.doesNotThrow(() => new Registry(securityVocabulary));

  for (const name of ["Assignment", "Grant", "Label"] as const) {
    const entry = securityVocabulary.components[name];
    assert.notEqual(entry.contexts[0], entry.contexts[1], name);
    assert.ok(entry.units.trim(), name);
    assert.ok(entry.description.trim(), name);

    for (const contexts of [
      [entry.contexts[0], entry.contexts[0]],
      [entry.contexts[0], "  "],
    ] as const) {
      assert.throws(
        () =>
          new Registry({
            version: 1,
            components: {
              ...securityVocabulary.components,
              [name]: { ...entry, contexts },
            },
          }),
        InvariantError,
        name,
      );
    }
  }
});

/**
 * @intent The catalogue carries Assignment, Grant and Label with the schemas of the contracts, so the registered definitions parse exactly what the contract shapes parse.
 * @guards Vocabulary drift: a registered pair component must keep the strict contract schema; a looser copy would let a write through that the contract refuses.
 */
void test("the reviewed vocabulary uses the contract schemas", () => {
  assert.equal(
    securityVocabulary.components.Assignment.schema,
    assignmentSchema,
  );
  assert.equal(securityVocabulary.components.Grant.schema, grantSchema);
  assert.equal(securityVocabulary.components.Label.schema, labelSchema);
});

/* ------------------------------------------------------------------ negatives: the guard owns the new definitions */

/**
 * The security slice composed as production composes it, over two engines on one store: `seeding`
 * has no guard (fixtures and controls), `guarded` runs the slice's own composed guard, the only
 * authority over its definitions.
 */
async function guardedFixture() {
  const registry = new Registry(securityVocabulary);
  const composed = composeSlices(registry, [securitySlice]);
  const defs = composed.definitions.security as SecurityDefinitions;
  const storage = new Double();
  const seeding = createEcs({ registry, storage, guards: [] });
  const guarded = createEcs({ registry, storage, guards: composed.guards });
  const tenant = {
    tenantId: randomUUID(),
    actorId: randomUUID(),
  } as VerifiedTenantContext;
  const ids = await seeding.transaction(tenant, async (tx) => {
    const subject = await tx.entity(securitySubjectPath(tenant.actorId));
    const role = await tx.entity();
    const permission = await tx.entity(securityPermissionPath("orders.read"));
    const bare = await tx.entity();
    await subject.add(defs.subject);
    await subject.set(defs.state, "active");
    await role.add(defs.role);
    await permission.add(defs.permission);
    await permission.set(defs.action, "orders.read");
    // The actor is a real delegated administrator, as in security-grants: it may delegate the
    // permission and holds the per-entity grants, so a refusal below cannot be missing authority.
    await subject.add(defs.delegates, permission);

    for (const [resource, grant] of [
      [subject.id, "security.suspend"],
      [subject.id, "security.configure"],
      [role.id, "security.configure"],
    ] as const) {
      storage.resourceGrants.add(tenant, [resource, grant]);
    }

    return {
      subject: subject.id,
      role: role.id,
      permission: permission.id,
      bare: bare.id,
    };
  });
  return { defs, seeding, guarded, tenant, ids };
}

/**
 * @intent Through the real security guard, writing an Assignment or Grant pair value, a Holds edge, a Subject's Label, the Label of an entity that is no role, or the Root and System tags on existing entities is refused as forbidden for an administrator who holds no assignment grant, nothing is stored, and the very same writes succeed on an unguarded engine; the one write U5 grants, renaming a role the administrator holds security.configure on, goes through and is stored.
 * @guards Deny-by-default (D12 guard ownership): the new definitions belong to the security slice, whose guard grants them to a delegated administrator only through the narrow clauses (the user lifecycle of U4 is a Superuser's; U5's assignment, hold and ceiling writes need the assignment grant on the Subject, and its Label clause needs the configure grant on a role), so a hostile or buggy command cannot mint authority through them; the unguarded control proves the refusal is the guard's, not the shape's.
 */
void test("the security guard grants the new definitions only through its clauses", async () => {
  const { defs, seeding, guarded, tenant, ids } = await guardedFixture();
  const writes: Record<
    string,
    (
      tx: Parameters<Parameters<typeof seeding.transaction>[1]>[0],
    ) => Promise<void>
  > = {
    assignment: async (tx) => {
      const subject = await tx.entityById(ids.subject);
      const role = await tx.entityById(ids.role);
      await subject.set(defs.assignment, role, {
        kind: "manual",
        enabled: true,
      });
    },
    grant: async (tx) => {
      const role = await tx.entityById(ids.role);
      const permission = await tx.entityById(ids.permission);
      await role.set(defs.grant, permission, {
        effect: "allow",
        enabled: true,
      });
    },
    holds: async (tx) => {
      const subject = await tx.entityById(ids.subject);
      const permission = await tx.entityById(ids.permission);
      await subject.add(defs.holds, permission);
    },
    // An entity that is no role has no Label for an administrator to set.
    label: async (tx) => {
      await (await tx.entityById(ids.bare)).set(defs.label, "Superuser");
    },
    subjectLabel: async (tx) => {
      await (await tx.entityById(ids.subject)).set(defs.label, "Alex");
    },
    subjectGrant: async (tx) => {
      const subject = await tx.entityById(ids.subject);
      const permission = await tx.entityById(ids.permission);
      await subject.set(defs.grant, permission, {
        effect: "allow",
        enabled: true,
      });
    },
    root: async (tx) => {
      await (await tx.entityById(ids.bare)).add(defs.root);
    },
    system: async (tx) => {
      await (await tx.entityById(ids.role)).add(defs.system);
    },
  };

  // The administrator is authorised: writes the guard does grant (a role's version, and its Label under U5) go through.
  await guarded.transaction(tenant, async (tx) => {
    await (await tx.entityById(ids.role)).set(defs.version, 1);
    await (await tx.entityById(ids.role)).set(defs.label, "Billing");
  });

  for (const [name, write] of Object.entries(writes)) {
    await assert.rejects(guarded.transaction(tenant, write), forbidden, name);
  }

  await seeding.transaction(tenant, async (tx) => {
    const subject = await tx.entityById(ids.subject);
    const role = await tx.entityById(ids.role);
    assert.deepEqual(await subject.pairs(defs.assignment), []);
    assert.deepEqual(await role.pairs(defs.grant), []);
    assert.equal(await subject.has(defs.holds, Wildcard), false);
    assert.equal(await role.get(defs.label), "Billing");
    assert.equal(
      await (await tx.entityById(ids.bare)).get(defs.label),
      undefined,
    );
    assert.equal(await role.has(defs.system), false);
    assert.equal(await (await tx.entityById(ids.bare)).has(defs.root), false);
  });

  for (const [name, write] of Object.entries(writes)) {
    await seeding.transaction(tenant, write).catch((error: unknown) => {
      throw new Error(`control write ${name} failed: ${String(error)}`);
    });
  }
});

/* ------------------------------------------------------------------ spike S0 and positives */

function probe() {
  const world = createTestEngine({
    slices: [probeSlice],
    vocabulary: securityVocabulary,
    actors: { alice: "all" },
  });
  return { world, defs: world.defs<SecurityDefinitions>("securityShapes") };
}

/**
 * @intent Module code can write a pair value on an edge target with `entity.set(component, target, value)` and read it back with `pairs`, `fetch(component, target)` and `queryPairs` in a later Session, update it, and remove it with `remove(component, target)`, all through the public Session API.
 * @guards The data model's reliance on pair components for per-edge data (D-16): if a module could not write or enumerate a pair without engine internals the Assignment and Grant design would not be buildable on the module API.
 */
void test("the public Session pair API stores and enumerates per-edge values", async () => {
  const { world, defs } = probe();
  const alice = await world.workspace("alice");
  await pairLifecycle(alice, defs);
});

/**
 * @intent The registered Assignment and Grant definitions validate on write: through a session that is allowed to write, a value with an unknown key, an expiry that is not canonical UTC, or a choice assignment without a choice is rejected and nothing is stored.
 * @guards The schema is enforced at the storage boundary, not only in contracts, so a buggy command in any module cannot persist a shape the resolver would misread.
 */
void test("the registered pair components enforce their strict schemas on write", async () => {
  const { world, defs } = probe();
  const alice = await world.workspace("alice");
  const attempt = (work: Parameters<typeof alice.command<{ id: string }>>[1]) =>
    alice.command(
      {
        name: "security.probe.invalid",
        feature,
        permission: "security.configure",
        idempotencyKey: randomUUID(),
      },
      work,
    );

  for (const [component, value] of [
    [defs.assignment, { kind: "manual", enabled: true, owner: "x" }],
    [
      defs.assignment,
      { kind: "manual", enabled: true, expiresAt: "2030-01-01" },
    ],
    [defs.assignment, { kind: "choice", enabled: true }],
    [defs.grant, { effect: "permit", enabled: true }],
    [
      defs.grant,
      {
        effect: "allow",
        enabled: true,
        expiresAt: "2030-01-01T00:00:00+10:00",
      },
    ],
  ] as const) {
    await assert.rejects(
      attempt(async (session) => {
        const source = session.create();
        const target = session.create();
        (source.set as (c: unknown, t: unknown, v: unknown) => void)(
          component,
          target,
          value,
        );
        return { id: source.id };
      }),
      (error: unknown) =>
        error instanceof ValidationError || error instanceof z.ZodError,
      JSON.stringify(value),
    );
  }

  await alice.read(readOptions, async (read) => {
    assert.deepEqual(await read.queryPairs(defs.assignment), []);
    assert.deepEqual(await read.queryPairs(defs.grant), []);
  });
});

/**
 * @intent An edge with no stored pair value resolves to the defaults (manual, enabled, allow) both from the pure resolvers and from a Subject that Receives a Role through the engine, and a stored value wins over the default.
 * @guards Backwards compatibility: every Receives and Grants edge that exists today, written before the pair components existed, keeps its meaning of an enabled manual allow.
 */
void test("an absent pair value resolves to the defaults", async () => {
  assert.deepEqual(resolveAssignment(undefined), {
    kind: "manual",
    enabled: true,
  });
  assert.deepEqual(resolveGrant(undefined), { effect: "allow", enabled: true });
  assert.equal(resolveAssignment(undefined), defaultAssignment);
  assert.equal(resolveGrant(undefined), defaultGrant);
  assert.ok(Object.isFrozen(defaultAssignment));
  assert.ok(Object.isFrozen(defaultGrant));
  const stored = { kind: "manual", enabled: false } as const;
  assert.equal(resolveAssignment(stored), stored);
  assert.deepEqual(resolveGrant({ effect: "deny", enabled: true }), {
    effect: "deny",
    enabled: true,
  });

  const { world, defs } = probe();
  const alice = await world.workspace("alice");
  const ids = { subject: "", role: "", permission: "" };
  await alice.command(
    {
      name: "security.probe.legacy",
      feature,
      permission: "security.configure",
      idempotencyKey: randomUUID(),
    },
    async (session) => {
      const subject = session.create();
      const role = session.create();
      const permission = session.create();
      ids.subject = subject.id;
      ids.role = role.id;
      ids.permission = permission.id;
      subject.add(defs.subject).add(defs.receives, role);
      role.add(defs.role).add(defs.grants, permission);
      permission.add(defs.permission);
      return { id: subject.id };
    },
  );
  await alice.read(readOptions, async (read) => {
    const subject = await read.load(ids.subject);
    const role = await read.load(ids.role);
    assert.equal(await subject.fetch(defs.assignment, ids.role), undefined);
    assert.equal(await role.fetch(defs.grant, ids.permission), undefined);
    assert.deepEqual(
      resolveAssignment(await subject.fetch(defs.assignment, ids.role)),
      { kind: "manual", enabled: true },
    );
    assert.deepEqual(
      resolveGrant(await role.fetch(defs.grant, ids.permission)),
      { effect: "allow", enabled: true },
    );
  });
});

/**
 * @intent The fixed paths are exactly Security::Root and Security::Role::superuser, distinct from every other path the module builds, and the Superuser path cannot collide with a Subject or Permission path.
 * @guards Anchoring (D-1): the Superuser role and the lock anchor are found by path, so their spelling is a security contract and must not move or overlap another entity kind.
 */
void test("the Root and Superuser role paths are fixed and disjoint", () => {
  assert.equal(securityRootPath, "Security::Root");
  assert.equal(securitySuperuserRolePath, "Security::Role::superuser");
  const actor = randomUUID();
  const others = [
    securitySubjectPath(actor),
    securityPermissionPath("security.preview"),
    securityPermissionPath("superuser.read"),
  ];

  for (const path of others) {
    assert.notEqual(path, securityRootPath);
    assert.notEqual(path, securitySuperuserRolePath);
  }
});

/**
 * @intent The decision for a Subject is identical whether its edges carry no pair values or explicit default pair values (enabled manual assignment, enabled allow grant), and equals the pinned shape: state active, one direct path for each role, orders.read allowed.
 * @guards Golden decision (spec §5.9 P1/P3): adding the Assignment and Grant shapes must not change what the existing resolver decides until the resolution upgrade (U6) reads them.
 */
void test("the existing decision is unchanged by default pair values", async () => {
  const registry = new Registry(securityVocabulary);
  const definitions = registry.import({
    name: "Security",
    register: registerSecurityDefinitions,
  });
  const ecs = createEcs({ registry, storage: new Double(), guards: [] });
  const tenant = {
    tenantId: randomUUID(),
    actorId: randomUUID(),
  } as VerifiedTenantContext;
  const ids = await ecs.transaction(tenant, async (tx) => {
    const subject = await tx.entity(securitySubjectPath(tenant.actorId));
    const role = await tx.entity();
    const permission = await tx.entity(securityPermissionPath("orders.read"));
    await subject.add(definitions.subject);
    await subject.set(definitions.state, "active");
    await role.add(definitions.role);
    await permission.add(definitions.permission);
    await permission.set(definitions.action, "orders.read");
    await subject.add(definitions.receives, role);
    await role.add(definitions.grants, permission);
    return { role: role.id, permission: permission.id };
  });
  const decide = () =>
    ecs.transaction(tenant, async (tx) => {
      const decision = await explainPermissions(
        createReadSession(tx),
        definitions as SecurityDefinitions,
        tenant.actorId,
      );
      return JSON.parse(
        JSON.stringify({ ...decision, permissions: [...decision.permissions] }),
      ) as unknown;
    });
  const expected = {
    state: "active",
    cohorts: [],
    permissions: [["orders.read", [{ roleId: ids.role, includedBy: [] }]]],
  };
  const before = await decide();
  assert.deepEqual(before, expected);

  await ecs.transaction(tenant, async (tx) => {
    const subject = await tx.entity(securitySubjectPath(tenant.actorId));
    const role = await tx.entityById(ids.role);
    const permission = await tx.entityById(ids.permission);
    await subject.set(definitions.assignment, role, {
      kind: "manual",
      enabled: true,
    });
    await role.set(definitions.grant, permission, {
      effect: "allow",
      enabled: true,
    });
  });
  assert.equal(JSON.stringify(await decide()), JSON.stringify(before));
});
