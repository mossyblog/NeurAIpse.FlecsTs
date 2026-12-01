import assert from "node:assert/strict";
import { test } from "node:test";
import { securityDecisionSchema } from "../src/contracts/security";
import type { Assignment, Grant } from "../src/contracts/security-model";
import type { SecurityRules } from "../src/security/data";
import { createReadSession } from "../src/ecs/session";
import { buildSecurityResolver } from "../src/security/policy/resolve";
import { wireDecision } from "../src/security/routes";
import { decideAction } from "../src/security/policy/verdict";
import type { Entry } from "../src/security/policy/verdict";
import { legacyDecisions } from "./security-resolution-golden";
import {
  hold,
  named,
  plant,
  receive,
  resolutionWorld,
  roleGranting,
  seedLegacyData,
  subjectNamed,
} from "./security-resolution-fixture";
import type {
  Handle,
  ResolutionWorld,
  Tx,
} from "./security-resolution-fixture";

const expiry = "2030-01-01T00:00:00.000Z";
const atExpiry = new Date(expiry);
const justBefore = new Date(Date.parse(expiry) - 1);
const justAfter = new Date(Date.parse(expiry) + 1);
const allow: Grant = { effect: "allow", enabled: true };
const deny: Grant = { effect: "deny", enabled: true };
const read = "invoice.read";
const create = "invoice.create";

const held = (decision: { permissions: ReadonlyMap<string, unknown> }) => [
  ...decision.permissions.keys(),
];

/** The resolver the platform runs for a managed actor, over one read session. */
async function mayDo(world: ResolutionWorld, actor: string, action: string) {
  const resolve = buildSecurityResolver(world.definitions);
  return world.ecs.transaction(world.tenant, (tx) =>
    resolve(createReadSession(tx), { actorId: actor }, action),
  );
}

type Parts = Readonly<{ subject: Handle; read: Handle; create: Handle }>;
type Arrange = (tx: Tx, world: ResolutionWorld, parts: Parts) => Promise<void>;

/** One subject, `invoice.read` and `invoice.create`, built by `arrange`; returns the world, the actor and the entity ids. */
async function arranged(
  arrange: Arrange,
  state: "active" | "suspended" = "active",
) {
  const world = resolutionWorld();
  const ids = { read: "", create: "", subject: "" };
  const actor = await world.build(async (tx, w) => {
    const made = await subjectNamed(tx, w, "s", state);
    const readPermission = await named(tx, w, "p:read", "permission", read);
    const createPermission = await named(
      tx,
      w,
      "p:create",
      "permission",
      create,
    );
    ids.read = readPermission.id;
    ids.create = createPermission.id;
    ids.subject = made.entity.id;
    await arrange(tx, w, {
      subject: made.entity,
      read: readPermission,
      create: createPermission,
    });
    return made.actor;
  });
  return { world, actor, ids };
}

/* ------------------------------------------------------------------ negatives: unreadable stored values */

/**
 * @intent A role grant edge whose stored value is malformed denies that one action even though another role validly allows it and the subject holds it personally, reports the role and action in errors, leaves the role's other actions allowed, and the managed-policy check refuses it.
 * @guards Fail closed (spec §5.6 step 7, D-37): an unreadable value never broadens access, and one bad edge must not take down the whole decision (the list read falls back edge by edge).
 */
void test("a malformed grant denies its action and nothing else", async () => {
  const { world, actor, ids } = await arranged(async (tx, w, parts) => {
    const faulty = await roleGranting(tx, w, "r:faulty", [
      [parts.read],
      [parts.create],
    ]);
    const sound = await roleGranting(tx, w, "r:sound", [[parts.read]]);
    await receive(w, parts.subject, faulty);
    await receive(w, parts.subject, sound);
    await hold(w, parts.subject, parts.read, allow);
  });
  const roleId = [...world.names].find(([, name]) => name === "r:faulty")?.[0];
  assert.ok(roleId);
  assert.equal(await mayDo(world, actor, read), true, "control: allowed");
  plant(world, roleId, "Grant", ids.read, { effect: "permit", enabled: true });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), [create]);
  assert.deepEqual(decision.errors, [
    { code: "malformed_grant", roleId, action: read },
  ]);
  assert.deepEqual(decision.effects?.get(read), {
    effect: "deny",
    source: "role",
  });
  assert.equal(await mayDo(world, actor, read), false);
  assert.equal(await mayDo(world, actor, create), true);
});

/**
 * @intent A personal hold whose stored value is malformed denies that action although a role allows it, and is reported as a malformed hold.
 * @guards Fail closed (D-37): a damaged personal entry might have been the deny that overrides the role, so the role's allow must not stand in for it.
 */
void test("a malformed personal hold denies the action despite a role allow", async () => {
  const { world, actor, ids } = await arranged(async (tx, w, parts) => {
    const role = await roleGranting(tx, w, "r:reader", [[parts.read]]);
    await receive(w, parts.subject, role);
    await hold(w, parts.subject, parts.read, deny);
  });
  assert.equal(await mayDo(world, actor, read), false, "control: denied");
  plant(world, ids.subject, "Grant", ids.read, { effect: "deny" });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), []);
  assert.deepEqual(decision.errors, [{ code: "malformed_hold", action: read }]);
  assert.equal(await mayDo(world, actor, read), false);
});

/**
 * @intent A role assignment whose stored value is malformed makes every action that role grants denied, even when a personal allow or another role would grant it, and is reported once per unreadable value.
 * @guards Fail closed (D-37): a damaged assignment could have been a disabled or expired one, or the gate of a deny role, so the role is neither trusted nor dropped (dropping it would remove its denies and broaden access).
 */
void test("a malformed assignment denies every action its role touches", async () => {
  const { world, actor, ids } = await arranged(async (tx, w, parts) => {
    const faulty = await roleGranting(tx, w, "r:denier", [
      [parts.read, deny],
      [parts.create],
    ]);
    const sound = await roleGranting(tx, w, "r:sound", [[parts.read]]);
    await receive(w, parts.subject, faulty);
    await receive(w, parts.subject, sound);
    await hold(w, parts.subject, parts.read, allow);
    await hold(w, parts.subject, parts.create, allow);
  });
  const roleId = [...world.names].find(([, name]) => name === "r:denier")?.[0];
  assert.ok(roleId);
  plant(world, ids.subject, "Assignment", roleId, {
    kind: "manual",
    enabled: "yes",
  });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), []);
  assert.deepEqual(
    decision.errors,
    [create, read].map((action) => ({
      code: "malformed_assignment",
      roleId,
      action,
    })),
  );
  assert.equal(await mayDo(world, actor, read), false);
  assert.equal(await mayDo(world, actor, create), false);
});

/**
 * @intent A pair value stored on a subject or role for a target it has no edge to confers nothing: an Assignment value without a Receives edge, and a Grant value without a Holds edge, grant no action.
 * @guards Entries come from edges and pair values only qualify them (D-16): a stray value (the shape the unit-1 guard test writes) must never mint access.
 */
void test("a pair value without its edge grants nothing", async () => {
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const role = await roleGranting(tx, w, "r:reader", [[parts.read]]);
    await parts.subject.set(w.definitions.assignment, role, {
      kind: "manual",
      enabled: true,
    });
    await parts.subject.set(w.definitions.grant, parts.create, allow);
  });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), []);
  assert.equal(decision.errors, undefined);
  assert.equal(await mayDo(world, actor, read), false);
  assert.equal(await mayDo(world, actor, create), false);
});

/* ------------------------------------------------------------------ negatives: who counts */

/**
 * @intent A suspended subject and an archived subject hold nothing even with a personal allow and a role allow; only the active subject, the control, holds them.
 * @guards Step 1 of §5.6: state gates every other entry, so a personal Holds edge cannot revive a suspended or archived subject.
 */
void test("a suspended or archived subject has nothing", async () => {
  const arrange: Arrange = async (tx, w, parts) => {
    const role = await roleGranting(tx, w, "r:reader", [[parts.read]]);
    await receive(w, parts.subject, role);
    await hold(w, parts.subject, parts.create, allow);
  };

  const active = await arranged(arrange);
  assert.deepEqual(held(await active.world.decide(active.actor)), [
    read,
    create,
  ]);
  const suspended = await arranged(arrange, "suspended");
  const decision = await suspended.world.decide(suspended.actor);
  assert.equal(decision.state, "suspended");
  assert.deepEqual(held(decision), []);
  assert.equal(await mayDo(suspended.world, suspended.actor, read), false);
  const archived = await arranged(arrange);
  await archived.world.build(async (tx) => {
    await (await tx.entityById(archived.ids.subject)).archive();
  });
  assert.equal(
    (await archived.world.decide(archived.actor)).state,
    "unresolved",
  );
  assert.equal(await mayDo(archived.world, archived.actor, create), false);
});

/**
 * @intent Several active personal entries for one action deny it, including two allows; one of them alone allows, and an expired second entry does not count.
 * @guards Fail closed (§5.6 step 5): an ambiguous personal decision must refuse, never pick one (reachable only when two permission entities carry the same action).
 */
void test("several active personal entries deny the action", async () => {
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const twin = await named(tx, w, "p:read-twin", "permission");
    await twin.set(w.definitions.action, read);
    await hold(w, parts.subject, parts.read, allow);
    await hold(w, parts.subject, twin, { ...allow, expiresAt: expiry });
  });
  const early = await world.decide(actor, undefined, { now: justBefore });
  assert.deepEqual(held(early), []);
  assert.deepEqual(early.effects?.get(read), {
    effect: "deny",
    source: "personal",
    expiresAt: expiry,
  });
  assert.deepEqual(
    held(await world.decide(actor, undefined, { now: atExpiry })),
    [read],
    "control: once the second entry has expired a single personal allow remains",
  );
});

/**
 * @intent An assignment that is a choice (pending, or approved), or a manual one the subject opted out of, does not make the subject hold the role; a plain manual assignment, the control, does.
 * @guards Fail closed until the opt-in flow exists (U11, synapse `security_memberships`): the storable `kind`, `choice` and `approval` values must never grant a role the resolver does not yet understand.
 */
void test("only a manual, enabled, not opted-out assignment holds a role", async () => {
  const requestedAt = "2029-01-01T00:00:00.000Z";
  const cases: [string, Assignment | undefined, boolean][] = [
    ["manual", { kind: "manual", enabled: true }, true],
    ["absent value", undefined, true],
    [
      "choice, pending",
      {
        kind: "choice",
        enabled: true,
        choice: "optIn",
        approval: "pending",
        requestedAt,
      },
      false,
    ],
    [
      "choice, approved",
      {
        kind: "choice",
        enabled: true,
        choice: "optIn",
        approval: "approved",
        requestedAt,
        decidedAt: "2029-02-01T00:00:00.000Z",
      },
      false,
    ],
    [
      "manual, opted out",
      { kind: "manual", enabled: true, choice: "optOut" },
      false,
    ],
  ];

  for (const [label, value, expected] of cases) {
    const { world, actor } = await arranged(async (tx, w, parts) => {
      const role = await roleGranting(tx, w, "r:reader", [[parts.read]]);
      await receive(w, parts.subject, role, value);
    });
    assert.equal(await mayDo(world, actor, read), expected, label);
  }
});

/* ------------------------------------------------------------------ negatives: time, enabled, deny */

/**
 * @intent A role allow whose grant expires, one whose assignment expires and a personal allow that expires each give access one millisecond before the expiry instant, and none at the instant itself or after.
 * @guards Exclusive expiry (D-8, `PermissionSliceTests.cs:633`, millisecond precision here against synapse's microseconds): off by one in the comparison would leave access for the whole expiry millisecond.
 */
void test("an allow gives no access from its exact expiry instant", async () => {
  for (const kind of ["grant", "assignment", "hold"] as const) {
    const { world, actor } = await arranged(async (tx, w, parts) => {
      if (kind === "hold") {
        await hold(w, parts.subject, parts.read, {
          ...allow,
          expiresAt: expiry,
        });
        return;
      }

      const role = await roleGranting(tx, w, "r:reader", [
        [
          parts.read,
          kind === "grant" ? { ...allow, expiresAt: expiry } : allow,
        ],
      ]);
      await receive(
        w,
        parts.subject,
        role,
        kind === "assignment"
          ? { kind: "manual", enabled: true, expiresAt: expiry }
          : undefined,
      );
    });
    const at = (now: Date) => world.decide(actor, undefined, { now });
    assert.deepEqual(held(await at(justBefore)), [read], `${kind} before`);
    assert.deepEqual(held(await at(atExpiry)), [], `${kind} at`);
    assert.deepEqual(held(await at(justAfter)), [], `${kind} after`);
  }
});

/**
 * @intent A disabled role allow, a disabled assignment and a disabled personal allow are ignored (no access), a disabled deny does not block a role allow, and a disabled personal deny does not override.
 * @guards A disabled entry is as if absent (§5.6 step 4): treating "disabled" as present would let a switched-off deny keep blocking, or a switched-off allow keep granting.
 */
void test("disabled entries are ignored", async () => {
  const off = { enabled: false } as const;
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const disabledGrant = await roleGranting(tx, w, "r:a", [
      [parts.read, { effect: "allow", ...off }],
    ]);
    const disabledAssignment = await roleGranting(tx, w, "r:b", [
      [parts.create],
    ]);
    await receive(w, parts.subject, disabledGrant);
    await receive(w, parts.subject, disabledAssignment, {
      kind: "manual",
      ...off,
    });
  });
  assert.deepEqual(held(await world.decide(actor)), []);
  const control = await arranged(async (tx, w, parts) => {
    const reader = await roleGranting(tx, w, "r:reader", [[parts.read]]);
    const blocker = await roleGranting(tx, w, "r:blocker", [
      [parts.read, { effect: "deny", ...off }],
    ]);
    await receive(w, parts.subject, reader);
    await receive(w, parts.subject, blocker);
    await hold(w, parts.subject, parts.read, { effect: "deny", ...off });
    await hold(w, parts.subject, parts.create, { effect: "allow", ...off });
  });
  assert.deepEqual(held(await control.world.decide(control.actor)), [read]);
});

/**
 * @intent Without a personal entry, a role deny beats a role allow for the same action: the action is absent from the permissions, the managed-policy check refuses it, and the decision records the deny.
 * @guards Deny wins (§5.6 step 6) and `permissions` stays allowed-only: a denied action listed as a key would pass the `permissions.has` check and fail open.
 */
void test("deny wins over allow without a personal entry", async () => {
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const allower = await roleGranting(tx, w, "r:allower", [
      [parts.read],
      [parts.create],
    ]);
    const denier = await roleGranting(tx, w, "r:denier", [[parts.read, deny]]);
    await receive(w, parts.subject, allower);
    await receive(w, parts.subject, denier);
  });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), [create]);
  assert.equal(decision.permissions.has(read), false);
  assert.deepEqual(decision.effects?.get(read), {
    effect: "deny",
    source: "role",
  });
  assert.equal(await mayDo(world, actor, read), false);
  assert.equal(await mayDo(world, actor, create), true);
});

/**
 * @intent With permanent-only, an expiring role allow and an expiring personal allow are dropped but an expiring role deny and a deny reached through an expiring assignment still count; without it all four count until they expire.
 * @guards The last-Superuser count (D-11, `PermissionSliceTests.cs:660`): a temporary deny must not vanish from a permanent-only evaluation, which would create a phantom surviving manager.
 */
void test("permanent-only drops expiring allows and keeps expiring denies", async () => {
  const future = "2999-01-01T00:00:00.000Z";
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const permanent = await roleGranting(tx, w, "r:permanent", [
      [parts.read],
      [parts.create],
    ]);
    const expiringDeny = await roleGranting(tx, w, "r:deny", [
      [parts.read, { ...deny, expiresAt: future }],
    ]);
    const expiringAssignmentDeny = await roleGranting(tx, w, "r:late", [
      [parts.create, deny],
    ]);
    await receive(w, parts.subject, permanent);
    await receive(w, parts.subject, expiringDeny);
    await receive(w, parts.subject, expiringAssignmentDeny, {
      kind: "manual",
      enabled: true,
      expiresAt: future,
    });
  });
  const now = new Date("2030-01-01T00:00:00.000Z");
  assert.deepEqual(held(await world.decide(actor, undefined, { now })), []);
  assert.deepEqual(
    held(await world.decide(actor, undefined, { now, permanentOnly: true })),
    [],
  );
  const allows = await arranged(async (tx, w, parts) => {
    const expiring = await roleGranting(tx, w, "r:expiring", [
      [parts.read, { ...allow, expiresAt: future }],
    ]);
    await receive(w, parts.subject, expiring);
    await hold(w, parts.subject, parts.create, { ...allow, expiresAt: future });
  });
  assert.deepEqual(held(await allows.world.decide(allows.actor)), [
    read,
    create,
  ]);
  assert.deepEqual(
    held(
      await allows.world.decide(allows.actor, undefined, {
        permanentOnly: true,
      }),
    ),
    [],
  );
  const viaAssignment = await arranged(async (tx, w, parts) => {
    const permanentGrant = await roleGranting(tx, w, "r:permanent", [
      [parts.read],
    ]);
    await receive(w, parts.subject, permanentGrant, {
      kind: "manual",
      enabled: true,
      expiresAt: future,
    });
  });
  assert.deepEqual(
    held(await viaAssignment.world.decide(viaAssignment.actor)),
    [read],
  );
  assert.deepEqual(
    held(
      await viaAssignment.world.decide(viaAssignment.actor, undefined, {
        permanentOnly: true,
      }),
    ),
    [],
    "a permanent grant reached through an expiring assignment is an expiring allow",
  );
});

/* ------------------------------------------------------------------ positives: personal override */

/**
 * @intent A personal allow overrides a role deny, and a personal deny overrides a role allow; the decision names the personal source.
 * @guards Personal override (D-8, §5.6 step 5): the decision of a directly held entry wins over every role, in both directions.
 */
void test("a personal entry overrides the roles in both directions", async () => {
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const denier = await roleGranting(tx, w, "r:denier", [[parts.read, deny]]);
    const allower = await roleGranting(tx, w, "r:allower", [[parts.create]]);
    await receive(w, parts.subject, denier);
    await receive(w, parts.subject, allower);
    await hold(w, parts.subject, parts.read, allow);
    await hold(w, parts.subject, parts.create, deny);
  });
  const decision = await world.decide(actor);
  assert.deepEqual(held(decision), [read]);
  assert.deepEqual(decision.effects?.get(read), {
    effect: "allow",
    source: "personal",
  });
  assert.deepEqual(decision.effects?.get(create), {
    effect: "deny",
    source: "personal",
  });
  assert.equal(await mayDo(world, actor, read), true);
  assert.equal(await mayDo(world, actor, create), false);
});

/**
 * @intent An expired or disabled personal entry stops overriding: the roles decide again, so an expired personal allow no longer rescues a role deny and an expired personal deny no longer blocks a role allow.
 * @guards Fallback (§5.6 steps 4-6): only an active personal entry takes over, so access follows the roles the moment a personal entry lapses.
 */
void test("a lapsed personal entry falls back to the roles", async () => {
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const denier = await roleGranting(tx, w, "r:denier", [[parts.read, deny]]);
    const allower = await roleGranting(tx, w, "r:allower", [[parts.create]]);
    await receive(w, parts.subject, denier);
    await receive(w, parts.subject, allower);
    await hold(w, parts.subject, parts.read, { ...allow, expiresAt: expiry });
    await hold(w, parts.subject, parts.create, { ...deny, enabled: false });
  });
  assert.deepEqual(
    held(await world.decide(actor, undefined, { now: justBefore })),
    [read, create],
    "before the expiry the personal allow overrides the role deny, and the disabled personal deny never counts so the role allow stands",
  );
  const later = await world.decide(actor, undefined, { now: atExpiry });
  assert.deepEqual(held(later), [create]);
  assert.deepEqual(later.effects?.get(read), {
    effect: "deny",
    source: "role",
  });
});

/**
 * @intent An allow that will expire reports its expiry on the decision, as the earliest expiry among the entries that decided it, and a permanent allow reports none.
 * @guards The additive `expiresAt` field: an explain screen must be able to say when access ends, without the field appearing for data that never expires.
 */
void test("the decision reports the earliest expiry that decided an action", async () => {
  const sooner = "2030-01-01T00:00:00.000Z";
  const later = "2031-01-01T00:00:00.000Z";
  const { world, actor } = await arranged(async (tx, w, parts) => {
    const role = await roleGranting(tx, w, "r:reader", [
      [parts.read, { ...allow, expiresAt: later }],
      [parts.create],
    ]);
    await receive(w, parts.subject, role, {
      kind: "manual",
      enabled: true,
      expiresAt: sooner,
    });
  });
  const decision = await world.decide(actor, undefined, { now: justBefore });
  assert.deepEqual(decision.effects?.get(read), {
    effect: "allow",
    source: "role",
    expiresAt: sooner,
  });
  assert.deepEqual(decision.effects?.get(create), {
    effect: "allow",
    source: "role",
    expiresAt: sooner,
  });
});

/**
 * @intent The managed-policy check decides at the current time: an allow that expired in the past refuses and one that expires far in the future allows.
 * @guards The resolver's default clock: it must not be frozen or ignored, or revoked-by-expiry access would live on.
 */
void test("the managed-policy check uses the current time", async () => {
  for (const [expiresAt, expected] of [
    ["2000-01-01T00:00:00.000Z", false],
    ["2999-01-01T00:00:00.000Z", true],
  ] as const) {
    const { world, actor } = await arranged(async (_tx, w, parts) => {
      await hold(w, parts.subject, parts.read, { ...allow, expiresAt });
    });
    assert.equal(await mayDo(world, actor, read), expected, expiresAt);
  }
});

/**
 * @intent A preview that replaces a cohort's rules still resolves with pair values: a cohort role that denies is applied only while the proposal includes the subject.
 * @guards Preview/enforcement parity: the proposal changes cohort inclusion only, and the entries of included roles resolve exactly as in enforcement.
 */
void test("a rules preview resolves cohort roles with their grant values", async () => {
  const world = resolutionWorld();
  const { actor, cohort } = await world.build(async (tx, w) => {
    const made = await subjectNamed(tx, w, "s", "active", {
      department: "Sales",
    });
    const permission = await named(tx, w, "p:read", "permission", read);
    const allower = await roleGranting(tx, w, "r:allower", [[permission]]);
    const denier = await roleGranting(tx, w, "r:denier", [[permission, deny]]);
    await receive(w, made.entity, allower);
    const group = await named(tx, w, "c:blockers", "cohort");
    await group.add(w.definitions.assigns, denier);
    return { actor: made.actor, cohort: group.id };
  });
  assert.deepEqual(held(await world.decide(actor)), [read]);
  const inSales: SecurityRules = [
    {
      key: "InSales",
      when: "all",
      criteria: [{ field: "department", operator: "equals", value: "Sales" }],
      then: "include",
    },
  ];
  const proposal = new Map([[cohort, inSales]]);
  assert.deepEqual(held(await world.decide(actor, proposal)), []);
});

/* ------------------------------------------------------------------ the pure decision rule */

const entry = (overrides: Partial<Entry>): Entry => ({
  effect: "allow",
  source: "role",
  enabled: true,
  ...overrides,
});

/**
 * @intent The pure rule gives the documented result for each combination of personal and role entries, expiry and permanent-only, without any storage.
 * @guards The §5.6 truth table in one place: the rule is what the engine-level tests exercise through storage, so a regression here cannot hide behind fixtures.
 */
void test("the decision rule matches the specification table", () => {
  const decide = (
    entries: Entry[],
    options: { now?: string; permanentOnly?: boolean } = {},
  ) =>
    decideAction(
      entries,
      undefined,
      options.now ?? "2030-01-01T00:00:00.000Z",
      options.permanentOnly ?? false,
    ).allowed;
  assert.equal(decide([]), false);
  assert.equal(decide([entry({})]), true);
  assert.equal(decide([entry({}), entry({ effect: "deny" })]), false);
  assert.equal(
    decide([entry({ effect: "deny" }), entry({ source: "personal" })]),
    true,
  );
  assert.equal(
    decide([entry({ source: "personal" }), entry({ source: "personal" })]),
    false,
  );
  assert.equal(
    decide([entry({ source: "personal", effect: "deny" }), entry({})]),
    false,
  );
  assert.equal(
    decide([entry({ expiresAt: "2030-01-01T00:00:00.000Z" })]),
    false,
  );
  assert.equal(
    decide([entry({ expiresAt: "2030-01-01T00:00:00.001Z" })]),
    true,
  );
  assert.equal(
    decide([entry({ expiresAt: "2030-01-01T00:00:00.001Z" })], {
      permanentOnly: true,
    }),
    false,
  );
  assert.equal(
    decide(
      [
        entry({}),
        entry({ effect: "deny", expiresAt: "2999-01-01T00:00:00.000Z" }),
      ],
      { permanentOnly: true },
    ),
    false,
  );
  assert.equal(
    decideAction([entry({})], "role", "2030-01-01T00:00:00.000Z", false)
      .allowed,
    false,
  );
});

/* ------------------------------------------------------------------ golden: legacy data decides as before */

/**
 * @intent Over the legacy dataset (no Assignment, Grant or Holds value anywhere) every subject's decision, the unknown-actor decision and a rules-preview decision equal, entry for entry and in order, what the resolver produced before the upgrade, and carry none of the new fields.
 * @guards Golden baseline (D-8, spec U6): an absent pair value is the default, so upgrading must not change a single existing decision; the golden values were captured from the pre-upgrade code.
 */
void test("legacy data decides exactly as before the upgrade", async () => {
  const world = resolutionWorld();
  const actors = await seedLegacyData(world);

  for (const [name, actor] of Object.entries(actors)) {
    assert.deepEqual(
      await world.normalised(actor),
      legacyDecisions[name],
      name,
    );
  }

  assert.deepEqual(
    await world.normalised("00000000-0000-4000-8000-000000000001"),
    legacyDecisions["unknown-actor"],
  );
  const cohort = [...world.names].find(([, name]) => name === "c:guarded")?.[0];
  assert.ok(cohort);
  assert.deepEqual(
    await world.normalised(
      actors["both-routes"] ?? "",
      new Map([[cohort, []]]),
    ),
    legacyDecisions["proposal-empties-guarded"],
  );
});

/**
 * @intent For every legacy subject and each of the three actions, the managed-policy check agrees with the golden decision, and the wire form of each legacy decision has exactly the old keys and still parses under the strict response schema.
 * @guards Enforcement and wire parity: the boolean the platform enforces and the JSON clients receive must not move for data without pair values.
 */
void test("legacy data keeps its enforcement and its wire form", async () => {
  const world = resolutionWorld();
  const actors = await seedLegacyData(world);

  for (const [name, actor] of Object.entries(actors)) {
    const golden = legacyDecisions[name] as {
      permissions: [string, unknown][];
    };
    const allowed = new Set(golden.permissions.map(([action]) => action));

    for (const action of [read, create, "invoice.void"]) {
      assert.equal(
        await mayDo(world, actor, action),
        allowed.has(action),
        `${name} ${action}`,
      );
    }

    const wire = wireDecision(await world.decide(actor));
    assert.deepEqual(Object.keys(wire), ["state", "cohorts", "permissions"]);

    for (const permission of wire.permissions) {
      assert.deepEqual(Object.keys(permission), ["action", "paths"]);
    }

    assert.ok(securityDecisionSchema.safeParse(wire).success, name);
  }
});

/**
 * @intent The wire form of a decision with a deny, a personal override, an expiry and an unreadable value carries `effect`, `source` and `expiresAt` on the allowed action, lists the refused actions under `denied` (never under `permissions`), carries `errors`, and parses under the strict response schema.
 * @guards The additive contract fields: a typed client must be able to read why an action is allowed or refused, and a refused action must never appear among the permissions.
 */
void test("the wire form carries effects, denials and errors", async () => {
  const { world, actor, ids } = await arranged(async (tx, w, parts) => {
    const denier = await roleGranting(tx, w, "r:denier", [
      [parts.create, deny],
    ]);
    await receive(w, parts.subject, denier);
    await hold(w, parts.subject, parts.read, { ...allow, expiresAt: expiry });
  });
  const wire = wireDecision(
    await world.decide(actor, undefined, { now: justBefore }),
  );
  assert.ok(securityDecisionSchema.safeParse(wire).success);
  assert.deepEqual(
    wire.permissions.map(({ action, effect, source, expiresAt }) => ({
      action,
      effect,
      source,
      expiresAt,
    })),
    [{ action: read, effect: "allow", source: "personal", expiresAt: expiry }],
  );
  assert.deepEqual(wire.denied, [
    { action: create, effect: "deny", source: "role" },
  ]);
  plant(world, ids.subject, "Grant", ids.read, { effect: "allow" });
  const damaged = wireDecision(await world.decide(actor));
  assert.ok(securityDecisionSchema.safeParse(damaged).success);
  assert.deepEqual(damaged.errors, [{ code: "malformed_hold", action: read }]);
  assert.deepEqual(
    damaged.permissions.map(({ action }) => action),
    [],
  );
  assert.deepEqual((damaged.denied ?? []).map(({ action }) => action).sort(), [
    create,
    read,
  ]);
});
