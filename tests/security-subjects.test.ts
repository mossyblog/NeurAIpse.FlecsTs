import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { AccessError, InvariantError } from "../src";
import { defineSlice } from "../src";
import type { Session, SliceContext } from "../src";
import { createReadSession } from "../src/ecs/session";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type { SecurityDefinitions } from "../src/security";
import { securitySubjectPath } from "../src/security";
import {
  buildSecurityResolver,
  findSubject,
} from "../src/security/policy/resolve";
import { holdsSuperuser } from "../src/security/shared/superuser";
import type { TestWorld } from "../src/testing";
import { createTestEngine } from "../src/testing";
import {
  expectedHolders,
  holderScenario,
  provisioningApi,
  provisioningFeature,
  provisioningSlice,
  runRoleVariants,
  scenarioNames,
} from "./membership-provisioning-fixture";
import { subjectsWorld } from "./security-subjects-fixture";
import type { SubjectsWorld } from "./security-subjects-fixture";

const refused = (expected: string) => (error: unknown) =>
  error instanceof AccessError && error.code === expected;

const key = () => randomUUID();

/** A tenant with two Superusers, a delegated administrator with a full ceiling, and a plain member. */
const standard = () =>
  subjectsWorld({
    root: { role: "superuser" },
    second: { role: "superuser" },
    admin: {
      ceiling: true,
      grants: ["security.preview", "security.configure", "security.suspend"],
    },
    member: {},
  });

/** A tenant whose only Superuser is `root`, and a delegated administrator who may suspend. */
const sole = () =>
  subjectsWorld({
    root: { role: "superuser" },
    admin: { ceiling: true, grants: ["security.suspend"] },
    member: {},
  });

const instant = "2030-06-01T00:00:00.000Z";

/** Everything the world stores about a Subject, for before and after comparisons. */
async function snapshot(world: SubjectsWorld, name: string) {
  const actor = world.as(name).actorId;
  return JSON.stringify([await world.stored(actor), world.membership(actor)]);
}

/* ------------------------------------------------------------------ negatives: who may do what */

/**
 * @intent A delegated administrator who holds security.configure and a ceiling of every declared action, and has the per-entity grants, is refused when it creates a user or offboards one; nothing is stored and no membership changes.
 * @guards I3 (spec 5.8): only a Superuser creates or offboards a Subject, whatever else the actor holds. The refusal is the command's own check; the guard and the database repeat it (see the guard test below).
 */
void test("a delegated administrator cannot create or offboard a user", async () => {
  const world = await standard();
  const admin = world.as("admin");
  const newcomer = randomUUID();
  const before = await snapshot(world, "member");

  await assert.rejects(
    world.security.subjects.trySave(
      admin,
      { actor: newcomer, name: "Newcomer" },
      key(),
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.subjects.tryOffboard(
      admin,
      world.as("member").actorId,
      { version: 0 },
      key(),
    ),
    refused("forbidden"),
  );
  assert.equal(await world.stored(newcomer), undefined);
  assert.equal(world.membership(newcomer), undefined);
  assert.equal(await snapshot(world, "member"), before);
});

/**
 * @intent Through the security guard alone, a delegated administrator, a plain member and an actor with no Subject are refused every write the lifecycle makes (tagging a new Subject, setting a label, taking another Subject's role, archiving it, giving it a role), and a Superuser makes the very same writes.
 * @guards I3 and D12 (spec 5.8): the lifecycle clauses of the guard grant only a Superuser; a command of another slice cannot use them on behalf of anyone else. The Superuser control proves each refusal is the clause's, not a missing definition.
 */
void test("the guard grants the Subject lifecycle writes to a Superuser only", async () => {
  const newcomer = randomUUID();
  const writes: Readonly<
    Record<string, (world: SubjectsWorld, session: Session) => Promise<string>>
  > = {
    "tag a new Subject": async (world, session) =>
      (await session.create({ path: securitySubjectPath(newcomer) })).add(
        world.definitions.subject,
      ).id,
    "set a label": async (world, session) =>
      (await session.load(world.id("member"))).set(
        world.definitions.label,
        "Renamed",
      ).id,
    "take another Subject's role": async (world, session) =>
      (await session.load(world.id("second"))).remove(
        world.definitions.receives,
        await session.ref(world.id("superuserRole")),
      ).id,
    "archive another Subject": async (_world, session) =>
      (await session.load(_world.id("member"))).archive().id,
    "give another Subject a role": async (world, session) =>
      (await session.load(world.id("member"))).add(
        world.definitions.receives,
        await session.ref(world.id("reader")),
      ).id,
  };

  for (const [name, write] of Object.entries(writes)) {
    for (const actor of ["admin", "member"]) {
      const world = await standard();
      const before = await snapshot(world, "member");
      await assert.rejects(
        world.probe.run(world.as(actor), (session) => write(world, session)),
        refused("forbidden"),
        `${actor}: ${name}`,
      );
      assert.equal(await snapshot(world, "member"), before, name);
    }

    const world = await standard();
    await assert.rejects(
      world.probe.run(world.stranger(), (session) => write(world, session)),
      refused("forbidden"),
      `stranger: ${name}`,
    );
    await world.probe.run(world.as("root"), (session) => write(world, session));
  }
});

/**
 * @intent A Superuser cannot suspend, restore, offboard or change the state of its own Subject: the commands refuse it as forbidden and the guard refuses the raw writes (State, archive), while the same writes on another Subject go through.
 * @guards I1 (spec 5.8, D-10): separation of duties; not even a Superuser edits its own access. The guard veto is what stops a command that skips the command-level check, since the component clause alone would grant a Superuser a State write.
 */
void test("no actor changes its own access, a Superuser included", async () => {
  const world = await standard();
  const root = world.as("root");
  const own = world.id("root");

  await assert.rejects(
    world.security.subjects.trySuspend(
      root,
      { actor: root.actorId, version: 0, suspended: true },
      key(),
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.subjects.tryOffboard(
      root,
      root.actorId,
      { version: 0 },
      key(),
    ),
    refused("forbidden"),
  );

  for (const [name, write] of Object.entries({
    "set its State": async (session: Session) =>
      (await session.load(own)).set(world.definitions.state, "suspended").id,
    "archive itself": async (session: Session) =>
      (await session.load(own)).archive().id,
    "drop its own role": async (session: Session) =>
      (await session.load(own)).remove(
        world.definitions.receives,
        await session.ref(world.id("superuserRole")),
      ).id,
  })) {
    await assert.rejects(
      world.probe.run(root, write),
      refused("forbidden"),
      name,
    );
  }

  assert.equal((await world.stored(root.actorId))?.state, "active");
  assert.equal((await world.stored(root.actorId))?.archived, false);
  // The control: the same State write on another Subject is granted.
  await world.probe.run(
    root,
    async (session) =>
      (await session.load(world.id("member"))).set(
        world.definitions.state,
        "suspended",
      ).id,
  );
  assert.equal(
    (await world.stored(world.as("member").actorId))?.state,
    "suspended",
  );
});

/**
 * @intent A System role and the Root entity are immutable: not even a Superuser can add a grant to the Superuser role, bump its version, tag it as something else or tag another entity as the Root, through the guard; saveRole on it is forbidden and a cohort cannot assign it. The same writes on an ordinary role go through.
 * @guards I6 (spec 5.8): the Superuser role is data that defines authority; if any route could change it, "Superuser" would no longer mean "every declared action". The ordinary-role control proves the veto, not a missing clause, is what refuses.
 */
void test("System roles and the Root are immutable through every route", async () => {
  const world = await standard();
  const root = world.as("root");
  const superuser = world.id("superuserRole");
  const reader = world.id("reader");
  const permission = async (session: Session) =>
    session.lookup("Security::Permission::invoice.read");

  for (const [name, write] of Object.entries({
    "add a grant": async (session: Session, role: string) =>
      (await session.load(role)).add(
        world.definitions.grants,
        (await permission(session)) ?? (await session.ref(role)),
      ).id,
    "bump its version": async (session: Session, role: string) =>
      (await session.load(role)).set(world.definitions.version, 7).id,
  })) {
    await assert.rejects(
      world.probe.run(root, (session) => write(session, superuser)),
      refused("forbidden"),
      name,
    );
    await world.probe.run(root, (session) => write(session, reader));
  }

  await assert.rejects(
    world.probe.run(
      root,
      async (session) =>
        (await session.load(world.id("root"))).add(world.definitions.root).id,
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.probe.run(
      root,
      async (session) =>
        (await session.load(superuser)).add(world.definitions.cohort).id,
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.roles.trySave(
      root,
      { roleId: superuser, version: 0, actions: ["invoice.read"] },
      key(),
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.cohorts.trySave(
      root,
      {
        cohortId: world.id("cohort"),
        version: 0,
        roleIds: [superuser],
        rules: [],
      },
      key(),
    ),
    refused("forbidden"),
  );
  // The control: an ordinary role can be assigned by a cohort and configured.
  await world.security.cohorts.trySave(
    root,
    { cohortId: world.id("cohort"), version: 0, roleIds: [reader], rules: [] },
    key(),
  );
});

/**
 * @intent The last Superuser cannot be suspended: a delegated administrator that may suspend gets last_superuser, the Subject is unchanged and its version did not move; the same suspension succeeds while another Superuser survives, and the one left then cannot be suspended in turn.
 * @guards I4 and D-11 (spec 5.8): the tenant must keep a Superuser, or nothing could create users again. The administrator is the one actor that can reach it, since a Superuser cannot act on itself and the others survive.
 */
void test("the last Superuser cannot be suspended", async () => {
  const world = await sole();
  const admin = world.as("admin");
  const root = world.as("root");
  const before = await snapshot(world, "root");

  await assert.rejects(
    world.security.subjects.trySuspend(
      admin,
      { actor: root.actorId, version: 0, suspended: true },
      key(),
    ),
    refused("last_superuser"),
  );
  assert.equal(await snapshot(world, "root"), before);

  const pair = await standard();
  await pair.security.subjects.trySuspend(
    pair.as("admin"),
    { actor: pair.as("root").actorId, version: 0, suspended: true },
    key(),
  );
  assert.equal(
    (await pair.stored(pair.as("root").actorId))?.state,
    "suspended",
  );
  await assert.rejects(
    pair.security.subjects.trySuspend(
      pair.as("admin"),
      { actor: pair.as("second").actorId, version: 0, suspended: true },
      key(),
    ),
    refused("last_superuser"),
  );
  assert.equal((await pair.stored(pair.as("second").actorId))?.state, "active");
});

/**
 * @intent Suspending a Superuser is refused when the only other Superuser is itself suspended, has an expiring assignment, has a disabled one, or holds the role through an opt-in or opt-out choice: none of them counts as a survivor.
 * @guards D-11 and D-31: the survivor count is the count of Superusers that the resolver and the database both recognise; a count that included a suspended or expiring one would let the last working Superuser be removed.
 */
void test("a survivor that is suspended, expiring, disabled or a choice is not a survivor", async () => {
  const survivors: Readonly<
    Record<string, { state?: "suspended"; assignment?: unknown }>
  > = {
    suspended: { state: "suspended" },
    expiring: {
      assignment: { kind: "manual", enabled: true, expiresAt: instant },
    },
    disabled: { assignment: { kind: "manual", enabled: false } },
    optedOut: {
      assignment: { kind: "manual", enabled: true, choice: "optOut" },
    },
    optedIn: {
      assignment: {
        kind: "choice",
        enabled: true,
        choice: "optIn",
        approval: "approved",
        requestedAt: "2029-01-01T00:00:00.000Z",
        decidedAt: "2029-01-02T00:00:00.000Z",
      },
    },
  };

  for (const [name, other] of Object.entries(survivors)) {
    const world = await subjectsWorld({
      root: { role: "superuser" },
      other: { role: "superuser", ...other },
      admin: { ceiling: true, grants: ["security.suspend"] },
    });
    await assert.rejects(
      world.security.subjects.trySuspend(
        world.as("admin"),
        { actor: world.as("root").actorId, version: 0, suspended: true },
        key(),
      ),
      refused("last_superuser"),
      name,
    );
    assert.equal(
      (await world.stored(world.as("root").actorId))?.state,
      "active",
    );
  }
});

/**
 * @intent A Superuser who is suspended, whose assignment expires, is disabled, or is an opt-in has no authority: it cannot create a user, its decision lists nothing, and its ceiling is not widened (saveRole is forbidden).
 * @guards D-1 and D-31 (spec 5.4): "Superuser" is data that must be currently valid; a suspended or expiring one must not keep the authority of the role.
 */
void test("a suspended or expiring Superuser has no authority", async () => {
  const variants: Readonly<
    Record<string, { state?: "suspended"; assignment?: unknown }>
  > = {
    suspended: { state: "suspended" },
    expiring: {
      assignment: { kind: "manual", enabled: true, expiresAt: instant },
    },
    disabled: { assignment: { kind: "manual", enabled: false } },
    optedOut: {
      assignment: { kind: "manual", enabled: true, choice: "optOut" },
    },
  };

  for (const [name, variant] of Object.entries(variants)) {
    const world = await subjectsWorld({
      root: { role: "superuser" },
      weak: { role: "superuser", ...variant, grants: ["security.configure"] },
    });
    const weak = world.as("weak");
    await assert.rejects(
      world.security.subjects.trySave(
        weak,
        { actor: randomUUID(), name: "N" },
        key(),
      ),
      refused("forbidden"),
      name,
    );
    await assert.rejects(
      world.security.roles.trySave(
        weak,
        { roleId: world.id("reader"), version: 0, actions: ["invoice.read"] },
        key(),
      ),
      refused("forbidden"),
      name,
    );
    assert.equal((await world.decide(weak.actorId)).permissions.size, 0, name);
  }
});

/**
 * @intent Saving a user whose Subject exists answers subject_exists and persists nothing: the existing Subject, its label and its membership are unchanged, and no entity is added; a path held by something that is not a Subject is not_found; a role that is unknown or archived rolls the whole save back, including the membership.
 * @guards I3, I10 and D-3 (spec 5.5): save is atomic with the membership write; a refused save must not leave a membership behind, and a second save must never overwrite a user.
 */
void test("save refuses an existing user and rolls back completely", async () => {
  const world = await standard();
  const root = world.as("root");
  const member = world.as("member");
  const before = await snapshot(world, "member");

  await assert.rejects(
    world.security.subjects.trySave(
      root,
      { actor: member.actorId, name: "Overwrite" },
      key(),
    ),
    refused("subject_exists"),
  );
  assert.equal(await snapshot(world, "member"), before);

  const newcomer = randomUUID();
  await assert.rejects(
    world.security.subjects.trySave(
      root,
      { actor: newcomer, name: "Newcomer", roleIds: [randomUUID()] },
      key(),
    ),
    refused("not_found"),
  );
  assert.equal(await world.stored(newcomer), undefined);
  assert.equal(world.membership(newcomer), undefined);

  const squatted = randomUUID();
  await world.inspect("root", async (tx) => {
    await tx.entity(securitySubjectPath(squatted));
  });
  await assert.rejects(
    world.security.subjects.trySave(
      root,
      { actor: squatted, name: "S" },
      key(),
    ),
    refused("not_found"),
  );
  assert.equal(world.membership(squatted), undefined);
});

/**
 * @intent Offboarding with a stale version is stale_version and changes nothing: the Subject stays live with its roles and its membership; the right version then offboards it.
 * @guards I7 (spec 5.8): optimistic concurrency on an existing entity; a caller that saw an older Subject must not archive a newer one.
 */
void test("offboarding a stale revision changes nothing", async () => {
  const world = await standard();
  const member = world.as("member");
  const before = await snapshot(world, "member");

  await assert.rejects(
    world.security.subjects.tryOffboard(
      world.as("root"),
      member.actorId,
      { version: 5 },
      key(),
    ),
    refused("stale_version"),
  );
  assert.equal(await snapshot(world, "member"), before);
  await world.security.subjects.tryOffboard(
    world.as("root"),
    member.actorId,
    { version: 0 },
    key(),
  );
  assert.equal((await world.stored(member.actorId))?.archived, true);
});

/* ------------------------------------------------------------------ positives */

/**
 * @intent A Superuser saves a user with a name and roles: the Subject is tagged, active, labelled and versioned 0, its membership is exactly security.managed, the roles are received, and the resolver moves from unresolved to active; saving a user with the Superuser role makes a second Superuser whose decision lists every declared action but the seed capability security.bootstrap.
 * @guards The user lifecycle (spec 5.5): save is one transaction of the Subject and the membership; a second Superuser is made only by a Superuser (spec 5.4).
 */
void test("a Superuser saves users, including a second Superuser", async () => {
  const world = await sole();
  const root = world.as("root");
  const newcomer = randomUUID();
  assert.equal((await world.decide(newcomer)).state, "unresolved");
  const { id } = await world.security.subjects.trySave(
    root,
    { actor: newcomer, name: "Newcomer", roleIds: [world.id("reader")] },
    key(),
  );
  const stored = await world.stored(newcomer);
  assert.equal(stored?.id, id);
  assert.deepEqual(
    [stored?.tagged, stored?.state, stored?.label, stored?.version],
    [true, "active", "Newcomer", 0],
  );
  assert.deepEqual(stored?.receives, [world.id("reader")]);
  assert.deepEqual(world.membership(newcomer), ["security.managed"]);
  assert.equal((await world.decide(newcomer)).state, "active");

  const deputy = randomUUID();
  await world.security.subjects.trySave(
    root,
    { actor: deputy, name: "Deputy", roleIds: [world.id("superuserRole")] },
    key(),
  );
  const decision = await world.decide(deputy);
  // Every declared action but the seed capability, which no managed decision confers (D-51).
  const conferred = world.catalogue.entries
    .map((entry) => entry.action)
    .filter((action) => action !== "security.bootstrap");
  assert.deepEqual([...decision.permissions.keys()].sort(), conferred.sort());
  assert.deepEqual(
    [...decision.permissions.values()].map(([path]) => path?.roleId),
    conferred.map(() => world.id("superuserRole")),
  );
  // The new Superuser can save in turn.
  await world.security.subjects.trySave(
    world.actingAs(deputy),
    { actor: randomUUID(), name: "Third" },
    key(),
  );
});

/**
 * @intent Offboarding archives the Subject, takes its roles, holds, ceiling and facts, and deletes its membership in one command; the Subject then drops out of the list and explaining it is not_found; saving the same actor again restores it clean, active, labelled anew and with a higher version, and a membership again.
 * @guards I10 and D-12 (spec 5.5): offboarding is a hard revoke and leaves no authority that a later save could bring back.
 */
void test("offboarding clears access and a re-save starts clean", async () => {
  const world = await sole();
  const root = world.as("root");
  const leaver = randomUUID();
  await world.security.subjects.trySave(
    root,
    { actor: leaver, name: "Leaver", roleIds: [world.id("reader")] },
    key(),
  );
  await world.inspect("root", async (tx) => {
    const subject = await tx.entity(securitySubjectPath(leaver));
    const permission = await tx.lookup("Security::Permission::invoice.read");
    await subject.set(world.definitions.facts, { department: "Sales" });

    if (permission) {
      await subject.add(world.definitions.holds, permission);
      await subject.add(world.definitions.delegates, permission);
    }
  });
  await world.security.subjects.tryOffboard(
    root,
    leaver,
    { version: 0 },
    key(),
  );
  const left = await world.stored(leaver);
  assert.deepEqual(
    [left?.archived, left?.receives, left?.holds, left?.delegates, left?.facts],
    [true, [], [], [], undefined],
  );
  assert.equal(world.membership(leaver), undefined);
  assert.equal(
    (await world.security.subjects.tryQuery(root, {})).subjects.some(
      (item) => item.actor === leaver,
    ),
    false,
  );
  await assert.rejects(
    world.security.subjects.tryExplain(root, leaver),
    refused("not_found"),
  );

  await world.security.subjects.trySave(
    root,
    { actor: leaver, name: "Returned" },
    key(),
  );
  const back = await world.stored(leaver);
  assert.deepEqual(
    [back?.archived, back?.state, back?.label, back?.version, back?.receives],
    [false, "active", "Returned", 2, []],
  );
  assert.deepEqual(world.membership(leaver), ["security.managed"]);
});

/**
 * @intent The user list shows live Subjects with their state, name, version and roles, pages by limit and cursor without repeating or skipping one, omits an offboarded Subject, lists a Subject that has no label as nameless and one with no state as unresolved, skips an entity whose name is not an actor id, and shows a delegated administrator only the Subjects it holds a grant on.
 * @guards Reads (spec 5.7): a list never fails on damaged data, never leaks what the caller may not inspect, and a page is stable.
 */
void test("the user list is paged, tolerant and filtered by what the caller may inspect", async () => {
  const world = await standard();
  const root = world.as("root");
  await world.inspect("root", async (tx) => {
    const junk = await tx.entity("Security::Subject::not-an-actor");
    await junk.add(world.definitions.subject);
    const bare = await tx.entity(securitySubjectPath(randomUUID()));
    await bare.add(world.definitions.subject);
  });
  const all = (await world.security.subjects.tryQuery(root, {})).subjects;
  assert.equal(all.length, 5, "four seeded users and the bare one");
  assert.ok(
    all.some((item) => item.state === "unresolved" && !("name" in item)),
  );
  assert.deepEqual(all.find((item) => item.name === "second")?.roleIds, [
    world.id("superuserRole"),
  ]);

  const seen: string[] = [];
  let cursor: string | undefined;

  do {
    const page = await world.security.subjects.tryQuery(root, {
      limit: 2,
      ...(cursor ? { cursor } : {}),
    });
    assert.ok(page.subjects.length <= 2);
    seen.push(...page.subjects.map((item) => item.actor));
    cursor = page.nextCursor;
  } while (cursor);

  assert.deepEqual([...seen].sort(), all.map((item) => item.actor).sort());
  await assert.rejects(
    world.security.subjects.tryQuery(root, { limit: 101 }),
    /too_big|Too big|<=100|100/,
  );
  // The delegated administrator holds a grant on every seeded entity, but not on the bare Subject.
  const visible = (
    await world.security.subjects.tryQuery(world.as("admin"), {})
  ).subjects;
  assert.equal(visible.length, 4);
});

/**
 * @intent A Superuser saves a role with any declared action even though no Permission entity exists for it yet and no per-entity grant is held; the entity is created and the role grants it. An action nobody declared is still refused. The catalogue lists every declared action once, with inTenant true exactly for the ones the tenant already holds.
 * @guards D-6 and D-30 (spec 5.4, 5.3): the Superuser's ceiling is every declared action and it is exempt from per-entity grants, enforced by the helper and the guard alike; the catalogue shows what is materialised.
 */
void test("a Superuser configures roles with its widened ceiling and reads the catalogue", async () => {
  const world = await subjectsWorld(
    { root: { role: "superuser" } },
    { materialised: false },
  );
  const root = world.as("root");
  const listed = async () =>
    new Map(
      (await world.security.catalogue.tryQuery(root)).permissions.map(
        (entry) => [entry.action, entry.inTenant],
      ),
    );
  const declared = world.catalogue.entries.map((entry) => entry.action);
  const before = await listed();
  assert.deepEqual([...before.keys()], declared);
  assert.ok([...before.values()].every((held) => !held));

  const { id } = await world.security.roles.trySave(
    root,
    {
      roleId: world.id("reader"),
      version: 0,
      actions: ["invoice.read", "security.users.save"],
    },
    key(),
  );
  assert.equal(id, world.id("reader"));
  const after = await listed();
  assert.deepEqual(
    [...after].filter(([, held]) => held).map(([action]) => action),
    declared.filter((action) =>
      ["invoice.read", "security.users.save"].includes(action),
    ),
  );
  await assert.rejects(
    world.security.roles.trySave(
      root,
      { roleId: world.id("reader"), version: 1, actions: ["never.declared"] },
      key(),
    ),
    refused("validation_failed"),
  );
});

/**
 * @intent The platform resolver answers yes to every declared action for a Superuser and no to an action nobody declared, and a Superuser decided without the catalogue fails closed with an invariant error instead of being treated as a plain member.
 * @guards Spec 5.6 step 2 and D-38: the seam U6 left is closed with "every declared action", and a missing catalogue cannot silently narrow or widen it.
 */
void test("the managed resolver gives a Superuser every declared action and fails closed without the catalogue", async () => {
  const world = await sole();
  const asked = (
    resolve: ReturnType<typeof buildSecurityResolver>,
    name: string,
    permission: string,
  ) =>
    world.inspect("root", (tx) =>
      resolve(createReadSession(tx), world.as(name), permission),
    );
  const resolver = buildSecurityResolver(world.definitions, world.catalogue);
  assert.equal(await asked(resolver, "root", "security.users.save"), true);
  assert.equal(await asked(resolver, "member", "security.users.save"), false);
  assert.equal(await asked(resolver, "root", "never.declared"), false);
  await assert.rejects(
    asked(buildSecurityResolver(world.definitions), "root", "invoice.read"),
    (error: unknown) =>
      error instanceof InvariantError &&
      /needs the catalogue/.test(error.message),
  );
});

/* ------------------------------------------------------------------ parity */

const parityWorld = (names: readonly string[]) =>
  Promise.resolve(
    createTestEngine({
      slices: [provisioningSlice, parityProbe],
      actors: Object.fromEntries(names.map((name) => [name, "all"])),
      features: "all",
    }),
  );

/**
 * @intent Over one set of stored rows (active, suspended, state-less, expiring, disabled, choice, opt-in, opt-out, other role, no role, untagged, archived), the TypeScript holdsSuperuser and the in-memory copy of the SQL predicate name exactly the same holders, and they are the two plain Superusers.
 * @guards R4 and D-31 (spec 6.1): the TypeScript predicate that authorises a command and the database predicate that guards the membership write must agree; the database is narrower than the schema, and the TypeScript is narrowed to match.
 */
void test("the TypeScript Superuser predicate agrees with the in-memory one over the shared scenario", async () => {
  await runParityScenario(await parityWorld(scenarioNames));
});

/**
 * @intent Without the System tag, without the Role tag, or under an archived Role, Subject or Security segment, the would-be holder is no Superuser for the TypeScript predicate either.
 * @guards D-1 and D-31: the system role is found by its exact shape and path; an impostor or a retired container confers nothing, in both languages.
 */
void test("the TypeScript predicate refuses an impostor role and a retired container", async () => {
  await runParityVariants(() => parityWorld(["holder"]));
});

/** What the parity probe declares and runs under. */
const parityPermission = "parity.read";

/**
 * A slice that asks the TypeScript predicate `holdsSuperuser` about a list of actors inside a read, so a test can set it
 * beside the SQL predicate (or the Double's copy of it) over the same stored rows.
 */
const parityProbe = defineSlice({
  name: "parity",
  requires: ["security"],
  permissions: [{ action: parityPermission, label: "Parity probe" }],
  definitions: () => ({}),
  setup(ctx: SliceContext) {
    const defs = ctx.required.security as SecurityDefinitions;
    return {
      /** The actors among `actors` that the TypeScript predicate calls Superusers, lower-case, ascending. */
      holders: (context: VerifiedTenantContext, actors: readonly string[]) =>
        ctx.read(
          context,
          { permission: parityPermission, feature: provisioningFeature },
          async (read) => {
            const holders: string[] = [];

            for (const actor of actors) {
              const subject = await findSubject(read, defs, actor);

              if (subject && (await holdsSuperuser(read, defs, subject))) {
                holders.push(actor.toLowerCase());
              }
            }

            return holders.sort();
          },
        ),
    };
  },
});

type ParityApi = Readonly<{
  holders(
    context: VerifiedTenantContext,
    actors: readonly string[],
  ): Promise<string[]>;
}>;

const parityApi = (world: TestWorld) => world.api<ParityApi>("parity");

/**
 * The shared Superuser-predicate scenario of the membership provisioning tests, asked of the TypeScript predicate
 * as well: the Subjects it names (active, suspended, state-less, expiring, disabled, choice, opt-in and opt-out, other
 * role, no role, untagged, archived) give exactly the holders the database function lists, and those are
 * exactly the two plain Superusers.
 * @param world - A world of the provisioning slice and the parity probe whose actors are `scenarioNames`.
 */
async function runParityScenario(world: TestWorld): Promise<void> {
  const junk = randomUUID();
  const id = (name: string) => world.actors[name] ?? junk;
  const api = provisioningApi(world);
  const outsider = await world.as("outsider");
  await api.seed(outsider, holderScenario(id));
  await api.archive(outsider, id("archived"));

  const sql = await api.superusers(outsider);
  const typescript = await parityApi(world).holders(
    outsider,
    scenarioNames.map(id),
  );
  assert.deepEqual(
    typescript,
    [...sql],
    "TypeScript and SQL name the same holders",
  );
  assert.deepEqual(typescript, [...expectedHolders(id)]);
}

/**
 * The role-level variants of the predicate (no `System` tag, no `Role` tag, an archived `Role`, `Subject` or `Security`
 * segment), asked of the TypeScript predicate: each leaves its would-be holder a non-Superuser, as the database says.
 * @param makeWorld - A fresh world with one actor, `holder`, per call.
 */
async function runParityVariants(
  makeWorld: () => Promise<TestWorld>,
): Promise<void> {
  const worlds: TestWorld[] = [];
  await runRoleVariants(async () => {
    const next = await makeWorld();
    worlds.push(next);
    return next;
  });
  assert.equal(worlds.length, 5, "every variant ran");

  for (const world of worlds) {
    const holder = await world.as("holder");
    assert.deepEqual(
      await parityApi(world).holders(holder, [holder.actorId]),
      [],
      "the TypeScript predicate refuses the variant too",
    );
  }
}
