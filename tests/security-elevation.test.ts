import assert from "node:assert/strict";
import { test } from "node:test";
import { securityRootPath } from "../src/security";
import {
  attach,
  department,
  elevationWorld,
  key,
  plantRole,
  rawWrite,
  receive,
  refused,
  shapeCohort,
  subjectState,
} from "./security-elevation-fixture";
import type { SubjectsWorld } from "./security-elevation-fixture";

/** Bring a suspended Subject back through the command, as `as`. */
const reactivate = (world: SubjectsWorld, as: string, name: string) =>
  world.security.subjects.trySuspend(
    world.as(as),
    { actor: world.as(name).actorId, version: 0, suspended: false },
    key(),
  );

/** The same change as a raw write, so only the guard decides it. */
const rawReactivate = (world: SubjectsWorld, as: string, name: string) =>
  rawWrite(
    world,
    as,
    async (session) =>
      (await session.load(world.id(name))).set(
        world.definitions.state,
        "active",
      ).id,
  );

/** Ways a suspended `member` can hold more than the administrator's ceiling (invoice.read, invoice.save, invoice.void, security.suspend, security.preview) allows. */
const aboveTheCeiling: Readonly<
  Record<string, (world: SubjectsWorld) => Promise<void>>
> = {
  "a role it receives": async (world) =>
    receive(
      world,
      "member",
      await plantRole(world, "wide", ["security.users.save"]),
    ),
  "a role whose only entry above the ceiling is a deny": async (world) =>
    receive(
      world,
      "member",
      await plantRole(world, "wide", [
        ["security.users.save", { effect: "deny", enabled: true }],
      ]),
    ),
  "a role whose entry above the ceiling is switched off": async (world) =>
    receive(
      world,
      "member",
      await plantRole(world, "wide", [
        ["security.users.save", { effect: "allow", enabled: false }],
      ]),
    ),
  "a direct hold": (world) =>
    attach(world, "member", "holds", "security.users.save"),
  "a ceiling of its own": (world) =>
    attach(world, "member", "delegates", "security.users.save"),
  "a role of a cohort that includes it": async (world) =>
    shapeCohort(world, {
      rules: department("Sales"),
      members: ["member"],
      roleIds: [await plantRole(world, "wide", ["security.users.save"])],
    }),
};

/**
 * @intent A delegated administrator whose ceiling covers every action, with the suspend grant on the Subject, cannot bring a suspended Superuser back, whether the Subject receives the Superuser role directly or through a cohort that includes it: the command is forbidden and the Subject's State, version and edges are exactly as they were; a Superuser can.
 * @guards I3 and I2 (spec 5.8, D-65): reactivating hands back the role, so it is assigning the Superuser role; before this check `State` active restored a suspended Superuser for anyone holding security.suspend on it. The administrator has the full ceiling, so only the Superuser requirement can refuse it.
 */
void test("a delegated administrator cannot bring a suspended Superuser back", async () => {
  for (const unguarded of [true, false]) {
    const world = await elevationWorld({ unguarded });
    const before = await subjectState(world, "retired");
    await assert.rejects(
      reactivate(world, "admin", "retired"),
      refused("forbidden"),
    );
    assert.equal(await subjectState(world, "retired"), before);

    await shapeCohort(world, {
      rules: department("Sales"),
      members: ["member"],
      roleIds: [world.id("superuserRole")],
    });
    const member = await subjectState(world, "member");
    await assert.rejects(
      reactivate(world, "admin", "member"),
      refused("forbidden"),
    );
    assert.equal(await subjectState(world, "member"), member);

    await reactivate(world, "root", "retired");
    assert.equal(
      (await world.stored(world.as("retired").actorId))?.state,
      "active",
    );
  }
});

/**
 * @intent Through the production guard, a raw write of State active on a suspended Superuser (or on a Subject that holds more than the administrator's ceiling) is refused to a delegated administrator that holds security.suspend on it, and granted to a Superuser; the same write on a Subject inside the ceiling is granted.
 * @guards D-65: the guard repeats the command's reactivation rule, since the guard decides every write whoever issues it; without the veto the component clause alone grants a State write to anyone with the suspend grant. The in-ceiling control shows the veto, not a missing grant, is what refuses.
 */
void test("the guard refuses a raw reactivation the administrator may not make", async () => {
  const world = await elevationWorld();
  await assert.rejects(
    rawReactivate(world, "admin", "retired"),
    refused("forbidden"),
  );
  assert.equal(
    (await world.stored(world.as("retired").actorId))?.state,
    "suspended",
  );

  for (const [name, hold] of Object.entries(aboveTheCeiling)) {
    const holder = await elevationWorld();
    await hold(holder);
    await assert.rejects(
      rawReactivate(holder, "admin", "member"),
      refused("forbidden"),
      name,
    );
    assert.equal(
      (await holder.stored(holder.as("member").actorId))?.state,
      "suspended",
      name,
    );
    await rawReactivate(holder, "root", "member");
  }

  const inside = await elevationWorld();
  await receive(
    inside,
    "member",
    await plantRole(inside, "narrow", ["invoice.read"]),
  );
  await rawReactivate(inside, "admin", "member");
  assert.equal(
    (await inside.stored(inside.as("member").actorId))?.state,
    "active",
  );
  await rawReactivate(world, "root", "retired");
});

/**
 * @intent A delegated administrator cannot bring back a Subject that holds an action above its ceiling, by any route (a role, a role with only a deny or a disabled entry above the ceiling, a direct hold, a ceiling of its own, or a role of an included cohort): the command is forbidden, nothing is written, and a Superuser can reactivate the same Subject.
 * @guards I2 (spec 5.8, D-65): "cannot grant above own authority" extends to bringing access back; every entry counts whatever its effect, as D-46 counts denies and disabled grants for an assignment. Run with no guard so only the command's own check can refuse.
 */
void test("a delegated administrator cannot bring back a Subject holding more than its ceiling", async () => {
  for (const [name, hold] of Object.entries(aboveTheCeiling)) {
    const world = await elevationWorld({ unguarded: true });
    await hold(world);
    const before = await subjectState(world, "member");
    await assert.rejects(
      reactivate(world, "admin", "member"),
      refused("forbidden"),
      name,
    );
    assert.equal(await subjectState(world, "member"), before, name);

    await reactivate(world, "root", "member");
    assert.equal(
      (await world.stored(world.as("member").actorId))?.state,
      "active",
      name,
    );
  }
});

/**
 * @intent A delegated administrator that holds the suspend grant brings back a suspended Subject whose role, direct hold and cohort role all lie inside its ceiling: the State becomes active and the version moves once.
 * @guards D-65 positive control: the rule must not turn the ordinary restore into a Superuser-only act, and the ceiling check reads the Subject's own holdings, not the administrator's.
 */
void test("a delegated administrator brings back a Subject inside its ceiling", async () => {
  const world = await elevationWorld();
  await receive(
    world,
    "member",
    await plantRole(world, "narrow", ["invoice.read"]),
  );
  await attach(world, "member", "holds", "invoice.save");
  await shapeCohort(world, {
    rules: department("Sales"),
    members: ["member"],
    roleIds: [await plantRole(world, "viewer", ["security.preview"])],
  });
  const command = {
    actor: world.as("member").actorId,
    version: 0,
    suspended: false,
  };
  await world.security.subjects.trySuspend(world.as("admin"), command, key());
  const stored = await world.stored(world.as("member").actorId);
  assert.equal(stored?.state, "active");
  assert.equal(stored?.version, 1);
});

/**
 * @intent In a tenant whose Security::Root has lost its tag, a Superuser cannot bring a suspended Superuser back (forbidden, the Subject stays suspended at its version), while the same Superuser can still bring back an ordinary suspended Subject.
 * @guards D-42 and D-65: a command that can change who the Superusers are refuses to run unlocked, so a missing Root is refused when the target receives the Superuser role, as it is for suspending one, and tolerated for a Subject that involves no Superuser. A suspended Superuser holds nothing yet, so only the role it receives tells the command the Root is needed.
 */
void test("a suspended Superuser is not brought back where the Root is missing", async () => {
  const world = await elevationWorld({ unguarded: true });
  await world.inspect("root", async (tx) => {
    // `world.id("root")` is the Subject of that name; the Root entity is found by its path.
    const root = await tx.lookup(securityRootPath);
    await root?.remove(world.definitions.root);
  });
  const before = await subjectState(world, "retired");
  await assert.rejects(
    reactivate(world, "root", "retired"),
    refused("forbidden"),
  );
  assert.equal(await subjectState(world, "retired"), before);
  await reactivate(world, "root", "member");
  assert.equal(
    (await world.stored(world.as("member").actorId))?.state,
    "active",
  );
});
