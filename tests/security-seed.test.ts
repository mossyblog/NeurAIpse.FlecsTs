import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { AccessError } from "../src";
import {
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../src/security";
import {
  decideSeed,
  parseSeedArguments,
  SeedUsageError,
} from "../src/cli/seed-parse";
import type { SeedFacts, SeedOptions } from "../src/cli/seed-parse";
import { readSeedUrls } from "../src/cli/seed-parse";
import { seedWorld } from "./security-seed-fixture";

const refused = (expected: string) => (error: unknown) =>
  error instanceof AccessError && error.code === expected;

const key = () => randomUUID();
const tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const actor = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const other = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const request: SeedOptions = { tenant, actor, name: "Owner", recover: false };
const capability = ["security.bootstrap"];
const adminUrl = "postgres://postgres:secret@db.example:5432/flecs";
const runtimeUrl = "postgres://flecs_runtime:secret@db.example:5432/flecs";

const usage = (pattern: RegExp) => (error: unknown) =>
  error instanceof SeedUsageError && pattern.test(error.message);

/* ------------------------------------------------------------------ negatives: the command line */

/**
 * @intent Every malformed invocation is a usage error before anything is connected to: --force and any unknown option, a missing or malformed tenant or actor, a stray positional, an oversized name, and --security-only, which is refused outright rather than accepted and ignored.
 * @guards D-2 (spec 5.4): there is no flag that overrides a refusal; a flag the seed would silently ignore (D-14, D-54) would let an operator believe a Superuser was narrowed when it was not.
 */
void test("the command line refuses --force, unknown options, malformed ids and --security-only", () => {
  const good = ["--tenant", tenant, "--actor", actor];
  assert.throws(
    () => parseSeedArguments([...good, "--force"]),
    usage(/no --force/),
  );
  assert.throws(
    () => parseSeedArguments([...good, "--force=true"]),
    usage(/no --force/),
  );
  assert.throws(() => parseSeedArguments([...good, "--sudo"]), SeedUsageError);
  assert.throws(() => parseSeedArguments([...good, "extra"]), SeedUsageError);
  assert.throws(() => parseSeedArguments(["--actor", actor]), SeedUsageError);
  assert.throws(() => parseSeedArguments(["--tenant", tenant]), SeedUsageError);
  assert.throws(
    () => parseSeedArguments(["--tenant", "tenant-1", "--actor", actor]),
    SeedUsageError,
  );
  assert.throws(
    () => parseSeedArguments([...good, "--name", "x".repeat(201)]),
    SeedUsageError,
  );
  assert.throws(
    () => parseSeedArguments([...good, "--name", "   "]),
    SeedUsageError,
  );
  assert.throws(
    () => parseSeedArguments([...good, "--security-only"]),
    usage(/not implemented/),
  );
  assert.throws(
    () => parseSeedArguments([...good, "--schema", "Bad-Schema"]),
    SeedUsageError,
  );
  assert.deepEqual(
    parseSeedArguments([
      ...good,
      "--schema",
      "acme",
      "--runtime-role",
      "acme_runtime",
      "--guc-prefix",
      "acme",
    ]),
    {
      tenant,
      actor,
      name: "Superuser",
      recover: false,
      db: {
        schema: "acme",
        runtimeRole: "acme_runtime",
        gucPrefix: "acme",
      },
    },
  );
});

/**
 * @intent The environment is checked before a connection is made: no admin URL is a usage error that names FLECS_ADMIN_URL even when the runtime URL is set, a missing runtime URL and non-URL values are usage errors, and the runtime URL passed as the admin URL, with any password or query string, is refused.
 * @guards D-2 (spec 5.4): the admin credential is required and never inferred from the runtime one; a seed run as the runtime role could not write memberships and one that ran ECS work as the admin role would hold owner privilege inside ECS.
 */
void test("the seed refuses a missing admin URL and the runtime URL given as the admin URL", () => {
  assert.throws(
    () => readSeedUrls({ FLECS_RUNTIME_URL: runtimeUrl }),
    usage(/FLECS_ADMIN_URL is required/),
  );
  assert.throws(
    () => readSeedUrls({ FLECS_ADMIN_URL: "", FLECS_RUNTIME_URL: runtimeUrl }),
    usage(/FLECS_ADMIN_URL is required/),
  );
  assert.throws(
    () => readSeedUrls({ FLECS_ADMIN_URL: adminUrl }),
    usage(/FLECS_RUNTIME_URL is required/),
  );
  assert.throws(
    () =>
      readSeedUrls({
        FLECS_ADMIN_URL: "not a url",
        FLECS_RUNTIME_URL: runtimeUrl,
      }),
    usage(/must be database URLs/),
  );

  for (const given of [
    runtimeUrl,
    `${runtimeUrl}?application_name=seed`,
    "postgres://flecs_runtime:another@db.example:5432/flecs",
  ]) {
    assert.throws(
      () =>
        readSeedUrls({
          FLECS_ADMIN_URL: given,
          FLECS_RUNTIME_URL: runtimeUrl,
        }),
      usage(/same role and database/),
      given,
    );
  }

  assert.deepEqual(
    readSeedUrls({
      FLECS_ADMIN_URL: adminUrl,
      FLECS_RUNTIME_URL: runtimeUrl,
    }),
    { adminUrl, runtimeUrl },
  );
});

/* ------------------------------------------------------------------ negatives: the decision table */

const facts = (
  superusers: readonly string[],
  membership?: readonly string[],
): SeedFacts => ({ superusers, membership });

/**
 * @intent An actor whose membership already holds any permission other than the capability is refused with no action, whatever the tenant holds: a managed row, a business permission, the capability together with another permission, and a different actor's capability do not make the row free to take.
 * @guards Spec 5.4 step 3, row 2: the seed never overwrites an existing member's permissions; a tenant that has no Superuser and a member with permissions is a conflict for an operator to resolve, not for the seed to settle.
 */
void test("the decision table refuses an actor whose membership holds other permissions", () => {
  for (const held of [
    ["security.managed"],
    ["docs.write"],
    ["security.bootstrap", "docs.write"],
    ["docs.write", "security.bootstrap"],
  ]) {
    const plan = decideSeed(facts([], held), request);
    assert.equal(plan.action, "refuse", held.join());
    assert.match(
      plan.action === "refuse" ? plan.reason : "",
      /never overwrites/,
    );
  }
});

/**
 * @intent --recover is refused whenever the tenant has a Superuser, including the actor itself with a spent or unspent capability, while the same facts without --recover end as a no-op or the finishing step; with no Superuser --recover plans the same seed as no flag.
 * @guards D-2 and the Recovery paragraph (spec 5.4): there is no flag that works while a Superuser exists; --recover is the first table row only, so it can never be used to add a second Superuser.
 */
void test("--recover is refused while a Superuser exists and is the first row otherwise", () => {
  const recover = { ...request, recover: true };

  for (const present of [
    facts([actor], ["security.managed"]),
    facts([actor], capability),
    facts([other], capability),
    facts([other, actor], undefined),
  ]) {
    const plan = decideSeed(present, recover);
    assert.equal(plan.action, "refuse");
    assert.match(plan.action === "refuse" ? plan.reason : "", /--recover/);
  }

  assert.deepEqual(decideSeed(facts([actor], capability), request), {
    action: "finish",
  });
  assert.deepEqual(decideSeed(facts([], undefined), recover), {
    action: "seed",
  });
});

/**
 * @intent The remaining rows decide as the spec's table says: no Superuser with an absent, empty or exactly-capability row seeds; the actor as the only Superuser with exactly the capability finishes; every other tenant that has a Superuser is a no-op, including a second Superuser beside a stale capability row and the actor with a spent capability.
 * @guards Spec 5.4 step 3, rows 1, 3 and 4: this table is what makes every re-run after a crash safe, so a wrong row either strands a Superuser unmanaged or makes a second one.
 */
void test("the decision table covers every row of the seed state machine", () => {
  for (const membership of [undefined, [], capability]) {
    assert.deepEqual(decideSeed(facts([], membership), request), {
      action: "seed",
    });
  }

  assert.deepEqual(decideSeed(facts([actor], capability), request), {
    action: "finish",
  });

  for (const settled of [
    facts([actor], ["security.managed"]),
    facts([actor], undefined),
    facts([other], undefined),
    facts([other], capability),
    facts([other, actor], capability),
    facts([actor], ["security.bootstrap", "docs.write"]),
  ]) {
    assert.deepEqual(decideSeed(settled, request), { action: "noop" });
  }
});

/* ------------------------------------------------------------------ negatives: the command and its guard clause */

/**
 * @intent An actor that does not hold the seed capability cannot make itself a Superuser in an unseeded tenant: the command is forbidden and nothing is persisted, not the Root, the role or the Subject; the same tenant seeds the moment the actor holds the capability.
 * @guards D-52 (spec 5.4, 5.8): the bootstrap clause is bound to the capability row, so "no Superuser yet" alone gives no command any authority; without the binding any slice's command in an unseeded tenant could mint a Superuser.
 */
void test("an actor without the seed capability cannot bootstrap", async () => {
  const world = await seedWorld(["plain", "seed"], {
    capable: ["seed"],
    members: ["plain"],
  });
  await assert.rejects(
    world.security.bootstrap.tryGenerateSeed(
      world.as("plain"),
      { name: "Plain" },
      key(),
    ),
    refused("forbidden"),
  );
  assert.equal(await world.exists(securityRootPath), false);
  assert.equal(await world.exists(securitySuperuserRolePath), false);
  assert.equal(await world.subject(world.as("plain").actorId), undefined);
  assert.deepEqual(await world.superusers(), []);

  await world.security.bootstrap.tryGenerateSeed(
    world.as("seed"),
    { name: "Seed" },
    key(),
  );
  assert.deepEqual(await world.superusers(), [
    (await world.subject(world.as("seed").actorId))?.id,
  ]);
});

/**
 * @intent While the tenant has a Superuser, the capability does nothing: the command is forbidden for a capable actor, and a raw command that stages exactly the seed's writes is refused by the guard before anything is persisted, so the Subject never exists.
 * @guards D-52 (spec 5.4 (b), 5.8): the clause grants only while no Superuser exists; a standing capability row, left by a crashed run or an operator, must never be able to add a second Superuser.
 */
void test("the capability cannot add a Superuser once one exists", async () => {
  const world = await seedWorld(["root", "late"], {
    superusers: ["root"],
    capable: ["late"],
  });
  const late = world.as("late");
  await assert.rejects(
    world.security.bootstrap.tryGenerateSeed(late, { name: "Late" }, key()),
    refused("forbidden"),
  );
  await assert.rejects(
    world.probe.run(late, async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(late.actorId),
      });
      subject.add(world.definitions.subject);
      subject.set(world.definitions.state, "active");
      const role = await session.lookup(securitySuperuserRolePath);
      subject.add(world.definitions.receives, role ?? subject);
      return subject.id;
    }),
    refused("forbidden"),
  );
  assert.equal(await world.subject(late.actorId), undefined);
  assert.equal((await world.superusers()).length, 1);
});

/**
 * @intent A command of another slice cannot use the bootstrap clause: a capable actor's raw writes are refused when they would make another actor's Subject a Superuser, hold a direct permission, delegate, mint a second System role, or label the system role differently; an actor without the capability is refused even for the seed's exact shape.
 * @guards D-52 (spec 5.8, 6 U7 "no other command can use the bootstrap clause"): the clause grants only the writes the seed makes, for the caller's own Subject, so it cannot be turned into a general way to write security data in an unseeded tenant.
 */
void test("no other command can use the bootstrap clause", async () => {
  const world = await seedWorld(["seed", "plain", "victim"], {
    capable: ["seed"],
    members: ["plain", "victim"],
  });
  const seed = world.as("seed");
  const { definitions: defs } = world;
  const victim = world.as("victim").actorId;
  const attempts: Record<
    string,
    (
      session: Parameters<Parameters<typeof world.probe.run>[1]>[0],
    ) => Promise<string>
  > = {
    "another actor's Subject made a Superuser": async (session) => {
      const root = await session.create({ path: securityRootPath });
      root.add(defs.root);
      const role = await session.create({
        path: securitySuperuserRolePath,
      });
      role.add(defs.role);
      role.add(defs.system);
      const subject = await session.create({
        path: securitySubjectPath(victim),
      });
      subject.add(defs.subject);
      return subject.id;
    },
    "a direct permission on its own Subject": async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(seed.actorId),
      });
      subject.add(defs.subject);
      const permission = await session.create({
        path: "Security::Permission::docs.read",
      });
      subject.add(defs.holds, permission);
      return subject.id;
    },
    "a delegation ceiling on its own Subject": async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(seed.actorId),
      });
      subject.add(defs.subject);
      const permission = await session.create({
        path: "Security::Permission::docs.read",
      });
      subject.add(defs.delegates, permission);
      return subject.id;
    },
    "a second System role": async (session) => {
      const role = await session.create({ path: "Security::Role::auditor" });
      role.add(defs.role);
      role.add(defs.system);
      return role.id;
    },
    "a different label on the system role": async (session) => {
      const role = await session.create({ path: securitySuperuserRolePath });
      role.add(defs.role);
      role.add(defs.system);
      role.set(defs.label, "Everything");
      return role.id;
    },
  };

  for (const [what, attempt] of Object.entries(attempts)) {
    await assert.rejects(
      world.probe.run(seed, attempt),
      refused("forbidden"),
      what,
    );
  }

  // The seed's exact shape, issued by an actor without the capability, is refused as well.
  await assert.rejects(
    world.probe.run(world.as("plain"), async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(world.as("plain").actorId),
      });
      subject.add(defs.subject);
      return subject.id;
    }),
    refused("forbidden"),
  );
  assert.equal(await world.exists(securityRootPath), false);
  assert.equal(await world.exists(securitySuperuserRolePath), false);
  assert.equal(await world.subject(victim), undefined);
  assert.equal(await world.subject(seed.actorId), undefined);
});

/**
 * @intent With the tree already in place, a capable actor's raw writes are refused when they would put an existing Subject of another actor on the system role, give its own new Subject a plain role, set a role version other than 0, create a suspended Subject, or restore another actor's archived Subject.
 * @guards D-52 (spec 5.8): each of these is a write the seed never makes, so the clause must not grant it; they are the writes that would turn the seed's authority into a way to promote someone else or to resurrect an old Superuser.
 */
void test("the bootstrap clause grants only the seed's own writes on an existing tree", async () => {
  const world = await seedWorld(["seed", "victim"], {
    capable: ["seed"],
    members: ["victim"],
    tree: true,
  });
  const seed = world.as("seed");
  const victim = world.as("victim").actorId;
  const { definitions: defs } = world;
  await world.admit(victim);
  const reader = await world.role("reader");
  const attempts: Record<
    string,
    (
      session: Parameters<Parameters<typeof world.probe.run>[1]>[0],
    ) => Promise<string>
  > = {
    "an existing Subject of another actor put on the system role": async (
      session,
    ) => {
      const subject = await session.lookup(securitySubjectPath(victim));
      const role = await session.lookup(securitySuperuserRolePath);
      subject?.add(defs.receives, role ?? reader);
      return subject?.id ?? "";
    },
    "its own new Subject given a plain role": async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(seed.actorId),
      });
      subject.add(defs.subject);
      subject.add(defs.receives, await session.load(reader));
      return subject.id;
    },
    "its own new Subject made suspended": async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(seed.actorId),
      });
      subject.add(defs.subject);
      subject.set(defs.state, "suspended");
      return subject.id;
    },
    "a label on a role that is not the system role": async (session) => {
      const role = await session.load(reader);
      role.set(defs.label, "Superuser");
      return role.id;
    },
  };

  for (const [what, attempt] of Object.entries(attempts)) {
    await assert.rejects(
      world.probe.run(seed, attempt),
      refused("forbidden"),
      what,
    );
  }

  const roleVersion = await seedWorld(["seed"], { capable: ["seed"] });
  await assert.rejects(
    roleVersion.probe.run(roleVersion.as("seed"), async (session) => {
      const role = await session.create({ path: securitySuperuserRolePath });
      role.add(roleVersion.definitions.role);
      role.add(roleVersion.definitions.system);
      role.set(roleVersion.definitions.version, 7);
      return role.id;
    }),
    refused("forbidden"),
  );

  const archived = await seedWorld(["seed", "gone"], {
    capable: ["seed"],
    tree: true,
  });
  const gone = archived.as("gone").actorId;
  await archived.admit(gone);
  await archived.lose(gone);
  await assert.rejects(
    archived.probe.run(archived.as("seed"), async (session) => {
      const subject = await session.lookup(securitySubjectPath(gone));
      subject?.restore();
      return subject?.id ?? "";
    }),
    refused("forbidden"),
  );
  assert.equal((await archived.subject(gone))?.archived, true);
  assert.equal(
    (await world.subject(victim))?.receives.length,
    0,
    "the victim got no role",
  );
  assert.deepEqual(await world.superusers(), []);
});

/**
 * @intent An entity already sitting on Security::Root without the Root tag, or on the system role's path without the System tag, is not adopted: the command is forbidden, nothing is tagged, no Subject is made, and a raw write that would make the caller receive the untagged squatter is refused as well.
 * @guards I6 and D-52 (spec 5.8): the seed's tag grants need an entity this command created, so a squatter on a path the seed relies on cannot be turned into the trusted Root or system role by a command that is allowed to run once.
 */
void test("a squatter on the Root or the system role path is not adopted", async () => {
  for (const squat of ["root", "role"] as const) {
    const world = await seedWorld(["seed"], { capable: ["seed"], squat });
    await assert.rejects(
      world.security.bootstrap.tryGenerateSeed(
        world.as("seed"),
        { name: "Seed" },
        key(),
      ),
      refused("forbidden"),
      squat,
    );
    assert.equal(await world.subject(world.as("seed").actorId), undefined);
    assert.deepEqual(await world.superusers(), []);
  }

  // Receiving the squatter that is not tagged System is refused too, however the seed's own writes would have gone.
  const squatted = await seedWorld(["seed"], {
    capable: ["seed"],
    squat: "role",
  });
  const seed = squatted.as("seed");
  await assert.rejects(
    squatted.probe.run(seed, async (session) => {
      const subject = await session.create({
        path: securitySubjectPath(seed.actorId),
      });
      subject.add(squatted.definitions.subject);
      const role = await session.lookup(securitySuperuserRolePath);
      subject.add(squatted.definitions.receives, role ?? subject);
      return subject.id;
    }),
    refused("forbidden"),
  );
  assert.deepEqual(await squatted.superusers(), []);
});

/**
 * @intent The seed capability is never conferred by managed resolution: a Superuser's decision lists every declared action except security.bootstrap, saving a role that grants it is forbidden even for a Superuser, and the catalogue still declares it with no Permission entity in the tenant.
 * @guards D-51 (spec 5.3, 5.4 (a)): the capability is the admin-written membership row only; if a role could hand it out, an actor in a tenant that had lost its Superusers could bootstrap itself without the operator.
 */
void test("a Superuser never holds or confers security.bootstrap", async () => {
  const world = await seedWorld(["root"], { capable: ["root"] });
  await world.security.bootstrap.tryGenerateSeed(
    world.as("root"),
    { name: "Root" },
    key(),
  );
  const decided = await world.decide(world.as("root").actorId);
  assert.equal(decided.permissions.has("security.bootstrap"), false);
  assert.equal(decided.permissions.has("security.users.save"), true);
  assert.equal(
    decided.permissions.size,
    world.catalogue.entries.length - 1,
    "every declared action but the capability",
  );
  assert.ok(world.catalogue.has("security.bootstrap"));
  const listed = (await world.security.catalogue.tryQuery(world.as("root")))
    .permissions;
  assert.deepEqual(
    listed.find((entry) => entry.action === "security.bootstrap"),
    {
      action: "security.bootstrap",
      label: "Seed the first Superuser",
      description:
        "Make the seed actor the tenant's first Superuser. Held only through the admin-written membership row, while the tenant has no Superuser.",
      slice: "security",
      feature: "security.enabled",
      area: "admin",
      module: "security",
      resource: "bootstrap",
      verb: "configure",
      inTenant: false,
    },
  );
  const reader = await world.role("reader");
  await assert.rejects(
    world.security.roles.trySave(
      world.as("root"),
      { roleId: reader, version: 0, actions: ["security.bootstrap"] },
      key(),
    ),
    refused("forbidden"),
  );
});

/**
 * @intent After a seed the same actor cannot bootstrap again, with the spent membership or with the capability put back by an operator, and a second capable actor cannot either; exactly one Superuser remains and the refused actors have no Subject.
 * @guards Spec 6 U7 "a second security.bootstrap is forbidden": the capability is single use, and the guard and the command each refuse a tenant that already has a Superuser.
 */
void test("a second bootstrap after a seed is forbidden", async () => {
  const world = await seedWorld(["first", "second"], {
    capable: ["first", "second"],
  });
  await world.security.bootstrap.tryGenerateSeed(
    world.as("first"),
    { name: "First" },
    key(),
  );
  await assert.rejects(
    world.security.bootstrap.tryGenerateSeed(
      world.as("first"),
      { name: "Again" },
      key(),
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.bootstrap.tryGenerateSeed(
      world.as("second"),
      { name: "Second" },
      key(),
    ),
    refused("forbidden"),
  );
  assert.equal(await world.subject(world.as("second").actorId), undefined);
  assert.equal((await world.superusers()).length, 1);
});

/**
 * @intent The seed does not take over an existing Subject silently: a live Subject at the actor's path is subject_exists, an archived one that still holds a role is subject_exists too, and an archived clean one is restored; each refusal persists nothing.
 * @guards D-53: a restored Subject must not bring an old ceiling or role back, so the seed refuses when an offboarding's clean-up is missing, exactly as the user lifecycle's create relies on it.
 */
void test("the seed refuses a live Subject and a Subject with residue and restores a clean archived one", async () => {
  const live = await seedWorld(["a"], { capable: ["a"] });
  await live.admit(live.as("a").actorId);
  await assert.rejects(
    live.security.bootstrap.tryGenerateSeed(live.as("a"), { name: "A" }, key()),
    refused("subject_exists"),
  );
  assert.deepEqual(await live.superusers(), []);
  assert.equal(await live.exists(securityRootPath), false);

  const dirty = await seedWorld(["a"], { capable: ["a"] });
  await dirty.security.bootstrap.tryGenerateSeed(
    dirty.as("a"),
    { name: "A" },
    key(),
  );
  await dirty.lose(dirty.as("a").actorId);
  await assert.rejects(
    dirty.security.bootstrap.tryGenerateSeed(
      dirty.as("a"),
      { name: "A2" },
      key(),
    ),
    refused("subject_exists"),
  );
  assert.equal((await dirty.subject(dirty.as("a").actorId))?.archived, true);
  assert.deepEqual(await dirty.superusers(), []);

  const clean = await seedWorld(["a"], { capable: ["a"] });
  await clean.security.bootstrap.tryGenerateSeed(
    clean.as("a"),
    { name: "A" },
    key(),
  );
  await clean.lose(clean.as("a").actorId, { clean: true });
  assert.deepEqual(await clean.superusers(), []);
  await clean.security.bootstrap.tryGenerateSeed(
    clean.as("a"),
    { name: "Again" },
    key(),
  );
  const restored = await clean.subject(clean.as("a").actorId);
  assert.deepEqual(
    [restored?.archived, restored?.state, restored?.label, restored?.version],
    [false, "active", "Again", 1],
  );
  assert.deepEqual(await clean.superusers(), [restored?.id]);
});

/* ------------------------------------------------------------------ positives */

/**
 * @intent A capable actor in an unseeded tenant becomes its one Superuser: the Root and the system role exist with their tags, the Subject is active, labelled, versioned 0 and receives the role, the resolver moves from unresolved to active and answers yes to every declared action but the capability, and the command returns the Subject's id.
 * @guards Spec 5.4 step 4 and D-1: the seeded tree is exactly what holdsSuperuser and the SQL predicate read; a tree they do not accept would make the first Superuser unable to save a user.
 */
void test("a capable actor becomes the tenant's one Superuser", async () => {
  const world = await seedWorld(["owner"], { capable: ["owner"] });
  const owner = world.as("owner");
  assert.equal((await world.decide(owner.actorId)).state, "unresolved");
  const { id } = await world.security.bootstrap.tryGenerateSeed(
    owner,
    { name: "Owner" },
    key(),
  );
  const stored = await world.subject(owner.actorId);
  assert.equal(stored?.id, id);
  assert.deepEqual(
    [stored?.tagged, stored?.state, stored?.label, stored?.version],
    [true, "active", "Owner", 0],
  );
  assert.equal(stored?.receives.length, 1);
  assert.deepEqual(await world.superusers(), [id]);
  assert.equal(await world.exists(securityRootPath), true);
  const decided = await world.decide(owner.actorId);
  assert.equal(decided.state, "active");
  assert.equal(decided.permissions.has("security.configure"), true);

  // The Superuser it made can save a user straight away.
  const created = await world.security.subjects.trySave(
    owner,
    { actor: randomUUID(), name: "First user" },
    key(),
  );
  assert.ok(created.id);
});

/**
 * @intent A tenant that lost its Superusers (its tree exists, its only Superuser's Subject is archived) is seeded again for a different capable actor, and the archived Subject stays archived; the tree is reused, not duplicated.
 * @guards Spec 5.4 Recovery: --recover is the first table row, so the command must work on a tenant that already has a Root and a role.
 */
void test("a tenant that lost its Superusers is seeded again", async () => {
  const world = await seedWorld(["old", "new"], { capable: ["old"] });
  await world.security.bootstrap.tryGenerateSeed(
    world.as("old"),
    { name: "Old" },
    key(),
  );
  await world.lose(world.as("old").actorId);
  world.storage.operationGrants.add(world.as("new"), [
    "security.bootstrap",
    "security.enabled",
  ]);
  await world.security.bootstrap.tryGenerateSeed(
    world.as("new"),
    { name: "New" },
    key(),
  );
  assert.equal((await world.superusers()).length, 1);
  assert.equal((await world.subject(world.as("old").actorId))?.archived, true);
  assert.equal(
    (await world.subject(world.as("new").actorId))?.id,
    (await world.superusers())[0],
  );
});
