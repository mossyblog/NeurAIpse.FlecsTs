import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { z } from "zod";
import { AccessError, Registry, createEcsEngine, defineSlice } from "../src";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { createEcs } from "../src/ecs/runtime";
import { unwrapCapability } from "../src/ecs/transaction-capability";
import { createReadSession } from "../src/ecs/session";
import {
  securityPermissionPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../src/security";
import { allowsPermissionWrite } from "../src/security/guards/permission";
import {
  buildSecurityResolver,
  explainPermissions,
  findSubject,
} from "../src/security/policy/resolve";
import { allowsSecurityWrite } from "../src/security/guards";
import { allowsRoleWrite } from "../src/security/guards/role";
import { allowsSubjectWrite } from "../src/security/guards/subject";
import { authorityOf } from "../src/security/shared/authority";
import {
  superuserRoleOf,
  superusersOf,
} from "../src/security/shared/superuser";
import { wireDecision } from "../src/security/routes";
import { Double } from "./ecs-tx-double";
import { subjectsWorld } from "./security-subjects-fixture";
import { seedWorld } from "./security-seed-fixture";

const refused = (expected: string) => (error: unknown) =>
  error instanceof AccessError && error.code === expected;

const key = () => randomUUID();

/**
 * @intent A decoy Subject outside Security::Subject, an uppercase-UUID Subject, and a Subject with malformed State are never counted by superusersOf or superuserRoleOf and never listed by listSubjects; suspending the real sole Superuser still fails with last_superuser.
 * @guards H1: superuser attribution and subject listing must require a canonical lowercase UUID at Security::Subject::<actor> and tolerate malformed State rows without crashing or mistaking decoys for surviving Superusers.
 */
void test("decoys, uppercase UUIDs and malformed State rows are excluded from superuser and subject resolution", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    admin: { ceiling: true, grants: ["security.suspend", "security.preview"] },
    member: {},
  });
  const decoyActor = randomUUID();
  const upperActor = randomUUID().toUpperCase();
  const brokenActor = randomUUID();
  const ids = await world.inspect("root", async (tx) => {
    const role = await tx.lookup(securitySuperuserRolePath);
    assert.ok(role);

    const decoy = await tx.entity(`Decoy::${decoyActor}`);
    await decoy.add(world.definitions.subject);
    await decoy.set(world.definitions.state, "active");
    await decoy.add(world.definitions.receives, role);

    const upper = await tx.entity(`Security::Subject::${upperActor}`);
    await upper.add(world.definitions.subject);
    await upper.set(world.definitions.state, "active");
    await upper.add(world.definitions.receives, role);

    const broken = await tx.entity(securitySubjectPath(brokenActor));
    await broken.add(world.definitions.subject);
    await broken.add(world.definitions.receives, role);
    return { decoy: decoy.id, upper: upper.id, broken: broken.id };
  });

  // Plant a malformed raw State JSON value directly in storage.
  const brokenRow = world.storage.data.get(world.tenant)?.get(ids.broken);
  assert.ok(brokenRow);
  brokenRow.values.set(world.definitions.state.name, ["not-a-state"]);

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    const holders = await superusersOf(read, world.definitions, 10);
    assert.deepEqual(holders, [world.id("root")]);

    for (const badId of [ids.decoy, ids.upper, ids.broken]) {
      const entity = await read.load(badId);
      assert.equal(
        await superuserRoleOf(read, world.definitions, entity),
        undefined,
        badId,
      );
    }
  });

  // Real sole Superuser cannot be suspended despite the decoy and uppercase Subjects.
  await assert.rejects(
    world.security.subjects.trySuspend(
      world.as("admin"),
      { actor: world.as("root").actorId, version: 0, suspended: true },
      key(),
    ),
    refused("last_superuser"),
  );

  // subjects.tryQuery omits decoys and uppercase-UUID entities.
  const listed = (
    await world.security.subjects.tryQuery(world.as("root"), { limit: 100 })
  ).subjects.map((item) => item.actor);
  assert.equal(listed.includes(decoyActor), false);
  assert.equal(listed.includes(upperActor), false);
  assert.equal(listed.includes(upperActor.toLowerCase()), false);
  assert.equal(listed.includes(world.as("root").actorId), true);
  assert.equal(listed.includes(world.as("member").actorId), true);
});

/**
 * @intent createSubject refuses to restore an archived Subject that still holds role, hold, ceiling or attribute residue, leaving the Subject archived and creating no membership row.
 * @guards H2: restoring an archived Subject must enforce !holdsResidue so out-of-band archived rows cannot resurrect prior access on re-creation.
 */
void test("createSubject refuses an archived Subject with access or attribute residue", async () => {
  for (const kind of ["receives", "holds", "delegates", "facts"] as const) {
    const world = await subjectsWorld({ root: { role: "superuser" } });
    const root = world.as("root");
    const actor = randomUUID();
    await world.inspect("root", async (tx) => {
      const subject = await tx.entity(securitySubjectPath(actor));
      await subject.add(world.definitions.subject);
      await subject.set(world.definitions.state, "active");
      const permission = await tx.lookup(
        securityPermissionPath("invoice.read"),
      );
      const role = await tx.entityById(world.id("reader") as never);

      if (kind === "receives") {
        await subject.add(world.definitions.receives, role);
      } else if (kind === "holds" && permission) {
        await subject.add(world.definitions.holds, permission);
      } else if (kind === "delegates" && permission) {
        await subject.add(world.definitions.delegates, permission);
      } else {
        await subject.set(world.definitions.facts, { department: "Sales" });
      }

      await subject.archive();
    });

    await assert.rejects(
      world.security.subjects.trySave(
        root,
        { actor, name: "Returning" },
        key(),
      ),
      refused("subject_exists"),
      kind,
    );
    assert.equal((await world.stored(actor))?.archived, true, kind);
    assert.equal(world.membership(actor), undefined, kind);
  }
});

/**
 * @intent allowsPermissionWrite fails closed for an active Subject with an empty delegation ceiling, and rejects entity names outside the caller's ceiling or undeclared actions on create and ChildOf writes while permitting declared in-ceiling permission names.
 * @guards H4: an empty ceiling or invalid permission name must never pass the permission materialisation guard.
 */
void test("allowsPermissionWrite requires a non-empty ceiling and valid in-ceiling permission names", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    narrow: {},
    plain: {},
  });
  const ids = await world.inspect("root", async (tx) => {
    const narrow = await tx.entityById(world.id("narrow") as never);
    const readPerm = await tx.lookup(securityPermissionPath("invoice.read"));
    assert.ok(readPerm);
    await narrow.add(world.definitions.delegates, readPerm);

    const permContainer = await tx.lookup("Security::Permission");
    const bogus = await tx.entity("Other::bogus.action");
    const above = await tx.entity("Other::invoice.void");
    const boot = await tx.entity("Other::security.bootstrap");
    const unnamed = await tx.entity();
    const okPerm = await tx.entity("Other::invoice.read");
    return {
      permContainer: permContainer?.id ?? "",
      bogus: bogus.id,
      above: above.id,
      boot: boot.id,
      unnamed: unnamed.id,
      okPerm: okPerm.id,
    };
  });

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    const check = (
      actor: string,
      entityId: string,
      mutation: Parameters<typeof allowsPermissionWrite>[2],
    ) =>
      allowsPermissionWrite(
        {
          read,
          created: (id) => id === entityId,
          catalogue: world.catalogue,
          actor,
        },
        world.definitions,
        mutation,
      );

    // Plain member with empty ceiling is denied even on an in-catalogue name.
    assert.equal(
      await check(world.as("plain").actorId, ids.okPerm, {
        type: "create",
        entity: ids.okPerm as never,
      }),
      false,
    );

    // Narrow delegate is denied on undeclared, out-of-ceiling, bootstrap, and unnamed entities.
    for (const bad of [ids.bogus, ids.above, ids.boot, ids.unnamed]) {
      assert.equal(
        await check(world.as("narrow").actorId, bad, {
          type: "create",
          entity: bad as never,
        }),
        false,
        `create ${bad}`,
      );
      assert.equal(
        await check(world.as("narrow").actorId, bad, {
          type: "addEdge",
          entity: bad as never,
          relationship: { kind: "relationship", name: "ChildOf" } as never,
          target: ids.permContainer as never,
        }),
        false,
        `childOf ${bad}`,
      );
    }

    // Narrow delegate is allowed on its in-ceiling declared permission name.
    assert.equal(
      await check(world.as("narrow").actorId, ids.okPerm, {
        type: "create",
        entity: ids.okPerm as never,
      }),
      true,
    );
    assert.equal(
      await check(world.as("narrow").actorId, ids.okPerm, {
        type: "addEdge",
        entity: ids.okPerm as never,
        relationship: { kind: "relationship", name: "ChildOf" } as never,
        target: ids.permContainer as never,
      }),
      true,
    );
  });
});

/**
 * @intent Even when a security.bootstrap Permission entity is planted in storage and linked via Grants, Holds or Delegates, managed resolution never grants security.bootstrap, authorityOf excludes it from the ceiling, and allowsSubjectWrite refuses adding edges to it even for a Superuser.
 * @guards H5: security.bootstrap is conferred solely by the admin-written membership row and must never leak into managed decisions, ceilings or access-guard writes.
 */
void test("security.bootstrap is excluded from resolution, delegation ceilings and access guard writes", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    member: {},
  });
  const bootId = await world.inspect("root", async (tx) => {
    const boot = await tx.lookup(securityPermissionPath("security.bootstrap"));
    assert.ok(boot);
    const reader = await tx.entityById(world.id("reader") as never);
    const member = await tx.entityById(world.id("member") as never);
    await reader.add(world.definitions.grants, boot);
    await member.add(world.definitions.receives, reader);
    await member.add(world.definitions.holds, boot);
    await member.add(world.definitions.delegates, boot);
    return boot.id;
  });

  const decision = await world.decide(world.as("member").actorId);
  assert.equal(decision.permissions.has("security.bootstrap"), false);
  assert.equal(decision.effects?.has("security.bootstrap") ?? false, false);

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    const resolver = buildSecurityResolver(world.definitions, world.catalogue);
    assert.equal(
      await resolver(read, world.as("member"), "security.bootstrap"),
      false,
    );
    const ceiling = (
      await authorityOf(
        read,
        world.definitions,
        world.catalogue,
        world.as("member").actorId,
      )
    )?.ceiling;
    assert.equal(ceiling?.has("security.bootstrap"), false);

    // Even a Superuser is refused by allowsSubjectWrite when adding Holds or Delegates to security.bootstrap.
    for (const rel of [world.definitions.holds, world.definitions.delegates]) {
      assert.equal(
        await allowsSubjectWrite(
          {
            read,
            created: () => false,
            catalogue: world.catalogue,
            actor: world.as("root").actorId,
          },
          world.definitions,
          {
            type: "addEdge",
            entity: world.id("member") as never,
            relationship: rel,
            target: bootId as never,
          },
        ),
        false,
        rel.name,
      );
    }
  });
});

/**
 * @intent Archived cohorts and roles are refused as not_found by saveCohort and saveRole, and allowsSecurityWrite refuses component and edge mutations on archived entities as well as Grants edges on a System role.
 * @guards M2: archived security entities must be denied across lookup helpers, mutators and guards.
 */
void test("archived security entities are denied by commands and guards", async () => {
  const world = await subjectsWorld({ root: { role: "superuser" } });
  const root = world.as("root");
  const archivedCohort = await world.inspect("root", async (tx) => {
    const cohort = await tx.entity("Security::Cohort::retired");
    await cohort.add(world.definitions.cohort);
    await cohort.archive();
    return cohort.id;
  });
  const archivedRole = await world.inspect("root", async (tx) => {
    const role = await tx.entity("Security::Role::retired");
    await role.add(world.definitions.role);
    await role.archive();
    return role.id;
  });

  await assert.rejects(
    world.security.cohorts.trySave(
      root,
      { cohortId: archivedCohort, version: 0, roleIds: [], rules: [] },
      key(),
    ),
    refused("not_found"),
  );
  await assert.rejects(
    world.security.roles.trySave(
      root,
      { roleId: archivedRole, version: 0, actions: ["invoice.read"] },
      key(),
    ),
    refused("not_found"),
  );

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    const readPerm = await tx.lookup(securityPermissionPath("invoice.read"));
    assert.ok(readPerm);

    const input = {
      read,
      created: () => false,
      catalogue: world.catalogue,
      actor: root.actorId,
    };

    assert.equal(
      await allowsSecurityWrite(input, world.definitions, {
        type: "setComponent",
        entity: archivedCohort as never,
        component: world.definitions.policy,
        value: [],
      }),
      false,
    );
    assert.equal(
      await allowsSecurityWrite(input, world.definitions, {
        type: "addEdge",
        entity: archivedRole as never,
        relationship: world.definitions.grants,
        target: readPerm.id as never,
      }),
      false,
    );
    assert.equal(
      await allowsSecurityWrite(input, world.definitions, {
        type: "addEdge",
        entity: world.id("cohort") as never,
        relationship: world.definitions.assigns,
        target: archivedRole as never,
      }),
      false,
    );
    assert.equal(
      await allowsSecurityWrite(input, world.definitions, {
        type: "addEdge",
        entity: world.id("superuserRole") as never,
        relationship: world.definitions.grants,
        target: readPerm.id as never,
      }),
      false,
    );
  });
});

/**
 * @intent explain redacts cohorts the caller lacks security.preview on from both decision.cohorts and permission paths, while preserving the subject's effective permissions and showing cohorts the caller may inspect.
 * @guards M3: explain must not leak hidden cohort IDs or rule keys to delegated administrators.
 */
void test("explain redacts hidden cohorts and their rule keys from delegated administrators", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    viewer: {},
    member: {},
  });
  const root = world.as("root");
  const viewer = world.as("viewer");
  const member = world.as("member");

  const { visibleCohort, hiddenCohort } = await world.inspect(
    "root",
    async (tx) => {
      const readPerm = await tx.lookup(securityPermissionPath("invoice.read"));
      const voidPerm = await tx.lookup(securityPermissionPath("invoice.void"));
      assert.ok(readPerm && voidPerm);

      const roleA = await tx.entity("Security::Role::roleA");
      await roleA.add(world.definitions.role);
      await roleA.add(world.definitions.grants, readPerm);

      const roleB = await tx.entity("Security::Role::roleB");
      await roleB.add(world.definitions.role);
      await roleB.add(world.definitions.grants, voidPerm);

      const visible = await tx.entity("Security::Cohort::visible");
      await visible.add(world.definitions.cohort);
      await visible.add(world.definitions.assigns, roleA);
      await visible.set(world.definitions.policy, [
        {
          key: "VisibleRule",
          when: "all",
          criteria: [
            { field: "department", operator: "equals", value: "Sales" },
          ],
          then: "include",
        },
      ]);

      const hidden = await tx.entity("Security::Cohort::secret");
      await hidden.add(world.definitions.cohort);
      await hidden.add(world.definitions.assigns, roleB);
      await hidden.set(world.definitions.policy, [
        {
          key: "SecretRule",
          when: "all",
          criteria: [
            { field: "department", operator: "equals", value: "Sales" },
          ],
          then: "include",
        },
      ]);

      const subject = await tx.entityById(world.id("member") as never);
      await subject.set(world.definitions.facts, { department: "Sales" });
      return { visibleCohort: visible.id, hiddenCohort: hidden.id };
    },
  );

  // Grant viewer security.preview on member and visibleCohort only (NOT hiddenCohort).
  world.storage.resourceGrants.add(viewer, [
    world.id("member"),
    "security.preview",
  ]);
  world.storage.resourceGrants.add(viewer, [visibleCohort, "security.preview"]);

  const asViewer = await world.security.subjects.tryExplain(
    viewer,
    member.actorId,
  );
  const viewerWire = JSON.stringify(wireDecision(asViewer));
  assert.deepEqual(
    asViewer.cohorts.map((cohort) => cohort.cohortId),
    [visibleCohort],
  );
  assert.equal(asViewer.permissions.has("invoice.read"), true);
  assert.equal(asViewer.permissions.has("invoice.void"), true);
  assert.deepEqual(asViewer.permissions.get("invoice.void"), []);
  assert.equal(viewerWire.includes(hiddenCohort), false);
  assert.equal(viewerWire.includes("SecretRule"), false);

  // Control: Superuser still sees both cohorts and their rules.
  const asRoot = await world.security.subjects.tryExplain(root, member.actorId);
  assert.ok(asRoot.cohorts.some((cohort) => cohort.cohortId === hiddenCohort));
  assert.equal(
    asRoot.permissions.get("invoice.void")?.[0]?.cohortId,
    hiddenCohort,
  );

  // Preview on a visible cohort still redacts hidden cohorts; preview on a hidden cohort is not_found.
  const previewVisible = await world.security.subjects.tryPreview(
    viewer,
    member.actorId,
    {
      cohortId: visibleCohort,
      rules: [
        {
          key: "PreviewRule",
          when: "all",
          criteria: [
            { field: "department", operator: "equals", value: "Sales" },
          ],
          then: "include",
        },
      ],
    },
  );
  const previewWire = JSON.stringify(wireDecision(previewVisible));
  assert.deepEqual(
    previewVisible.cohorts.map((cohort) => cohort.cohortId),
    [visibleCohort],
  );
  assert.equal(previewWire.includes(hiddenCohort), false);
  assert.equal(previewWire.includes("SecretRule"), false);
  await assert.rejects(
    world.security.subjects.tryPreview(viewer, member.actorId, {
      cohortId: hiddenCohort,
      rules: [],
    }),
    refused("not_found"),
  );
});

/**
 * @intent A non-superuser System role cannot be assigned via subjects.trySave or approved by allowsSubjectWrite, even by a Superuser, and leaves no Subject or membership behind; assigning the real Superuser role still succeeds.
 * @guards M4: System roles other than Security::Role::superuser must be blocked in both subjects.trySave and guards/subject.ts.
 */
void test("subjects.trySave and guard-subjects refuse non-superuser System roles", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    member: {},
  });
  const root = world.as("root");
  const rogueSystemRole = await world.inspect("root", async (tx) => {
    const role = await tx.entity("Security::Role::internal");
    await role.add(world.definitions.role);
    await role.add(world.definitions.system);
    return role.id;
  });

  const newcomer = randomUUID();
  await assert.rejects(
    world.security.subjects.trySave(
      root,
      { actor: newcomer, name: "Newcomer", roleIds: [rogueSystemRole] },
      key(),
    ),
    refused("forbidden"),
  );
  assert.equal(await world.stored(newcomer), undefined);
  assert.equal(world.membership(newcomer), undefined);

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    assert.equal(
      await allowsSubjectWrite(
        {
          read,
          created: () => false,
          catalogue: world.catalogue,
          actor: root.actorId,
        },
        world.definitions,
        {
          type: "addEdge",
          entity: world.id("member") as never,
          relationship: world.definitions.receives,
          target: rogueSystemRole as never,
        },
      ),
      false,
    );
    assert.equal(
      await allowsSubjectWrite(
        {
          read,
          created: () => false,
          catalogue: world.catalogue,
          actor: root.actorId,
        },
        world.definitions,
        {
          type: "addEdge",
          entity: world.id("member") as never,
          relationship: world.definitions.receives,
          target: world.id("superuserRole") as never,
        },
      ),
      true,
    );
  });
});

/**
 * @intent Archiving Security, Security::Subject, Security::Role or Security::Permission fails closed in findSubject and explainPermissions, and restoring an archived container through repairContainers advances tenant visibility.
 * @guards M5: container liveness must gate resolution and container restoration must invalidate cached visibility.
 */
void test("archived security containers fail resolution closed and container restore invalidates visibility", async () => {
  const world = await seedWorld(["root", "member"], {
    capable: ["root"],
    members: ["member"],
  });
  await world.security.bootstrap.tryGenerateSeed(
    world.as("root"),
    { name: "Root" },
    key(),
  );
  const member = world.as("member");
  await world.security.subjects.trySave(
    world.as("root"),
    { actor: member.actorId, name: "Member" },
    key(),
  );
  const { id: roleId } = await world.security.roles.tryRegister(
    world.as("root"),
    { name: "Reader" },
    key(),
  );
  await world.security.roles.trySave(
    world.as("root"),
    { roleId, version: 0, actions: ["invoice.read"] },
    key(),
  );
  await world.security.assignments.trySave(
    world.as("root"),
    member.actorId,
    roleId,
    { version: 0, enabled: true },
    key(),
  );

  assert.equal((await world.decide(member.actorId)).permissions.size, 1);

  // Archiving Security::Permission suppresses permissions while archived; maintenance.tryRepair restores and bumps visibility.
  await world.archive("Security::Permission");
  assert.equal((await world.decide(member.actorId)).permissions.size, 0);
  const visBefore = world.storage.visibility.get(world.tenant) ?? 0;
  await world.security.maintenance.tryRepair(world.as("root"), {}, key());
  assert.ok(
    (world.storage.visibility.get(world.tenant) ?? 0) > visBefore,
    "restoring an archived container must invalidate visibility",
  );
  assert.equal((await world.decide(member.actorId)).permissions.size, 1);

  // Archiving Security::Role suppresses role grants.
  await world.archive("Security::Role");
  assert.equal((await world.decide(member.actorId)).permissions.size, 0);

  // Archiving Security::Subject makes findSubject return undefined and explainPermissions unresolved.
  await world.archive("Security::Subject");
  await world.inspect(async (read) => {
    assert.equal(
      await findSubject(read, world.definitions, member.actorId),
      undefined,
    );
    const decided = await explainPermissions(
      read,
      world.definitions,
      member.actorId,
      undefined,
      { catalogue: world.catalogue },
    );
    assert.equal(decided.state, "unresolved");
    assert.equal(decided.permissions.size, 0);
  });
});

/**
 * @intent setSuspension returns 404 not_found when a Superuser targets a missing or offboarded Subject (and 403 forbidden for a delegated admin per I9), and saveRole returns 400 validation_failed for an undeclared action.
 * @guards L1: consistent 404/400 error semantics across suspension and role administration without leaking missing subjects to non-Superusers.
 */
void test("setSuspension returns not_found for missing subjects and saveRole returns validation_failed for undeclared actions", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    admin: {
      ceiling: true,
      grants: ["security.suspend", "security.configure"],
    },
    member: {},
  });
  const root = world.as("root");
  const admin = world.as("admin");
  const missing = randomUUID();

  await assert.rejects(
    world.security.subjects.trySuspend(
      root,
      { actor: missing, version: 0, suspended: true },
      key(),
    ),
    refused("not_found"),
  );
  await assert.rejects(
    world.security.subjects.trySuspend(
      admin,
      { actor: missing, version: 0, suspended: true },
      key(),
    ),
    refused("forbidden"),
  );
  await assert.rejects(
    world.security.roles.trySave(
      root,
      { roleId: world.id("reader"), version: 0, actions: ["no.such.action"] },
      key(),
    ),
    refused("validation_failed"),
  );
});

/**
 * Engine, workspace and an Employee with a public and a confidential component, checkpointed on every entry.
 * @returns The engine, the workspace, definitions, tenant and the employee id.
 */
async function hrWorld() {
  const slice = defineSlice({
    name: "hr",
    definitions: (reg) => ({
      Employee: reg.tag("Employee"),
      PublicRole: reg.component("PublicRole", z.string(), {
        description: "Public role title",
        secondUse: "Directory title",
      }),
      Salary: reg.component("Salary", z.number().nonnegative(), {
        description: "Confidential annual salary",
        secondUse: "Payroll compensation",
      }),
    }),
    guards: () => [() => true],
  });
  const double = new Double();
  const engine = createEcsEngine({
    storage: double,
    modules: [slice],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1 },
  });
  const defs = engine.definitions<ReturnType<typeof slice.definitions>>("hr");
  const actor = randomUUID();
  const tenant = {
    actorId: actor,
    tenantId: randomUUID(),
  } as VerifiedTenantContext;
  const ws = engine.workspace(tenant);
  const empId = await ws.transaction(async (session) => {
    const emp = session.create({ name: "Ada" }).add(defs.Employee);
    emp.set(defs.PublicRole, "Engineer").set(defs.Salary, 220_000);

    return emp.id;
  });
  double.resourceGrants.add(tenant, [empId, "employee.read"]);

  return { engine, double, ws, defs, tenant, empId };
}

/**
 * @intent history() returns nothing for an actor who holds no grant of the requested permission on the entity.
 * @guards Audit history fails closed on a missing permission grant, so history cannot be read without the resource permission.
 */
void test("history is empty without the permission grant on the entity", async () => {
  const { ws, empId } = await hrWorld();

  await ws.read(async (session) => {
    assert.deepEqual(
      await session.history(empId, { permission: "employee.admin" }),
      [],
    );
  });
});

/**
 * @intent With the grant, history() strips a redacted component from both the recorded ops and the snapshot, even when the component is also listed as allowed, and keeps the unredacted one.
 * @guards Field-level history redaction wins over an allow-list: a confidential component never appears in audit output.
 */
void test("history redacts a confidential component from ops and snapshots even when allowed", async () => {
  const { ws, defs, empId } = await hrWorld();

  await ws.read(async (session) => {
    const entries = await session.history(empId, {
      permission: "employee.read",
      allowedComponents: [defs.PublicRole, defs.Salary],
      redactComponents: [defs.Salary],
    });

    assert.equal(entries.length, 1);
    assert.ok(
      !entries[0]?.ops.some(
        (op) => "name" in op && op.name === defs.Salary.name,
      ),
    );
    assert.ok(
      entries[0]?.ops.some(
        (op) => "name" in op && op.name === defs.PublicRole.name,
      ),
    );
    const snapshot = entries[0]?.snapshot?.components as Record<
      string,
      unknown
    >;
    assert.equal(snapshot.PublicRole, "Engineer");
    assert.equal("Salary" in snapshot, false);
  });
});

/**
 * @intent A transaction restricted with restrictHistoryComponents returns history whose snapshot omits the restricted component, and one restricted with restrictRows returns no history for a hidden entity.
 * @guards The Transaction-level history restrictions (component and row) are enforced on history(), not only the Session options.
 */
void test("transaction history restrictions hide a component and a hidden entity", async () => {
  const { engine, double, defs, tenant, empId } = await hrWorld();
  const direct = createEcs({
    registry: engine.registry,
    storage: double,
    guards: [],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1 },
  });

  await direct.transaction(tenant, async (tx) => {
    const rawTx = unwrapCapability(tx);
    assert.ok(rawTx);
    rawTx.restrictHistoryComponents((_id, name) => name !== defs.Salary.name);
    const entries = await tx.history(empId);

    const components = entries[0]?.snapshot?.components as
      | Record<string, unknown>
      | undefined;

    assert.equal(entries.length, 1);
    assert.ok(components, "the entry carries a snapshot to filter");
    assert.equal(components.PublicRole, "Engineer");
    assert.equal("Salary" in components, false);
  });

  await direct.transaction(tenant, async (tx) => {
    const rawTx = unwrapCapability(tx);
    assert.ok(rawTx);
    rawTx.restrictRows(async (id) => id !== empId);

    assert.deepEqual(await tx.history(empId), []);
  });
});

/**
 * @intent `history()` strips edge and pair ops whose target is hidden by the row filter, and redacts hidden `parentId` and hidden `edges` targets from snapshots while retaining visible edges.
 * @guards D7 history privacy: unreadable targets and parents cannot leak through audit history ops or snapshots.
 */
void test("history strips hidden edge/pair ops and redacts hidden snapshot targets", async () => {
  const registry = new Registry();
  const Link = registry.relationship("HistoryLink");
  const Rating = registry.component("HistoryRating", z.number(), {
    description: "Historical rating value",
    secondUse: "Historical priority value",
  });
  const ecs = createEcs({
    registry,
    storage: new Double(),
    guards: [],
    snapshots: { mode: "diff-and-checkpoint", checkpointEvery: 1 },
  });
  const tenant = {
    tenantId: randomUUID(),
    actorId: randomUUID(),
  } as VerifiedTenantContext;

  const ids = await ecs.transaction(tenant, async (tx) => {
    const hiddenParent = await tx.entity();
    const hiddenTarget = await tx.entity();
    const visibleTarget = await tx.entity();
    const subject = await tx.entity(undefined, hiddenParent);
    await subject.add(Link, hiddenTarget);
    await subject.add(Link, visibleTarget);
    await subject.set(Rating, hiddenTarget, 5);
    await subject.set(Rating, visibleTarget, 2);
    return {
      hiddenParent: hiddenParent.id,
      hiddenTarget: hiddenTarget.id,
      visibleTarget: visibleTarget.id,
      subject: subject.id,
    };
  });

  await ecs.transaction(tenant, async (tx) => {
    const raw = unwrapCapability(tx);
    assert.ok(raw);
    raw.restrictRows(
      async (id) => id !== ids.hiddenParent && id !== ids.hiddenTarget,
    );
    const entries = await tx.history(ids.subject);
    assert.ok(
      entries.some((entry) =>
        entry.ops.some(
          (op) => "target" in op && op.target === ids.visibleTarget,
        ),
      ),
    );

    for (const entry of entries) {
      for (const op of entry.ops) {
        if ("target" in op) {
          assert.notEqual(op.target, ids.hiddenParent);
          assert.notEqual(op.target, ids.hiddenTarget);
        }
      }

      if (entry.snapshot) {
        assert.notEqual(entry.snapshot["parentId"], ids.hiddenParent);
        const edges = entry.snapshot["edges"] as
          | Record<string, string[]>
          | undefined;

        if (edges) {
          for (const list of Object.values(edges)) {
            assert.equal(list.includes(ids.hiddenParent), false);
            assert.equal(list.includes(ids.hiddenTarget), false);
          }
        }
      }
    }
  });
});

/**
 * @intent A Superuser can remove an undeclared legacy action from a non-system role via roles.trySave, while a delegated administrator without that action in its ceiling is refused (forbidden) and adding an undeclared action is still rejected.
 * @guards Finding 1: guards/role.ts must allow removing a Grants edge / Grant pair for an undeclared legacy action within the caller's ceiling (Superuser exempt from catalogue membership on removal), while still blocking undeclared additions and out-of-ceiling removals.
 */
void test("Superuser can remove an undeclared legacy action from a role while delegated admin and undeclared additions are refused", async () => {
  const world = await subjectsWorld({
    root: { role: "superuser" },
    delegated: { grants: ["security.configure"] },
  });
  const root = world.as("root");
  const delegated = world.as("delegated");

  await world.security.delegations.trySave(
    root,
    delegated.actorId,
    { version: 0, actions: ["invoice.read"] },
    key(),
  );

  const { id: reader } = await world.security.roles.tryRegister(
    root,
    { name: "Legacy Reader" },
    key(),
  );

  const legacyPermId = await world.inspect("root", async (tx) => {
    const legacyPerm = await tx.entity(
      securityPermissionPath("legacy.removed"),
    );
    await legacyPerm.add(world.definitions.permission);
    await legacyPerm.set(world.definitions.action, "legacy.removed");
    return legacyPerm.id;
  });

  // Plant Grants edges directly in storage.
  const roleRow = world.storage.data.get(world.tenant)?.get(reader);
  assert.ok(roleRow);
  const invoicePermId = await world.inspect("root", async (tx) => {
    const p = await tx.lookup(securityPermissionPath("invoice.read"));
    assert.ok(p);
    return p.id;
  });
  const grantsSet =
    roleRow.edges.get(world.definitions.grants.name) ?? new Set<string>();
  grantsSet.add(invoicePermId);
  grantsSet.add(legacyPermId);
  roleRow.edges.set(world.definitions.grants.name, grantsSet);

  // Delegated admin with ceiling ["invoice.read"] cannot remove undeclared "legacy.removed".
  await assert.rejects(
    world.security.roles.trySave(
      delegated,
      { roleId: reader, version: 0, actions: ["invoice.read"] },
      key(),
    ),
    refused("forbidden"),
  );

  // Superuser cannot ADD an undeclared action.
  await assert.rejects(
    world.security.roles.trySave(
      root,
      {
        roleId: reader,
        version: 0,
        actions: ["invoice.read", "legacy.added"],
      },
      key(),
    ),
    refused("validation_failed"),
  );

  await world.inspect("root", async (tx) => {
    const read = createReadSession(tx);
    assert.equal(
      await allowsRoleWrite(
        {
          read,
          created: () => false,
          catalogue: world.catalogue,
          actor: root.actorId,
        },
        world.definitions,
        {
          type: "addEdge",
          entity: reader as never,
          relationship: world.definitions.grants,
          target: legacyPermId as never,
        },
      ),
      false,
    );
  });

  // Superuser CAN remove the undeclared legacy action.
  await world.security.roles.trySave(
    root,
    { roleId: reader, version: 0, actions: ["invoice.read"] },
    key(),
  );

  await world.inspect("root", async (tx) => {
    const role = await createReadSession(tx).load(reader);
    assert.equal(role.has(world.definitions.grants, legacyPermId), false);
    assert.equal(
      await role.fetch(world.definitions.grant, legacyPermId),
      undefined,
    );
  });
});
