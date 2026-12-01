import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { AccessError, defineSlice } from "../src";
import {
  registerSecurityDefinitions,
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../src/security";
import type { SecurityDefinitions } from "../src/security";
import type { Session } from "../src";
import type { TestWorld } from "../src/testing";

/** The feature flag and the legacy permission the probe slice's commands run under. */
export const provisioningFeature = "security.enabled";
export const probePermission = "security.probe";

/** One Subject the fixture builds. */
export type SubjectSpec = Readonly<{
  actor: string;
  /** `State`; omitted means no `State` component at all. */
  state?: "active" | "suspended";
  /** Whether the Subject `Receives` the Superuser role (default true) or the plain `admin` role. */
  receives?: "superuser" | "other" | "none";
  /** The stored `Assignment` pair value on the `Receives` edge; omitted stores none (the default counts). */
  assignment?: unknown;
  /** Leave the `Subject` tag off. */
  untagged?: boolean;
  /** A name that is not an actor id, so it can never be a holder. */
  name?: string;
}>;

/** What the fixture builds the Superuser role as. */
export type RoleSpec = Readonly<{
  /** Leave the `System` tag off the role (so it is an impostor of the system role). */
  withoutSystem?: boolean;
  /** Leave the `Role` tag off. */
  withoutRoleTag?: boolean;
}>;

export type ProvisioningApi = Readonly<{
  /** Build the `Security` tree: the Superuser role and one Subject per spec, in one command. */
  seed(
    context: VerifiedTenantContext,
    subjects: readonly SubjectSpec[],
    role?: RoleSpec,
  ): Promise<void>;
  /** Archive the Subject of an actor, or the named container (`Subject`, `Role`, `Security`). */
  archive(context: VerifiedTenantContext, target: string): Promise<void>;
  add(context: VerifiedTenantContext, actor: string): Promise<boolean>;
  remove(context: VerifiedTenantContext, actor: string): Promise<boolean>;
  superusers(context: VerifiedTenantContext): Promise<readonly string[]>;
  /** Seed the tree and add a membership in the same command: the caller is a holder only through writes still staged. */
  seedThenAdd(
    context: VerifiedTenantContext,
    subjects: readonly SubjectSpec[],
    actor: string,
  ): Promise<boolean>;
  /** Archive the caller's own Subject and then add a membership in the same command. */
  demoteThenAdd(
    context: VerifiedTenantContext,
    actor: string,
  ): Promise<boolean>;
  /** Add a membership and then fail the command, so the whole command rolls back. */
  addThenFail(context: VerifiedTenantContext, actor: string): Promise<never>;
  /** Ask for the capability from a read scope, which has no command behind it. */
  fromRead(context: VerifiedTenantContext): Promise<unknown>;
}>;

/**
 * A slice named `security` (the only name the engine lets provision memberships) that owns the real
 * security definitions and grants every write, so what a test sees is what the storage capability and
 * the SQL decide. Its commands are the smallest ones that exercise the capability.
 */
export const provisioningSlice = defineSlice({
  name: "security",
  provisionsMembership: true,
  permissions: [{ action: probePermission, label: "Provisioning probe" }],
  definitions: (registry) => registerSecurityDefinitions(registry),
  guards: () => [() => true],
  setup(ctx): ProvisioningApi {
    const defs: SecurityDefinitions = ctx.definitions;
    const run = <R extends { id: string }>(
      context: VerifiedTenantContext,
      command: string,
      execute: Parameters<typeof ctx.command<R>>[2],
    ) =>
      ctx.command(
        context,
        {
          permission: probePermission,
          feature: provisioningFeature,
          command,
          key: randomUUID(),
          input: { command },
          checkInput: async () => true,
          checkResult: async () => true,
        },
        execute,
      );
    const admin = (session: Parameters<typeof ctx.membershipAdmin>[0]) =>
      ctx.membershipAdmin(session);

    return {
      async seed(context, subjects, role = {}) {
        await run(context, "security.probe.seed", async (session) => {
          const anchor = await session.create({ path: securityRootPath });
          anchor.add(defs.root);
          const superuser = await session.create({
            path: securitySuperuserRolePath,
          });
          const other = await session.create({ path: "Security::Role::admin" });

          for (const entity of [superuser, other]) {
            if (!role.withoutRoleTag) {
              entity.add(defs.role);
            }
          }

          if (!role.withoutSystem) {
            superuser.add(defs.system);
          }

          for (const spec of subjects) {
            const subject = await session.create({
              path: spec.name
                ? `Security::Subject::${spec.name}`
                : securitySubjectPath(spec.actor),
            });

            if (!spec.untagged) {
              subject.add(defs.subject);
            }

            if (spec.state) {
              subject.set(defs.state, spec.state);
            }

            const target =
              spec.receives === "other"
                ? other
                : spec.receives === "none"
                  ? undefined
                  : superuser;

            if (target) {
              subject.add(defs.receives, target);

              if (spec.assignment !== undefined) {
                (
                  subject.set as (
                    component: unknown,
                    target: unknown,
                    value: unknown,
                  ) => void
                )(defs.assignment, target, spec.assignment);
              }
            }
          }

          return { id: anchor.id };
        });
      },
      async archive(context, target) {
        await run(context, "security.probe.archive", async (session) => {
          const path =
            target === "Subject" || target === "Role" || target === "Security"
              ? target === "Security"
                ? "Security"
                : `Security::${target}`
              : securitySubjectPath(target);
          const found = await session.lookup(path);
          assert.ok(found, `fixture entity ${path} exists`);
          found.archive();
          return { id: found.id };
        });
      },
      async add(context, actor) {
        let changed = false;
        await run(context, "security.probe.add", async (session) => {
          changed = await admin(session).add(actor);
          return { id: (await session.create({ path: securityRootPath })).id };
        });
        return changed;
      },
      async remove(context, actor) {
        let changed = false;
        await run(context, "security.probe.remove", async (session) => {
          changed = await admin(session).remove(actor);
          return { id: (await session.create({ path: securityRootPath })).id };
        });
        return changed;
      },
      async superusers(context) {
        let holders: readonly string[] = [];
        await run(context, "security.probe.list", async (session) => {
          holders = await admin(session).superuserActors();
          return { id: (await session.create({ path: securityRootPath })).id };
        });
        return holders;
      },
      async seedThenAdd(context, subjects, actor) {
        let changed = false;
        await run(context, "security.probe.seedThenAdd", async (session) => {
          const anchor = await session.create({ path: securityRootPath });
          anchor.add(defs.root);
          const role = await session.create({
            path: securitySuperuserRolePath,
          });
          role.add(defs.role).add(defs.system);

          for (const spec of subjects) {
            const subject = await session.create({
              path: securitySubjectPath(spec.actor),
            });
            subject.add(defs.subject).add(defs.receives, role);

            if (spec.state) {
              subject.set(defs.state, spec.state);
            }
          }

          changed = await admin(session).add(actor);
          return { id: anchor.id };
        });
        return changed;
      },
      async demoteThenAdd(context, actor) {
        let changed = false;
        await run(context, "security.probe.demoteThenAdd", async (session) => {
          const own = await session.lookup(
            securitySubjectPath(context.actorId),
          );
          assert.ok(own, "the caller has a Subject");
          own.archive();
          changed = await admin(session).add(actor);
          return { id: own.id };
        });
        return changed;
      },
      async fromRead(context) {
        return ctx.read(
          context,
          { permission: probePermission, feature: provisioningFeature },
          async (read) => ctx.membershipAdmin(read as unknown as Session),
        );
      },
      async addThenFail(context, actor) {
        await run(context, "security.probe.addThenFail", async (session) => {
          await admin(session).add(actor);
          throw new Error("the command failed after the membership write");
        });
        throw new Error("unreachable");
      },
    };
  },
});

export const provisioningApi = (world: TestWorld) =>
  world.api<ProvisioningApi>("security");

const instant = "2030-06-01T00:00:00.000Z";

/**
 * The Subjects of the shared Superuser-predicate scenario, in the order `names` lists them. Only
 * `holder` and `explicit` are holders; every other row breaks exactly one condition of the predicate.
 */
export const holderScenario = (id: (name: string) => string) =>
  [
    { actor: id("holder"), state: "active" },
    {
      actor: id("explicit"),
      state: "active",
      assignment: { kind: "manual", enabled: true },
    },
    { actor: id("suspended"), state: "suspended" },
    { actor: id("stateless") },
    {
      actor: id("expiring"),
      state: "active",
      assignment: { kind: "manual", enabled: true, expiresAt: instant },
    },
    {
      actor: id("disabled"),
      state: "active",
      assignment: { kind: "manual", enabled: false },
    },
    {
      actor: id("choice"),
      state: "active",
      assignment: {
        kind: "choice",
        enabled: true,
        choice: "optIn",
        approval: "approved",
        requestedAt: "2029-01-01T00:00:00.000Z",
        decidedAt: "2029-01-02T00:00:00.000Z",
      },
    },
    {
      // Valid by the schema, narrower in SQL: a manual assignment that carries a choice (decision D-31).
      actor: id("manualOptIn"),
      state: "active",
      assignment: {
        kind: "manual",
        enabled: true,
        choice: "optIn",
        requestedAt: "2029-01-01T00:00:00.000Z",
      },
    },
    {
      // A manual assignment that names a choice and nothing else a stricter rule would also catch.
      actor: id("manualOptOut"),
      state: "active",
      assignment: { kind: "manual", enabled: true, choice: "optOut" },
    },
    { actor: id("otherRole"), state: "active", receives: "other" },
    { actor: id("noRole"), state: "active", receives: "none" },
    { actor: id("untagged"), state: "active", untagged: true },
    { actor: id("archived"), state: "active" },
    { actor: id("outsider"), state: "active", receives: "none" },
    { actor: id("junk"), state: "active", name: "not-an-actor" },
  ] as const satisfies readonly SubjectSpec[];

/** The actors the scenario counts as holders, ascending. */
export const expectedHolders = (id: (name: string) => string) =>
  [id("holder"), id("explicit")].sort();

/** Every scenario name; each is an actor with a membership and a credential in the world. */
export const scenarioNames = [
  "holder",
  "explicit",
  "suspended",
  "stateless",
  "expiring",
  "disabled",
  "choice",
  "manualOptIn",
  "manualOptOut",
  "otherRole",
  "noRole",
  "untagged",
  "archived",
  "outsider",
] as const;

/** Assert that `work` is refused as `forbidden`, the way every provisioning refusal surfaces. */
export async function assertForbidden(
  work: Promise<unknown>,
  label: string,
): Promise<void> {
  await assert.rejects(
    work,
    (error: unknown) =>
      error instanceof AccessError && error.code === "forbidden",
    label,
  );
}

/**
 * The shared Superuser-predicate scenario, run unchanged against the in-memory store and Postgres:
 * builds `holderScenario`, then checks the holder list, that every other Subject is refused by `add`
 * and `remove` and leaves nothing behind, and that a holder's `add` and `remove` behave.
 * @param world - A world whose actors are `scenarioNames`, each a member able to run the probe commands.
 */
export async function runHolderScenario(world: TestWorld): Promise<void> {
  const id = (name: string) => world.actors[name] ?? junk;
  const junk = randomUUID();
  const api = provisioningApi(world);
  const as = (name: string) => world.as(name);
  const newcomer = randomUUID();
  const second = randomUUID();

  await api.seed(await as("outsider"), holderScenario(id));
  await api.archive(await as("outsider"), id("archived"));

  assert.deepEqual(
    await api.superusers(await as("outsider")),
    [...expectedHolders(id)],
    "exactly the active, non-archived, manual, enabled, permanent holders",
  );

  for (const name of scenarioNames.filter(
    (entry) => !["holder", "explicit"].includes(entry),
  )) {
    await assertForbidden(api.add(await as(name), newcomer), `${name} add`);
    await assertForbidden(
      api.remove(await as(name), id("holder")),
      `${name} remove`,
    );
  }

  assert.equal(
    await api.add(await as("holder"), newcomer),
    true,
    "no refused add left a membership behind",
  );
  assert.equal(await api.add(await as("explicit"), newcomer), false);
  assert.equal(await api.add(await as("explicit"), second), true);
  assert.equal(
    await api.remove(await as("holder"), second),
    true,
    "no refused remove deleted the membership before the holder did",
  );
  assert.equal(await api.remove(await as("holder"), second), false);
  await assertForbidden(
    api.remove(await as("holder"), id("holder")),
    "a holder removing its own membership",
  );
}

/**
 * The role-level variants of the predicate, each in a fresh world: the role without its `System` tag,
 * without its `Role` tag, an archived `Role` container, an archived `Subject` container and an
 * archived `Security` root each leave no holder, so the caller is refused.
 * @param makeWorld - A fresh world with one actor, `holder`, per call.
 */
export async function runRoleVariants(
  makeWorld: () => Promise<TestWorld>,
): Promise<void> {
  const variants: readonly [string, RoleSpec, string | undefined][] = [
    [
      "a Superuser role without the System tag",
      { withoutSystem: true },
      undefined,
    ],
    [
      "a Superuser role without the Role tag",
      { withoutRoleTag: true },
      undefined,
    ],
    ["an archived Role container", {}, "Role"],
    ["an archived Subject container", {}, "Subject"],
    ["an archived Security root", {}, "Security"],
  ];

  for (const [label, role, archived] of variants) {
    const world = await makeWorld();
    const api = provisioningApi(world);
    const holder = await world.as("holder");
    await api.seed(
      holder,
      [{ actor: world.actors.holder ?? "", state: "active" }],
      role,
    );

    if (archived) {
      await api.archive(holder, archived);
    }

    assert.deepEqual(await api.superusers(holder), [], label);
    await assertForbidden(api.add(holder, randomUUID()), label);
  }
}

/**
 * Writes the command has only staged count: a caller who becomes a holder earlier in the same command
 * provisions (the Session applies its staged writes before the capability asks storage), and one who
 * stops being a holder earlier in the same command is refused with the whole command rolled back.
 * @param world - A world with one actor, `holder`.
 */
export async function runStagedScenario(world: TestWorld): Promise<void> {
  const api = provisioningApi(world);
  const holder = await world.as("holder");
  const me = world.actors.holder ?? "";
  const first = randomUUID();
  const second = randomUUID();

  assert.equal(
    await api.seedThenAdd(holder, [{ actor: me, state: "active" }], first),
    true,
    "a holder made so by still-staged writes provisions",
  );
  await assertForbidden(
    api.demoteThenAdd(holder, second),
    "a caller demoted earlier in the same command",
  );
  assert.deepEqual(
    await api.superusers(holder),
    [me],
    "the refused command rolled its demotion back",
  );
  assert.equal(
    await api.add(holder, second),
    true,
    "nothing from the failed command stuck",
  );
}
