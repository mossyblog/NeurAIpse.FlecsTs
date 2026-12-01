import { randomUUID } from "node:crypto";
import { AccessError } from "../src";
import type { Session } from "../src";
import type { Grant } from "../src/contracts/security-model";
import { securityPermissionPath, securitySubjectPath } from "../src/security";
import { recordFacts } from "./security-facts";
import { subjectsWorld } from "./security-subjects-fixture";
import type { SubjectsWorld } from "./security-subjects-fixture";

export type { SubjectsWorld };

export const refused = (expected: string) => (error: unknown) =>
  error instanceof AccessError && error.code === expected;

export const key = () => randomUUID();

/** The rules of a cohort that includes every Subject whose department fact is `department`. */
export const department = (name: string) =>
  [
    {
      key: `In${name}`,
      when: "all",
      criteria: [{ field: "department", operator: "equals", value: name }],
      then: "include",
    },
  ] as const;

type Options = Parameters<typeof subjectsWorld>[1];

/**
 * A tenant with a Superuser, a suspended Superuser, a delegated administrator with a ceiling of its own (read invoices
 * and suspend) and every security grant on everything seeded, a suspended member and a bystander.
 */
export const elevationWorld = async (options: Options = {}) => {
  const world = await subjectsWorld(
    {
      root: { role: "superuser" },
      retired: { role: "superuser", state: "suspended" },
      admin: {
        ceiling: true,
        grants: [
          "security.suspend",
          "security.configure",
          "security.preview",
          "security.users.assign",
        ],
      },
      member: { state: "suspended" },
      peer: {},
    },
    options,
  );
  await setCeiling(world, "admin", [
    "invoice.read",
    "invoice.save",
    "invoice.void",
    "security.suspend",
    "security.preview",
  ]);
  return world;
};

/** Make a seeded Subject receive a role, with the stored `Assignment` value when one is given. */
export async function receive(
  world: SubjectsWorld,
  name: string,
  roleId: string,
  assignment?: unknown,
): Promise<void> {
  const { definitions } = world;
  await world.inspect("root", async (tx) => {
    const subject = await tx.entityById(world.id(name) as never);
    const role = await tx.entityById(roleId as never);
    await subject.add(definitions.receives, role);

    if (assignment !== undefined) {
      await (
        subject.set as (
          component: unknown,
          target: unknown,
          value: unknown,
        ) => Promise<unknown>
      )(definitions.assignment, role, assignment);
    }
  });
}

/** Give a seeded Subject a direct hold or a ceiling entry on one action. */
export async function attach(
  world: SubjectsWorld,
  name: string,
  kind: "holds" | "delegates",
  action: string,
): Promise<void> {
  const { definitions } = world;
  await world.inspect("root", async (tx) => {
    const subject = await tx.entityById(world.id(name) as never);
    const permission = await tx.entity(securityPermissionPath(action));
    await permission.add(definitions.permission);
    await permission.set(definitions.action, action);
    await subject.add(definitions[kind], permission);
  });
}

/** Put the world's cohort in the state a test needs: its rules, the roles it assigns, and who has the department fact. */
export async function shapeCohort(
  world: SubjectsWorld,
  shape: Readonly<{
    rules: readonly unknown[];
    roleIds: readonly string[];
    members?: readonly string[];
  }>,
): Promise<void> {
  const { definitions } = world;
  await world.inspect("root", async (tx) => {
    for (const name of shape.members ?? []) {
      await recordFacts(tx, definitions, world.as(name).actorId, {
        department: "Sales",
      });
    }

    const cohort = await tx.entityById(world.id("cohort") as never);
    await cohort.set(definitions.policy, shape.rules as never);

    for (const prior of await cohort.targets(definitions.assigns)) {
      await cohort.remove(definitions.assigns, prior);
    }

    for (const id of shape.roleIds) {
      await cohort.add(definitions.assigns, await tx.entityById(id as never));
    }
  });
}

/** Everything the world stores about a Subject, for a before and after comparison. */
export async function subjectState(
  world: SubjectsWorld,
  name: string,
): Promise<string> {
  const actor = world.as(name).actorId;
  return JSON.stringify([
    await world.stored(actor),
    await storedAccess(world, actor),
  ]);
}

/** Run a raw write as an actor through the production guard (the probe slice has no guard of its own). */
export const rawWrite = (
  world: SubjectsWorld,
  as: string,
  write: (session: Session) => Promise<string>,
) => world.probe.run(world.as(as), write);

/** One grant of a planted role: an action (a plain allow), or an action with its `Grant` value. */
type PlantedGrant = string | readonly [string, Grant];

/**
 * Plant a role the way the seed would, outside every guard: the entity, its `Label` and its grants with their
 * pair values. The Permission entities are found or created by path.
 * @param world - The world to plant into.
 * @param name - The role's `Label` (its path is `Security::Role::<name>`).
 * @param grants - Its grants.
 * @returns The role's id.
 */
export async function plantRole(
  world: SubjectsWorld,
  name: string,
  grants: readonly PlantedGrant[],
): Promise<string> {
  const { definitions } = world;
  return world.inspect("root", async (tx) => {
    const role = await tx.entity(`Security::Role::${name}`);
    await role.add(definitions.role);
    await role.set(definitions.label, name);

    for (const grant of grants) {
      const [action, value] =
        typeof grant === "string" ? [grant, undefined] : grant;
      const permission = await tx.entity(securityPermissionPath(action));
      await permission.add(definitions.permission);
      await permission.set(definitions.action, action);
      await role.add(definitions.grants, permission);

      if (value) {
        await role.set(definitions.grant, permission, value);
      }
    }

    return role.id;
  });
}

/**
 * Make the `Delegates` edges of a seeded Subject exactly the permissions of `actions`, outside every guard.
 * @param world - The world.
 * @param name - The seeded Subject's name.
 * @param actions - Its new ceiling.
 */
async function setCeiling(
  world: SubjectsWorld,
  name: string,
  actions: readonly string[],
): Promise<void> {
  const { definitions } = world;
  await world.inspect("root", async (tx) => {
    const subject = await tx.entityById(world.id(name) as never);

    for (const prior of await subject.targets(definitions.delegates)) {
      await subject.remove(definitions.delegates, prior);
    }

    for (const action of actions) {
      const permission = await tx.entity(securityPermissionPath(action));
      await permission.add(definitions.permission);
      await permission.set(definitions.action, action);
      await subject.add(definitions.delegates, permission);
    }
  });
}

/** What the world stores on a Subject's access edges: pair values by the id or action they are for. */
type StoredAccess = Readonly<{
  /** `Assignment` value by role id; `undefined` for an edge with none (the default). */
  assignments: Readonly<Record<string, unknown>>;
  /** `Grant` value by action for each `Holds` edge. */
  holds: Readonly<Record<string, unknown>>;
  /** The actions of the `Delegates` edges, ascending. */
  ceiling: readonly string[];
  /** Every stored pair value, with or without its edge: a value left behind confers nothing but must not exist. */
  pairs: Readonly<{ assignment: number; grant: number }>;
}>;

/** The access edges of a Subject and their stored values. */
async function storedAccess(
  world: SubjectsWorld,
  actor: string,
): Promise<StoredAccess> {
  const { definitions } = world;
  return world.inspect("root", async (tx) => {
    const subject = await tx.lookup(securitySubjectPath(actor));

    if (!subject) {
      throw new Error(`no Subject for ${actor}`);
    }

    const assignments: Record<string, unknown> = {};
    const holds: Record<string, unknown> = {};

    for (const role of await subject.targets(definitions.receives)) {
      assignments[role.id] = await subject.get(definitions.assignment, role);
    }

    for (const permission of await subject.targets(definitions.holds)) {
      holds[String(await permission.get(definitions.action))] =
        await subject.get(definitions.grant, permission);
    }

    const ceiling: string[] = [];

    for (const permission of await subject.targets(definitions.delegates)) {
      ceiling.push(String(await permission.get(definitions.action)));
    }

    return {
      assignments,
      holds,
      ceiling: ceiling.sort(),
      pairs: {
        assignment: (await subject.pairs(definitions.assignment)).length,
        grant: (await subject.pairs(definitions.grant)).length,
      },
    };
  });
}
