import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type { Assignment, Grant } from "../src/contracts/security-model";
import { Registry } from "../src";
import { createEcs } from "../src/ecs/runtime";
import { createReadSession } from "../src/ecs/session";
import {
  registerSecurityDefinitions,
  securityPermissionPath,
  securitySubjectPath,
} from "../src/security";
import type { SecurityDefinitions } from "../src/security";
import type { SecurityFacts, SecurityRules } from "../src/security/data";
import { explainPermissions } from "../src/security/policy/resolve";
import { securityVocabulary } from "../src/vocabulary/security";
import { Double } from "./ecs-tx-double";

type Ecs = ReturnType<typeof createEcs>;
type Tx = Parameters<Parameters<Ecs["transaction"]>[1]>[0];
type Handle = Awaited<ReturnType<Tx["entity"]>>;
type Explained = Awaited<ReturnType<typeof explainPermissions>>;
type ExplainArgs = [
  proposals?: ReadonlyMap<string, SecurityRules>,
  options?: { now?: Date; permanentOnly?: boolean },
];

/** A tenant on the in-memory double, with the security definitions and a way to run the resolver. */
export type ResolutionWorld = Readonly<{
  storage: Double;
  ecs: Ecs;
  tenant: VerifiedTenantContext;
  definitions: SecurityDefinitions;
  /** Create a named entity (its name is what decisions are normalised to). */
  build<T>(work: (tx: Tx, world: ResolutionWorld) => Promise<T>): Promise<T>;
  names: Map<string, string>;
  decide(actor: string, ...args: ExplainArgs): Promise<Explained>;
  /** A decision as plain JSON with every entity id replaced by its name. */
  normalised(actor: string, ...args: ExplainArgs): Promise<unknown>;
}>;

/**
 * A fresh tenant over the in-memory double, with the production definitions and the reviewed vocabulary
 * (so every component validates its schema on write, exactly as the module runs).
 */
export function resolutionWorld(): ResolutionWorld {
  const registry = new Registry(securityVocabulary);
  const definitions = registry.import({
    name: "Security",
    register: registerSecurityDefinitions,
  }) as SecurityDefinitions;
  const storage = new Double();
  const ecs = createEcs({ registry, storage, guards: [] });
  const tenant = {
    tenantId: randomUUID(),
    actorId: randomUUID(),
  } as VerifiedTenantContext;
  const names = new Map<string, string>();
  const decide = (actor: string, ...args: ExplainArgs) =>
    ecs.transaction(tenant, (tx) =>
      explainPermissions(createReadSession(tx), definitions, actor, ...args),
    );
  const world: ResolutionWorld = {
    storage,
    ecs,
    tenant,
    definitions,
    names,
    build: (work) => ecs.transaction(tenant, (tx) => work(tx, world)),
    decide,
    async normalised(actor, ...args) {
      const text = JSON.stringify(
        withPermissionList(await decide(actor, ...args)),
      );
      return JSON.parse(
        [...names].reduce(
          (result, [id, name]) => result.replaceAll(id, name),
          text,
        ),
      ) as unknown;
    },
  };
  return world;
}

/** The decision in wire order: the permission map as an array, everything else as stored. */
export function withPermissionList(decision: Explained) {
  return { ...decision, permissions: [...decision.permissions] };
}

/** A named entity with the given tag; its id is remembered so decisions can be read by name. */
export async function named(
  tx: Tx,
  world: ResolutionWorld,
  name: string,
  tag: "role" | "cohort" | "permission",
  action?: string,
): Promise<Handle> {
  const entity = await tx.entity(
    tag === "permission" && action ? securityPermissionPath(action) : undefined,
  );
  await entity.add(world.definitions[tag]);

  if (tag === "permission" && action) {
    await entity.set(world.definitions.action, action);
  }

  world.names.set(entity.id, name);
  return entity;
}

/** A Subject for a fresh actor, `active` unless stated; returns the actor and the entity. */
export async function subjectNamed(
  tx: Tx,
  world: ResolutionWorld,
  name: string,
  state: "active" | "suspended" = "active",
  facts?: SecurityFacts,
): Promise<{ actor: string; entity: Handle }> {
  const actor = randomUUID();
  const entity = await tx.entity(securitySubjectPath(actor));
  await entity.add(world.definitions.subject);
  await entity.set(world.definitions.state, state);

  if (facts) {
    await entity.set(world.definitions.facts, facts);
  }

  world.names.set(entity.id, name);
  world.names.set(actor, `actor:${name}`);
  return { actor, entity };
}

/**
 * The data a tenant holds today: no `Assignment`, no `Grant`, no `Holds`. Every decision made over it is the
 * pinned baseline of the resolution upgrade (spec D-8: an absent pair value is the default, so nothing moves).
 * @returns The actors of the named subjects.
 */
export async function seedLegacyData(
  world: ResolutionWorld,
): Promise<Record<string, string>> {
  const { definitions: defs } = world;
  return world.build(async (tx) => {
    const read = await named(tx, world, "p:read", "permission", "invoice.read");
    const create = await named(
      tx,
      world,
      "p:create",
      "permission",
      "invoice.create",
    );
    const gone = await named(tx, world, "p:gone", "permission", "invoice.void");
    const viewer = await named(tx, world, "r:viewer", "role");
    const editor = await named(tx, world, "r:editor", "role");
    const empty = await named(tx, world, "r:empty", "role");
    const retired = await named(tx, world, "r:retired", "role");
    const orphan = await named(tx, world, "r:orphan", "role");
    const sales = await named(tx, world, "r:sales", "role");
    await viewer.add(defs.grants, read);
    await editor.add(defs.grants, read);
    await editor.add(defs.grants, create);
    await retired.add(defs.grants, read);
    await orphan.add(defs.grants, gone);
    await sales.add(defs.grants, create);
    await gone.archive();
    await retired.archive();
    const included = await named(tx, world, "c:sales", "cohort");
    const guarded = await named(tx, world, "c:guarded", "cohort");
    await included.add(defs.assigns, sales);
    await guarded.add(defs.assigns, viewer);
    await included.set(defs.policy, [
      {
        key: "InSales",
        when: "all",
        criteria: [{ field: "department", operator: "equals", value: "Sales" }],
        then: "include",
      },
    ]);
    await guarded.set(defs.policy, [
      {
        key: "InSales",
        when: "all",
        criteria: [{ field: "department", operator: "equals", value: "Sales" }],
        then: "include",
      },
      {
        key: "NotTemporary",
        when: "any",
        criteria: [
          { field: "assignment", operator: "equals", value: "temporary" },
        ],
        then: "exclude",
      },
    ]);
    const actors: Record<string, string> = {};

    const subject = async (
      name: string,
      roles: Handle[],
      state: "active" | "suspended" = "active",
      facts?: SecurityFacts,
    ) => {
      const made = await subjectNamed(tx, world, name, state, facts);
      actors[name] = made.actor;

      for (const role of roles) {
        await made.entity.add(defs.receives, role);
      }

      return made.entity;
    };

    await subject("direct", [viewer, editor]);
    await subject("both-routes", [viewer], "active", {
      department: "Sales",
      assignment: "permanent",
    });
    await subject("cohort-only", [], "active", {
      department: "Sales",
      assignment: "permanent",
    });
    await subject("excluded", [], "active", {
      department: "Sales",
      assignment: "temporary",
    });
    await subject("unresolved", [], "active", { department: "Sales" });
    await subject("suspended", [viewer], "suspended");
    await subject("no-roles", []);
    await subject("dead-roles", [retired, orphan, empty]);
    const archived = await subject("archived", [viewer]);
    await archived.archive();
    return actors;
  });
}

type Role = Handle;

/** The pair-value components a test may plant a raw stored value for. */
type Pairable = "Assignment" | "Grant";

/**
 * Store `raw` as the pair value of `component` on `source`'s edge to `target`, bypassing every write-time schema
 * (the engine refuses to write a malformed value, so only a damaged or hand-edited row can hold one).
 */
export function plant(
  world: ResolutionWorld,
  source: string,
  component: Pairable,
  target: string,
  raw: unknown,
): void {
  const row = world.storage.data.get(world.tenant.tenantId)?.get(source);

  if (!row) {
    throw new Error(`no stored row for ${source}`);
  }

  row.values.set(JSON.stringify([`Security.${component}`, target]), raw);
}

/** A role named `name` granting each listed permission, with the grant edge's value when one is given. */
export async function roleGranting(
  tx: Tx,
  world: ResolutionWorld,
  name: string,
  grants: readonly (readonly [Handle, Grant?])[],
): Promise<Role> {
  const role = await named(tx, world, name, "role");

  for (const [permission, value] of grants) {
    await role.add(world.definitions.grants, permission);

    if (value) {
      await role.set(world.definitions.grant, permission, value);
    }
  }

  return role;
}

/** `subject` receives `role`, with the assignment's value when one is given. */
export async function receive(
  world: ResolutionWorld,
  subject: Handle,
  role: Role,
  value?: Assignment,
): Promise<void> {
  await subject.add(world.definitions.receives, role);

  if (value) {
    await subject.set(world.definitions.assignment, role, value);
  }
}

/** `subject` holds `permission` personally, with the hold's value when one is given. */
export async function hold(
  world: ResolutionWorld,
  subject: Handle,
  permission: Handle,
  value?: Grant,
): Promise<void> {
  await subject.add(world.definitions.holds, permission);

  if (value) {
    await subject.set(world.definitions.grant, permission, value);
  }
}

export type { Handle, Tx };
