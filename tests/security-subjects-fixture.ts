import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { Registry } from "../src";
import { composeSlices } from "../src/ecs/slice";
import type { PermissionCatalogue } from "../src";
import { createReadSession } from "../src/ecs/session";
import { createEcs, createPolicyEcs } from "../src/ecs/runtime";
import { createSliceHost } from "../src/ecs/slice-host";
import {
  securityPermissionPath,
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../src/security";
import type { SecurityFeature, SecurityDefinitions } from "../src/security";
import { explainPermissions } from "../src/security/policy/resolve";
import type { SecurityDecision } from "../src/security/policy/resolve";
import { securitySlice } from "../src/security/slice";
import { securityVocabulary } from "../src/vocabulary/security";
import { memoryCommand } from "../src/testing/memory";
import { createTestPolicyStorage, Double } from "./ecs-tx-double";
import { billingSlice, probeSlice } from "./permission-catalogue-fixture";
import type { ProbeApi } from "./permission-catalogue-fixture";

/** One Subject the world seeds. */
export type SeededSubject = Readonly<{
  /** `State`; the default is `active`. */
  state?: "active" | "suspended";
  /** The role the Subject receives: the Superuser role (default none). */
  role?: "superuser";
  /** The stored `Assignment` on the `Receives` edge to the Superuser role; omitted stores none (the default). */
  assignment?: unknown;
  /** Every declared action as a `Delegates` edge: a delegated administrator with a full ceiling. */
  ceiling?: boolean;
  /** `security.*` resource grants on every Subject, role and cohort the world has. */
  grants?: readonly string[];
}>;

export type SubjectsWorld = Readonly<{
  storage: Double;
  definitions: SecurityDefinitions;
  catalogue: PermissionCatalogue;
  tenant: string;
  security: SecurityFeature;
  probe: ProbeApi;
  /** The verified context of a seeded actor. */
  as(name: string): VerifiedTenantContext;
  /** A context in the same tenant for an actor that has no Subject yet. */
  stranger(): VerifiedTenantContext;
  /** A context in the same tenant for a given actor id (one a command created). */
  actingAs(actor: string): VerifiedTenantContext;
  /** What the resolver decides for an actor now, as the platform asks it (with the sealed catalogue). */
  decide(actor: string): Promise<SecurityDecision>;
  /** The id of a seeded Subject, role or other named entity. */
  id(name: string): string;
  /** The live `Security::Subject::<actor>` entity as stored, or undefined when it does not exist. */
  stored(actor: string): Promise<StoredSubject | undefined>;
  /** The actors that hold a membership row in the tenant, ascending. */
  members(): string[];
  /** The permission array of an actor's membership row. */
  membership(actor: string): readonly string[] | undefined;
  /** Run `work` over a read session in the world's tenant, as the given actor's context. */
  inspect<T>(
    name: string,
    work: (
      read: Parameters<
        Parameters<ReturnType<typeof createEcs>["transaction"]>[1]
      >[0],
    ) => Promise<T>,
  ): Promise<T>;
}>;

export type StoredSubject = Readonly<{
  id: string;
  archived: boolean;
  tagged: boolean;
  state: unknown;
  label: unknown;
  version: unknown;
  receives: readonly string[];
  holds: readonly string[];
  delegates: readonly string[];
  facts: unknown;
}>;

/**
 * The production security slice with billing and the probe over the in-memory double: one tenant, a `Security::Root`,
 * the system role `Superuser`, a plain `Reader` role, and the Subjects the spec names. Commands run through the
 * slice's own composed guard (so what a test sees is the guard's and the commands' decision); the world seeds
 * through an unguarded engine on the same store. `checkInput` and `checkResult` run as the adapter runs them, and
 * a membership row exists for every seeded actor, exactly `security.managed`.
 * @param subjects - The Subjects to seed by name; a name's actor is `world.as(name).actorId`.
 * @param options - Whether the tenant already holds a `Permission` entity for every declared action.
 * @returns The world.
 */
export async function subjectsWorld(
  subjects: Readonly<Record<string, SeededSubject>>,
  options: Readonly<{
    /** Whether a `Permission` entity exists for every declared action (default), or none does yet. */
    materialised?: boolean;
    /** Run the commands with no guard at all, so a test sees what the commands' own checks refuse (default false). */
    unguarded?: boolean;
  }> = {},
): Promise<SubjectsWorld> {
  const {
    storage,
    definitions,
    composed,
    tenant,
    apis,
    context,
    seeding,
    seedContext,
    ids,
  } = await openSubjects(subjects, options);

  return {
    storage,
    definitions,
    catalogue: composed.catalogue,
    tenant,
    security: apis.security as SecurityFeature,
    probe: apis.probe as ProbeApi,
    as: context,
    stranger: () =>
      ({ tenantId: tenant, actorId: randomUUID() }) as VerifiedTenantContext,
    actingAs: (actor) =>
      ({ tenantId: tenant, actorId: actor }) as VerifiedTenantContext,
    decide: (actor) =>
      seeding.transaction(seedContext as VerifiedTenantContext, (tx) =>
        explainPermissions(
          createReadSession(tx),
          definitions,
          actor,
          undefined,
          { catalogue: composed.catalogue },
        ),
      ),
    id(name) {
      const found = ids.get(name);

      if (!found) {
        throw new Error(`no seeded entity ${name}`);
      }

      return found;
    },
    stored: (actor) =>
      seeding.transaction(seedContext as VerifiedTenantContext, async (tx) => {
        const entity = await tx.lookup(securitySubjectPath(actor));

        if (!entity) {
          return undefined;
        }

        return {
          id: entity.id,
          archived: await entity.isArchived(),
          tagged: await entity.has(definitions.subject),
          state: await entity.get(definitions.state),
          label: await entity.get(definitions.label),
          version: await entity.get(definitions.version),
          receives: (await entity.targets(definitions.receives)).map(
            (target) => target.id,
          ),
          holds: (await entity.targets(definitions.holds)).map(
            (target) => target.id,
          ),
          delegates: (await entity.targets(definitions.delegates)).map(
            (target) => target.id,
          ),
          facts: await entity.get(definitions.facts),
        };
      }),
    members: () => [...(storage.memberships.get(tenant)?.keys() ?? [])].sort(),
    membership: (actor) =>
      storage.memberships.get(tenant)?.get(actor.toLowerCase()),
    inspect: (name, work) => seeding.transaction(context(name), work),
  };
}

async function openSubjects(
  subjects: Parameters<typeof subjectsWorld>[0],
  options: NonNullable<Parameters<typeof subjectsWorld>[1]>,
) {
  const registry = new Registry(securityVocabulary);
  const composed = composeSlices(registry, [
    securitySlice,
    billingSlice,
    probeSlice,
  ]);
  const definitions = composed.definitions.security as SecurityDefinitions;
  const storage = new Double();
  const tenant = randomUUID();
  const contexts = new Map<string, VerifiedTenantContext>(
    Object.keys(subjects).map((name) => [
      name,
      { tenantId: tenant, actorId: randomUUID() } as VerifiedTenantContext,
    ]),
  );

  const context = (name: string) => {
    const found = contexts.get(name);

    if (!found) {
      throw new Error(`no seeded actor ${name}`);
    }

    return found;
  };

  const policyStorage = createTestPolicyStorage(
    {},
    { command: memoryCommand(storage) },
    storage,
  );
  const policy = createPolicyEcs({
    registry,
    storage: policyStorage,
    guards: options.unguarded ? [] : composed.guards,
  });
  const apis = composed.setup(createSliceHost(registry, policy)).apis;
  const seeding = createEcs({ registry, storage, guards: [] });
  const ids = new Map<string, string>();
  const seedContext = [...contexts.values()][0] ?? {
    tenantId: tenant,
    actorId: randomUUID(),
  };
  await seeding.transaction(
    seedContext as VerifiedTenantContext,
    async (tx) => {
      const root = await tx.entity(securityRootPath);
      await root.add(definitions.root);
      const superuser = await tx.entity(securitySuperuserRolePath);
      await superuser.add(definitions.role);
      await superuser.add(definitions.system);
      const reader = await tx.entity("Security::Role::reader");
      await reader.add(definitions.role);
      ids.set("root", root.id);
      ids.set("superuserRole", superuser.id);
      ids.set("reader", reader.id);
      const cohort = await tx.entity("Security::Cohort::sales");
      await cohort.add(definitions.cohort);
      ids.set("cohort", cohort.id);
      const permissions = [];

      for (const entry of options.materialised === false
        ? []
        : composed.catalogue.entries) {
        const permission = await tx.entity(
          securityPermissionPath(entry.action),
        );
        await permission.add(definitions.permission);
        await permission.set(definitions.action, entry.action);
        permissions.push(permission);
      }

      for (const [name, spec] of Object.entries(subjects)) {
        const actor = context(name).actorId;
        const subject = await tx.entity(securitySubjectPath(actor));
        await subject.add(definitions.subject);
        await subject.set(definitions.state, spec.state ?? "active");
        await subject.set(definitions.label, name);
        ids.set(name, subject.id);

        if (spec.role === "superuser") {
          await subject.add(definitions.receives, superuser);

          if (spec.assignment !== undefined) {
            await (
              subject.set as (
                component: unknown,
                target: unknown,
                value: unknown,
              ) => Promise<unknown>
            )(definitions.assignment, superuser, spec.assignment);
          }
        }

        if (spec.ceiling) {
          for (const permission of permissions) {
            await subject.add(definitions.delegates, permission);
          }
        }
      }
    },
  );

  for (const [name, spec] of Object.entries(subjects)) {
    for (const grant of spec.grants ?? []) {
      for (const [, resource] of ids) {
        storage.resourceGrants.add(context(name), [resource, grant]);
      }
    }
  }

  storage.memberships.set(
    tenant,
    new Map(
      [...contexts.values()].map((context) => [
        context.actorId.toLowerCase(),
        ["security.managed"],
      ]),
    ),
  );

  return {
    storage,
    definitions,
    composed,
    tenant,
    apis,
    context,
    seeding,
    seedContext,
    ids,
  };
}
