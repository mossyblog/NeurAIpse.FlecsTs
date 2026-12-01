import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { Registry } from "../src";
import type { EcsSlice, PermissionCatalogue } from "../src";
import { composeSlices } from "../src/ecs/slice";
import { createReadSession } from "../src/ecs/session";
import { createEcs, createPolicyEcs } from "../src/ecs/runtime";
import { createSliceHost } from "../src/ecs/slice-host";
import {
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../src/security";
import type { SecurityFeature, SecurityDefinitions } from "../src/security";
import { explainPermissions } from "../src/security/policy/resolve";
import { superusersOf } from "../src/security/shared/superuser";
import { securitySlice } from "../src/security/slice";
import { securityVocabulary } from "../src/vocabulary/security";
import { memoryCommand } from "../src/testing/memory";
import { createTestPolicyStorage, Double } from "./ecs-tx-double";
import { billingSlice, probeSlice } from "./permission-catalogue-fixture";
import type { ProbeApi } from "./permission-catalogue-fixture";

export const seedFeature = "security.enabled";
export const seedCapability = "security.bootstrap";

/** What a seed world starts with. */
export type SeedWorldOptions = Readonly<{
  /** Whether `Security::Root` and the system role `Superuser` already exist (a tenant that was seeded before). */
  tree?: boolean;
  /** The tree as the seed built it before containers were tagged: the system role carries its label and version, no segment carries a tag. */
  legacy?: boolean;
  /** Further slices composed after security's (a foreign module's observer, for instance). */
  extra?: readonly EcsSlice<unknown, unknown>[];
  /** An entity squatting on a path the seed would make: the Root with no tag, or the role path with the `Role` tag only (no `System`). */
  squat?: "root" | "role";
  /** Actors by name that hold the seed capability: their membership is exactly `{security.bootstrap}`. */
  capable?: readonly string[];
  /** Actors by name with an existing live Superuser Subject. */
  superusers?: readonly string[];
  /** Actors by name that are plain members (`security.managed`) with no Subject. */
  members?: readonly string[];
}>;

export type SeedWorld = Readonly<{
  registry: Registry;
  storage: Double;
  definitions: SecurityDefinitions;
  catalogue: PermissionCatalogue;
  tenant: string;
  security: SecurityFeature;
  probe: ProbeApi;
  /** The verified context of a named actor. */
  as(name: string): VerifiedTenantContext;
  /** A context in the same tenant for a given actor id. */
  actingAs(actor: string): VerifiedTenantContext;
  /** The membership array of a named actor, or undefined. */
  membership(name: string): readonly string[] | undefined;
  /** The ids of the Subjects that hold the Superuser role now, as the command's own check reads them. */
  superusers(): Promise<string[]>;
  /** What the managed resolver decides for an actor now (with the sealed catalogue). */
  decide(
    actor: string,
  ): Promise<Awaited<ReturnType<typeof explainPermissions>>>;
  /** Take a Superuser away the way an operator editing rows would: archive its Subject, and with `clean` also remove its access edge. */
  lose(actor: string, options?: Readonly<{ clean?: boolean }>): Promise<void>;
  /** Give an actor a live Subject that is no Superuser (`State` active, no roles), as a tenant seeded by other means could have. */
  admit(actor: string): Promise<void>;
  /** A plain role (`Security::Role::<name>`) made through an unguarded transaction; its id. */
  role(name: string): Promise<string>;
  /** Run a read over the tenant as the guard sees it (no authority is implied). */
  inspect<T>(
    work: (read: ReturnType<typeof createReadSession>) => Promise<T>,
  ): Promise<T>;
  /** Archive the entity at a path through an unguarded transaction, the way an operator editing rows (or a module before D-66) could. */
  archive(path: string): Promise<void>;
  /** Put the `Container` tag on the entity at a path through an unguarded transaction, to stage a partly tagged tree. */
  mark(path: string): Promise<void>;
  /** Give an actor's live Subject a delegation ceiling of one declared action, through an unguarded transaction. */
  delegate(actor: string, action: string): Promise<void>;
  /** The entity at a path as stored (live or archived), with the tags the security module put on it, or undefined. */
  stored(path: string): Promise<
    | Readonly<{
        id: string;
        name: string | null;
        archived: boolean;
        container: boolean;
        children: readonly string[];
      }>
    | undefined
  >;
  /** Whether the entity at a path exists, live or archived. */
  exists(path: string): Promise<boolean>;
  /** The Subject entity of an actor as stored, or undefined. */
  subject(actor: string): Promise<
    | Readonly<{
        id: string;
        archived: boolean;
        tagged: boolean;
        state: unknown;
        label: unknown;
        version: unknown;
        receives: readonly string[];
      }>
    | undefined
  >;
}>;

async function openSeedWorld(
  names: readonly string[],
  options: SeedWorldOptions,
) {
  const registry = new Registry(securityVocabulary);
  const composed = composeSlices(registry, [
    securitySlice,
    billingSlice,
    probeSlice,
    ...(options.extra ?? []),
  ]);
  const definitions = composed.definitions.security as SecurityDefinitions;
  const storage = new Double();
  const tenant = randomUUID();
  const contexts = new Map<string, VerifiedTenantContext>(
    names.map((name) => [
      name,
      { tenantId: tenant, actorId: randomUUID() } as VerifiedTenantContext,
    ]),
  );

  const context = (name: string) => {
    const found = contexts.get(name);

    if (!found) {
      throw new Error(`no actor ${name}`);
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
    guards: composed.guards,
  });
  const apis = composed.setup(createSliceHost(registry, policy)).apis;
  const seeding = createEcs({ registry, storage, guards: [] });
  const anyone = [...contexts.values()][0] ?? {
    tenantId: tenant,
    actorId: randomUUID(),
  };
  await seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
    if (options.squat === "root") {
      await tx.entity(securityRootPath);
    }

    if (options.squat === "role") {
      const squatter = await tx.entity(securitySuperuserRolePath);
      await squatter.add(definitions.role);
    }

    if (options.tree || options.superusers?.length) {
      const root = await tx.entity(securityRootPath);
      await root.add(definitions.root);
      const role = await tx.entity(securitySuperuserRolePath);
      await role.add(definitions.role);
      await role.add(definitions.system);

      if (options.legacy) {
        await role.set(definitions.label, "Superuser");
        await role.set(definitions.version, 0);
      }

      for (const name of options.superusers ?? []) {
        const subject = await tx.entity(
          securitySubjectPath(context(name).actorId),
        );
        await subject.add(definitions.subject);
        await subject.set(definitions.state, "active");
        await subject.set(definitions.label, name);
        await subject.add(definitions.receives, role);
      }
    }
  });
  const members = new Map<string, string[]>();

  for (const name of options.capable ?? []) {
    members.set(context(name).actorId.toLowerCase(), [seedCapability]);
    storage.operationGrants.add(context(name), [seedCapability, seedFeature]);
  }

  for (const name of [
    ...(options.members ?? []),
    ...(options.superusers ?? []),
  ]) {
    members.set(context(name).actorId.toLowerCase(), ["security.managed"]);
  }

  storage.memberships.set(tenant, members);
  const inspect = <T>(
    work: (read: ReturnType<typeof createReadSession>) => Promise<T>,
  ) =>
    seeding.transaction(anyone as VerifiedTenantContext, (tx) =>
      work(createReadSession(tx)),
    );

  return {
    registry,
    storage,
    definitions,
    composed,
    tenant,
    apis,
    context,
    seeding,
    anyone,
    inspect,
  };
}

/**
 * The production security slice and the probe (a command that issues raw security writes) over the in-memory
 * double, in a tenant that has not been seeded: no tree unless asked for, and the actors named in the options.
 * `checkInput` and `checkResult` run as the adapter runs them; the adapter's membership check is not in play, so the
 * capability is the operation grant the Double answers to the guard, plus the membership row for the record.
 * @param names - Every actor the test talks about; each has an id and a context.
 * @param options - The starting state.
 * @returns The world.
 */
export async function seedWorld(
  names: readonly string[],
  options: SeedWorldOptions = {},
): Promise<SeedWorld> {
  const {
    registry,
    storage,
    definitions,
    composed,
    tenant,
    apis,
    context,
    seeding,
    anyone,
    inspect,
  } = await openSeedWorld(names, options);

  return {
    registry,
    storage,
    definitions,
    catalogue: composed.catalogue,
    tenant,
    security: apis.security as SecurityFeature,
    probe: apis.probe as ProbeApi,
    as: context,
    actingAs: (actor) =>
      ({ tenantId: tenant, actorId: actor }) as VerifiedTenantContext,
    membership: (name) =>
      storage.memberships.get(tenant)?.get(context(name).actorId.toLowerCase()),
    superusers: () => inspect((read) => superusersOf(read, definitions, 100)),
    decide: (actor) =>
      inspect((read) =>
        explainPermissions(read, definitions, actor, undefined, {
          catalogue: composed.catalogue,
        }),
      ),
    lose: (actor, options) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const subject = await tx.lookup(securitySubjectPath(actor));
        const role = await tx.lookup(securitySuperuserRolePath);

        if (!subject) {
          throw new Error("no such Subject to lose");
        }

        if (options?.clean && role) {
          await subject.remove(definitions.receives, role);
        }

        await subject.archive();
      }),
    admit: (actor) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const subject = await tx.entity(securitySubjectPath(actor));
        await subject.add(definitions.subject);
        await subject.set(definitions.state, "active");
        await subject.set(definitions.label, "Admitted");
      }),
    role: (name) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const role = await tx.entity(`Security::Role::${name}`);
        await role.add(definitions.role);
        await role.set(definitions.version, 0);
        return role.id;
      }),
    inspect,
    archive: (path) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const entity = await tx.lookup(path);

        if (!entity) {
          throw new Error(`nothing at ${path} to archive`);
        }

        await entity.archive();
      }),
    mark: (path) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const entity = await tx.lookup(path);

        if (!entity) {
          throw new Error(`nothing at ${path} to mark`);
        }

        await entity.add(definitions.container);
      }),
    delegate: (actor, action) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const subject = await tx.lookup(securitySubjectPath(actor));

        if (!subject) {
          throw new Error("no such Subject to delegate from");
        }

        const permission = await tx.entity(`Delegated::${action}`);
        await permission.add(definitions.permission);
        await permission.set(definitions.action, action);
        await subject.add(definitions.delegates, permission);
      }),
    stored: (path) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
        const entity = await tx.lookup(path);

        if (!entity) {
          return undefined;
        }

        const children: string[] = [];
        await entity.children((child) => {
          children.push(child.id);
        });
        return {
          id: entity.id,
          name: (await entity.getName()) ?? null,
          archived: await entity.isArchived(),
          container: await entity.has(definitions.container),
          children,
        };
      }),
    exists: (path) =>
      seeding.transaction(
        anyone as VerifiedTenantContext,
        async (tx) => (await tx.lookup(path)) !== undefined,
      ),
    subject: (actor) =>
      seeding.transaction(anyone as VerifiedTenantContext, async (tx) => {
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
        };
      }),
  };
}
