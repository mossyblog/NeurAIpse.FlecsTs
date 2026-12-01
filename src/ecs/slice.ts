import type { VerifiedTenantContext } from "../contracts/context";
import type { PermissionCatalogue } from "../contracts/security-catalogue";
import { InvariantError } from "./errors";
import type { HttpSliceRoute } from "./http-route";
import { deepFreeze, requiredDefinitions } from "./required-definitions";
import {
  composeSliceGuards,
  createOwnershipLedger,
  runAsSlice,
  type SliceGuards,
} from "./guard-ownership";
import type { Guard, Mutation } from "./mutation";
import {
  assertDeclaredPermission,
  assertRoutePermissionsDeclared,
  buildPermissionCatalogue,
} from "./permission-catalogue";
import type { GuardTransaction } from "./read-transaction";
import type { Registry } from "./registry";
import { bindManagedPolicy } from "./runtime";
import {
  createdThisAttempt,
  createReadSession,
  type ReadSession,
  type Session,
} from "./session";
import { sessionInternalsOf } from "./session-internals";
import type {
  CommandEffects,
  EcsSlice,
  GuardContext,
  ManagedPolicyCheck,
  SealedSlices,
  SliceContext,
  SliceDefinitions,
  SliceGuard,
  SliceHost,
} from "./slice-types";
import type { StorageTransaction } from "./storage";

export { composeSliceGuards } from "./guard-ownership";
export type {
  CommandEffects,
  EcsSlice,
  GuardContext,
  ManagedPolicyCheck,
  SealedSlices,
  SliceContext,
  SliceDefinitions,
  SliceGuard,
  SliceHost,
};

/**
 * Define and freeze a self-contained vertical slice.
 * @param slice - Name, definitions, guards and `setup`.
 * @returns The frozen slice, ready for `createEcsEngine({ modules })` or `engine.use`.
 */
export function defineSlice<TDefs, TApi = undefined>(
  slice: EcsSlice<TDefs, TApi>,
): EcsSlice<TDefs, TApi> {
  if (!slice.name.trim()) {
    throw new InvariantError("slice name is required");
  }

  if (typeof slice.definitions !== "function") {
    throw new InvariantError("slice definitions are required");
  }

  return Object.freeze({
    ...slice,
    ...(slice.requires ? { requires: Object.freeze([...slice.requires]) } : {}),
    ...(slice.uses ? { uses: Object.freeze([...slice.uses]) } : {}),
    ...(slice.views ? { views: Object.freeze([...slice.views]) } : {}),
    ...(slice.extensions
      ? { extensions: Object.freeze([...slice.extensions]) }
      : {}),
    ...(slice.permissions
      ? { permissions: Object.freeze([...slice.permissions]) }
      : {}),
  });
}

function guardContext(
  context: VerifiedTenantContext,
  mutation: Mutation,
  tx: GuardTransaction,
): GuardContext {
  let read: ReadSession | undefined;
  return Object.freeze({
    context,
    mutation,
    get read() {
      read ??= createReadSession(tx);
      return read;
    },
    created: (entity: string) => createdThisAttempt(tx, entity),
    effects: Object.freeze({
      requirePublication: (view: string) => tx.requirePublication(view),
      requireVisibilityInvalidation: () => tx.requireVisibilityInvalidation(),
    }),
  });
}

function readStorageExtension<TDefs, TExt>(
  slice: EcsSlice<TDefs, unknown>,
  extensionAccess: Readonly<Record<string, readonly string[]>> | undefined,
  session: ReadSession | Session,
  name: string,
): TExt | undefined {
  if (!slice.extensions?.includes(name)) {
    throw new InvariantError(
      `slice ${slice.name} did not declare storage extension ${name}`,
    );
  }

  const ext = sessionInternalsOf(session).extension<TExt>(name);

  if (ext === undefined) {
    return undefined;
  }

  if (
    extensionAccess === undefined ||
    !Object.prototype.hasOwnProperty.call(extensionAccess, name) ||
    extensionAccess[name]?.includes(slice.name) !== true
  ) {
    throw new InvariantError(
      `slice ${slice.name} is not authorized to access storage extension ${name}`,
    );
  }

  return ext;
}

function sliceContext<TDefs>(
  slice: EcsSlice<TDefs, unknown>,
  defs: TDefs,
  required: SliceDefinitions,
  catalogue: PermissionCatalogue,
  host: SliceHost,
  routes: HttpSliceRoute[],
  extensionAccess: Readonly<Record<string, readonly string[]>> | undefined,
): SliceContext<TDefs> {
  return Object.freeze({
    name: slice.name,
    definitions: defs,
    required,
    catalogue,
    command: async (context, options, execute) => {
      assertDeclaredPermission(catalogue, options.permission);
      return runAsSlice(slice.name, () =>
        host.front.command(
          context,
          options,
          execute,
          slice.provisionsMembership === true
            ? { provisionsMembership: true }
            : {},
        ),
      );
    },
    read: async (context, options, work) => {
      assertDeclaredPermission(catalogue, options.permission);
      return host.front.read(context, options, work);
    },
    stream: async (context, options) => {
      assertDeclaredPermission(catalogue, options.permission);
      return host.front.stream(context, options);
    },
    routes: (...declared: readonly HttpSliceRoute[]) => {
      routes.push(...declared);
    },
    // What a system or an observer stages is decided as the slice that registered it (ecs-core.md D12), so the
    // registering slice is recorded here, where the slice is known, and never supplied by the module.
    system: (name, spec) => host.schedule.system(name, spec, slice.name),
    pipeline: host.schedule.pipeline,
    runPipeline: host.schedule.runPipeline,
    observer: (name, terms) => host.observers.observer(name, terms, slice.name),
    membershipAdmin: (session) => {
      if (slice.provisionsMembership !== true) {
        throw new InvariantError("membership administration is platform-only");
      }

      const admin = sessionInternalsOf(session).membershipAdmin;

      if (!admin) {
        throw new InvariantError("membership administration needs a command");
      }

      return admin();
    },
    memberRead: async (context, work) => {
      if (slice.provisionsMembership !== true) {
        throw new InvariantError("member self-read is platform-only");
      }

      return host.front.memberRead(context, work);
    },
    extension: <TExt>(session: ReadSession | Session, name: string) =>
      readStorageExtension<TDefs, TExt>(slice, extensionAccess, session, name),
  });
}

function assertUniqueRoutes(routes: readonly HttpSliceRoute[]): void {
  const names = new Set<string>();
  const operations = new Set<string>();

  for (const { contract } of routes) {
    const operation = `${contract.method} ${contract.path}`;

    if (names.has(contract.name) || operations.has(operation)) {
      throw new InvariantError(`duplicate route: ${contract.name}`);
    }

    names.add(contract.name);
    operations.add(operation);
  }
}

type RegisteredSliceEntry = Readonly<{
  slice: EcsSlice<unknown, unknown>;
  defs: unknown;
}>;

function registerSlices(
  registry: Registry,
  slices: readonly EcsSlice<unknown, unknown>[],
  ledger: ReturnType<typeof createOwnershipLedger>,
): {
  definitionsBySlice: Record<string, unknown>;
  entries: RegisteredSliceEntry[];
} {
  const definitionsBySlice = Object.create(null) as Record<string, unknown>;
  const entries: RegisteredSliceEntry[] = [];

  for (const slice of slices) {
    if (slice.name in definitionsBySlice) {
      throw new InvariantError(`duplicate slice: ${slice.name}`);
    }

    for (const dep of slice.requires ?? []) {
      if (!(dep in definitionsBySlice)) {
        throw new InvariantError(
          `slice ${slice.name} requires ${dep} to be registered before it`,
        );
      }
    }

    if (slice.provisionsMembership && slice.name !== "security") {
      throw new InvariantError(
        "only the security slice may provision memberships",
      );
    }

    const defs = deepFreeze(
      ledger.register(slice.name, registry, () =>
        slice.definitions(
          registry,
          requiredDefinitions(
            slice.name,
            slice.requires ?? [],
            definitionsBySlice,
          ),
        ),
      ),
    );
    definitionsBySlice[slice.name] = defs;
    entries.push({ slice, defs });
    ledger.claimViews(slice.name, slice.views ?? []);
  }

  return { definitionsBySlice, entries };
}

function buildManagedPolicyResolver(
  registry: Registry,
  entries: readonly RegisteredSliceEntry[],
  catalogue: PermissionCatalogue,
  guards: readonly Guard[],
) {
  const resolvers = entries.flatMap(({ slice, defs }) =>
    slice.managedPolicy ? [slice.managedPolicy(defs, catalogue)] : [],
  );

  if (resolvers.length > 1) {
    throw new InvariantError(
      "multiple slices registered a managed policy resolver",
    );
  }

  const managed = resolvers[0];
  return managed
    ? bindManagedPolicy({
        registry,
        guards,
        resolve: (tx, context, permission) =>
          managed(createReadSession(tx), context, permission),
      })
    : undefined;
}

function runSliceSetup(
  entries: readonly RegisteredSliceEntry[],
  definitionsBySlice: Record<string, unknown>,
  catalogue: PermissionCatalogue,
  host: SliceHost,
  extensionAccess: Readonly<Record<string, readonly string[]>> | undefined,
): SealedSlices {
  const apis = Object.create(null) as Record<string, unknown>;
  const routes: HttpSliceRoute[] = [];

  for (const { slice, defs } of entries) {
    if (slice.setup) {
      apis[slice.name] = slice.setup(
        sliceContext(
          slice,
          defs,
          requiredDefinitions(
            slice.name,
            [...(slice.requires ?? []), ...(slice.uses ?? [])],
            definitionsBySlice,
          ),
          catalogue,
          host,
          routes,
          extensionAccess,
        ),
      );
    }
  }

  assertUniqueRoutes(routes);
  assertRoutePermissionsDeclared(catalogue, routes);
  return Object.freeze({
    apis: Object.freeze(apis),
    routes: Object.freeze(routes),
  });
}

/**
 * Register slices onto a `Registry` in order, bind their deny-by-default guards and optional managed
 * policy resolver, and prepare lazy API setup.
 */
export function composeSlices(
  registry: Registry,
  slices: readonly EcsSlice<unknown, unknown>[],
  options?: Readonly<{
    extraGuards?: readonly Guard[];
    extensionAccess?: Readonly<Record<string, readonly string[]>>;
  }>,
) {
  const ledger = createOwnershipLedger([registry.childOf, registry.isA]);
  const { definitionsBySlice, entries } = registerSlices(
    registry,
    slices,
    ledger,
  );
  const catalogue = buildPermissionCatalogue(
    entries.map(({ slice }) => ({
      slice: slice.name,
      declarations: slice.permissions ?? [],
    })),
  );
  const sliceGuards: SliceGuards[] = entries.map(({ slice, defs }) => ({
    name: slice.name,
    guards: (
      slice.guards?.(
        defs,
        requiredDefinitions(
          slice.name,
          slice.requires ?? [],
          definitionsBySlice,
        ),
        catalogue,
      ) ?? []
    ).map(
      (check) => (context, mutation, tx) =>
        check(guardContext(context, mutation, tx)),
    ),
  }));
  const guards: readonly Guard[] = [
    composeSliceGuards(sliceGuards, options?.extraGuards, ledger.ownership),
  ];
  const managedPolicy:
    | ((
        context: VerifiedTenantContext,
        storage: StorageTransaction,
        permission: string,
      ) => Promise<boolean>)
    | undefined = buildManagedPolicyResolver(
    registry,
    entries,
    catalogue,
    guards,
  );

  return Object.freeze({
    definitions: Object.freeze(definitionsBySlice),
    catalogue,
    guards,
    managedPolicy,
    setup: (host: SliceHost): SealedSlices =>
      runSliceSetup(
        entries,
        definitionsBySlice,
        catalogue,
        host,
        options?.extensionAccess,
      ),
  });
}
