import type { VerifiedTenantContext } from "../contracts/context";
import type { PermissionCatalogue } from "../contracts/security-catalogue";
import { InvariantError } from "./errors";
import type { StreamOptions } from "./front";
import type { Authenticate, HttpSliceRoute } from "./http-route";
import type { Guard } from "./mutation";
import type { QueryId } from "./query";
import { Registry } from "./registry";
import { createEcs, createPolicyEcs } from "./runtime";
import {
  assertWorkspaceContext,
  buildWorkspace,
  type SealedState,
} from "./engine-workspace";
import { assertStorageAdapter } from "./storage-contract";
import type { ReadSession, Session } from "./session";
import { composeSlices, type EcsSlice } from "./slice";
import { createSliceHost } from "./slice-host";
import type {
  AuthenticateOptions,
  CommandOptions,
  PolicyStorage,
  StorageAdapter,
  TransactionIsolation,
} from "./storage";
import type { StreamPage } from "./stream";
import type { SnapshotConfig } from "./transaction";
import type { VocabularyCatalog } from "./vocabulary";

function isPolicyStorage(
  storage: StorageAdapter | PolicyStorage,
): storage is PolicyStorage {
  const candidate = storage as Partial<PolicyStorage>;
  return (
    typeof candidate.authenticate === "function" &&
    typeof candidate.featureRead === "function" &&
    typeof candidate.command === "function"
  );
}

function claimsPolicyStorage(storage: StorageAdapter | PolicyStorage): boolean {
  const candidate = storage as Partial<PolicyStorage>;
  return (
    candidate.authenticate !== undefined ||
    candidate.featureRead !== undefined ||
    candidate.command !== undefined ||
    candidate.bindManagedPolicy !== undefined
  );
}

/**
 * Refuse a slice whose `setup` cannot run. `setup` builds commands, reads and streams through
 * `SliceContext`, which exists only over policy storage (receipts, permissions, feature flags). Running
 * them on basic storage would drop the authorization and idempotency every slice states; skipping
 * `setup` silently, as the engine once did, leaves the slice without its API and routes. So it fails.
 * @param slices - The registered slices.
 * @throws InvariantError naming the first slice that declares `setup`.
 */
function assertSetupRunnable(
  slices: readonly EcsSlice<unknown, unknown>[],
): void {
  const needing = slices.find((slice) => slice.setup);

  if (needing) {
    throw new InvariantError(
      `slice ${needing.name} declares setup, which needs policy storage (receipts, permissions, feature flags); this storage is basic, so register slices without setup or use a policy storage`,
    );
  }
}

/** Reject a storage adapter that cannot serve either front-end before any engine state exists. */
function bindStorage(storage: StorageAdapter | PolicyStorage) {
  assertStorageAdapter(storage, claimsPolicyStorage(storage));
}

/**
 * Command settings on the workspace front-end: the shared `CommandOptions` fields (renamed
 * `name`/`idempotencyKey`, mostly optional) with `ReadSession` check callbacks.
 */
export type WorkspaceCommandOptions<R = unknown> = Readonly<
  {
    /** Logical command name stored on receipts and audit history. */
    name: string;
    idempotencyKey?: string;
    input?: unknown;
  } & Partial<
    Pick<
      CommandOptions<ReadSession, R>,
      | "permission"
      | "feature"
      | "allowDestructedResult"
      | "checkInput"
      | "checkResult"
    >
  > & {
      /** Default isolation on Postgres is `read_committed`; use `session.lockEntities(...)` for read-modify-write invariants. */
      isolation?: CommandOptions["isolation"];
    }
>;

export type Workspace = Readonly<{
  readonly context: VerifiedTenantContext;
  command<
    R extends
      | string
      | Readonly<{ entityId: string }>
      | Readonly<{ id: string }>,
  >(
    options: WorkspaceCommandOptions<R>,
    execute: (session: Session) => Promise<R>,
  ): Promise<R>;
  read<T>(
    options: Readonly<{ permission?: string; feature?: string }>,
    work: (session: ReadSession) => Promise<T>,
  ): Promise<T>;
  read<T>(work: (session: ReadSession) => Promise<T>): Promise<T>;
  stream<T>(options: StreamOptions<T>): Promise<StreamPage<T>>;
  transaction<T>(
    work: (session: Session) => Promise<T>,
    options?: Readonly<{ isolation?: TransactionIsolation; command?: string }>,
  ): Promise<T>;
  query: (
    terms?: readonly QueryId[],
  ) => ReturnType<ReturnType<typeof createEcs>["query"]>;
}>;

export type EcsEngine = Readonly<{
  readonly registry: Registry;
  use<TDefs, TApi>(slice: EcsSlice<TDefs, TApi>): EcsEngine;
  seal(): EcsEngine;
  slice<TApi = unknown>(name: string): TApi | undefined;
  definitions<TDefs = unknown>(name: string): TDefs;
  /** Every HTTP operation the slices declared, in slice order. Empty on storage without policy support. */
  routes(): readonly HttpSliceRoute[];
  /** Every action the registered slices declared, built when the engine seals. */
  permissionCatalogue(): PermissionCatalogue;
  /** Verify a credential for a tenant; the one authentication the HTTP layer and workspaces share. */
  authenticate: Authenticate;
  workspace(
    credential: string,
    tenantId: string,
    options?: AuthenticateOptions,
  ): Promise<Workspace>;
  workspace(context: VerifiedTenantContext): Workspace;
}>;

const defaultSnapshots: SnapshotConfig = {
  mode: "diff-and-checkpoint",
  checkpointEvery: 10,
};

/**
 * Compose the slices over the storage, build the ECS that serves them and run each slice's setup.
 * @returns What sealing produced; the engine seals once, on first use.
 */
function sealEngine(
  options: {
    storage: StorageAdapter | PolicyStorage;
    guards?: readonly Guard[];
    extensionAccess?: Readonly<Record<string, readonly string[]>>;
  },
  registry: Registry,
  slices: readonly EcsSlice<unknown, unknown>[],
  snapshots: SnapshotConfig,
): SealedState {
  const composed = composeSlices(registry, slices, {
    extraGuards: options.guards,
    extensionAccess: options.extensionAccess,
  });

  if (isPolicyStorage(options.storage)) {
    if (composed.managedPolicy && options.storage.bindManagedPolicy) {
      options.storage.bindManagedPolicy(composed.managedPolicy);
    }

    const policyEcs = createPolicyEcs({
      registry,
      storage: options.storage,
      guards: composed.guards,
      snapshots,
    });
    const host = createSliceHost(registry, policyEcs);
    const { apis, routes } = composed.setup(host);
    return {
      policyEcs,
      front: host.front,
      apis,
      routes,
      definitions: composed.definitions,
      catalogue: composed.catalogue,
    };
  }

  assertSetupRunnable(slices);
  const basicEcs = createEcs({
    registry,
    storage: options.storage,
    guards: composed.guards,
    snapshots,
  });
  registry.freeze();
  return {
    basicEcs,
    apis: Object.freeze({}),
    routes: Object.freeze([]),
    definitions: composed.definitions,
    catalogue: composed.catalogue,
  };
}

function createSealController(
  options: {
    storage: StorageAdapter | PolicyStorage;
    guards?: readonly Guard[];
    extensionAccess?: Readonly<Record<string, readonly string[]>>;
  },
  registry: Registry,
  slices: readonly EcsSlice<unknown, unknown>[],
  snapshots: SnapshotConfig,
) {
  let sealedState: SealedState | undefined;
  let sealFailed = false;
  let sealError: unknown;

  const ensureSealed = () => {
    if (sealFailed) {
      throw sealError;
    }

    if (!sealedState) {
      try {
        sealedState = sealEngine(options, registry, slices, snapshots);
      } catch (error) {
        sealFailed = true;
        sealError = error;
        throw error;
      }
    }

    return sealedState;
  };

  const assertUnsealed = () => {
    if (sealFailed) {
      throw sealError;
    }

    if (sealedState) {
      throw new InvariantError("engine already sealed");
    }
  };

  const authenticate: Authenticate = (credential, tenantId, authOptions) => {
    const state = ensureSealed();

    if (!state.policyEcs) {
      throw new InvariantError(
        "credential authentication requires PolicyStorage; pass VerifiedTenantContext directly",
      );
    }

    return state.policyEcs.authenticate(credential, tenantId, authOptions);
  };

  return { ensureSealed, assertUnsealed, authenticate };
}

function buildWorkspaceResolver(
  ensureSealed: () => SealedState,
  authenticate: Authenticate,
) {
  const makeWorkspace = (context: VerifiedTenantContext): Workspace => {
    assertWorkspaceContext(context);
    return buildWorkspace(ensureSealed(), context);
  };

  function workspace(
    credential: string,
    tenantId: string,
    options?: AuthenticateOptions,
  ): Promise<Workspace>;
  function workspace(context: VerifiedTenantContext): Workspace;
  function workspace(
    credentialOrContext: string | VerifiedTenantContext,
    tenantId?: string,
    options?: AuthenticateOptions,
  ): Promise<Workspace> | Workspace {
    ensureSealed();

    if (typeof credentialOrContext === "string") {
      if (!tenantId) {
        throw new InvariantError("tenantId is required");
      }

      return authenticate(credentialOrContext, tenantId, options).then(
        makeWorkspace,
      );
    }

    return makeWorkspace(credentialOrContext);
  }

  return workspace;
}

/**
 * Create a SaaS ECS `Engine` owning process-wide frozen vocabulary,
 * composed vertical-slice guards, and batched `Session` mini-world persistence.
 */
export function createEcsEngine(options: {
  storage: StorageAdapter | PolicyStorage;
  modules?: readonly EcsSlice<unknown, unknown>[];
  guards?: readonly Guard[];
  vocabulary?: VocabularyCatalog;
  registry?: Registry;
  snapshots?: SnapshotConfig;
  extensionAccess?: Readonly<Record<string, readonly string[]>>;
}): EcsEngine {
  bindStorage(options.storage);
  const registry = options.registry ?? new Registry(options.vocabulary);
  const slices = [...(options.modules ?? [])];
  const snapshots = options.snapshots ?? defaultSnapshots;
  const { ensureSealed, assertUnsealed, authenticate } = createSealController(
    options,
    registry,
    slices,
    snapshots,
  );
  const workspace = buildWorkspaceResolver(ensureSealed, authenticate);

  const engine: EcsEngine = Object.freeze({
    registry,
    use<TDefs, TApi>(slice: EcsSlice<TDefs, TApi>) {
      assertUnsealed();
      slices.push(slice as EcsSlice<unknown, unknown>);
      return engine;
    },
    seal() {
      ensureSealed();
      return engine;
    },
    slice<TApi = unknown>(name: string): TApi | undefined {
      return ensureSealed().apis[name] as TApi | undefined;
    },
    routes() {
      return ensureSealed().routes;
    },
    permissionCatalogue() {
      return ensureSealed().catalogue;
    },
    authenticate,
    definitions<TDefs = unknown>(name: string): TDefs {
      const state = ensureSealed();

      if (!(name in state.definitions)) {
        throw new InvariantError(`unknown slice: ${name}`);
      }

      return state.definitions[name] as TDefs;
    },
    workspace,
  });

  return engine;
}
