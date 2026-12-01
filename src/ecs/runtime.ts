import { AsyncLocalStorage } from "node:async_hooks";
import type { z } from "zod";
import type { VerifiedTenantContext } from "../contracts/context";
import { actorIdSchema, tenantIdSchema } from "../contracts/context";
import { InvariantError } from "./errors";
import { frameworkComponent } from "./framework-registration";
import type { Guard } from "./mutation";
import { createQuery, Query } from "./query";
import type { QueryId } from "./query";
import type { ReadTransaction } from "./read-transaction";
import type { EcsModule, Registry } from "./registry";
import {
  bindManagedPolicy,
  createRuntimeScopes,
  runPolicyCommand,
} from "./runtime-scopes";
import type { ScopedRunner } from "./runtime-scopes";
import { authorizedReadQuery, readStreamPage } from "./runtime-stream";
import type { StreamReadOptions } from "./runtime-stream";
import type { Pipeline, PipelineOptions } from "./schedule";
import type {
  AuthenticateOptions,
  CommandResult,
  PolicyStorage,
  StorageAdapter,
  StorageCommandOptions,
  StorageTransaction,
  TransactionIsolation,
} from "./storage";
import { assertStorageAdapter } from "./storage-contract";
import type { StreamPage } from "./stream";
import { span } from "./telemetry";
import type {
  CommandTransaction,
  SnapshotConfig,
  Transaction,
} from "./transaction";
import { commandCapability, unwrapHandle } from "./transaction-capability";

export { Entity, Transaction } from "./transaction";
export type { Guard, Mutation } from "./mutation";
export { bindManagedPolicy };

function buildRunPipeline(
  schedule: ReturnType<typeof createRuntimeScopes>["schedule"],
  active: () => Transaction,
) {
  function runPipeline(
    pipeline: Pipeline,
    options?: PipelineOptions,
  ): Promise<void>;
  function runPipeline(
    pipeline: Pipeline,
    tx: CommandTransaction,
    options?: PipelineOptions,
  ): Promise<void>;
  function runPipeline(
    pipeline: Pipeline,
    txOrOptions?: CommandTransaction | PipelineOptions,
    options?: PipelineOptions,
  ): Promise<void> {
    return txOrOptions && unwrapHandle(txOrOptions)
      ? schedule.runPipeline(
          pipeline,
          txOrOptions as CommandTransaction,
          options,
        )
      : schedule.runPipeline(
          pipeline,
          active(),
          txOrOptions as PipelineOptions | undefined,
        );
  }

  return runPipeline;
}

function activeTransactionOf(current: AsyncLocalStorage<Transaction>) {
  return (): Transaction => {
    const tx = current.getStore();

    if (!tx) {
      throw new InvariantError("no active ECS transaction");
    }

    tx.check();
    return tx;
  };
}

function runBasicTransaction<T>(
  params: {
    registry: Registry;
    storage: StorageAdapter;
    current: AsyncLocalStorage<Transaction>;
    scoped: ScopedRunner;
    snapshots: SnapshotConfig;
  },
  context: VerifiedTenantContext,
  callback: (tx: CommandTransaction) => Promise<T>,
  txOptions?: Readonly<{ isolation?: TransactionIsolation; command?: string }>,
): Promise<T> {
  actorIdSchema.parse(context.actorId);
  tenantIdSchema.parse(context.tenantId);
  params.registry.freeze();
  const readOnly = txOptions?.isolation === "read_only";
  const run = (raw: StorageTransaction) =>
    params.scoped(
      context,
      raw,
      (tx) => params.current.run(tx, () => callback(commandCapability(tx))),
      undefined,
      { command: txOptions?.command, snapshots: params.snapshots, readOnly },
    );
  return txOptions?.isolation
    ? params.storage.transaction(context, run, {
        isolation: txOptions.isolation,
      })
    : params.storage.transaction(context, run);
}

/** Compose guarded transactions and seal unscoped registration on first use. */
export function createEcs(options: {
  registry: Registry;
  storage: StorageAdapter;
  guards: readonly Guard[];
  modules?: readonly EcsModule<unknown>[];
  snapshots?: SnapshotConfig;
}) {
  assertStorageAdapter(options.storage, false);

  for (const module of options.modules ?? []) {
    options.registry.import(module);
  }

  const { registry, storage } = options;
  const snapshots = options.snapshots ?? { mode: "off" };
  const current = new AsyncLocalStorage<Transaction>();
  const scheduling = createRuntimeScopes(registry, [...options.guards], () =>
    current.getStore(),
  );
  const { schedule, scoped } = scheduling;
  const active = activeTransactionOf(current);
  const txParams = { registry, storage, current, scoped, snapshots };
  const system = ((...args: Parameters<typeof schedule.system>) => {
    registry.assertOpen();
    return (schedule.system as (...a: unknown[]) => unknown)(...args);
  }) as typeof schedule.system;

  return Object.freeze({
    ...schedule,
    system,
    pipeline: ((name) => {
      registry.assertOpen();
      return schedule.pipeline(name);
    }) as typeof schedule.pipeline,
    observer: ((...args) => {
      registry.assertOpen();
      return scheduling.observer(...args);
    }) as typeof scheduling.observer,
    component: <T>(name: string, schema: z.ZodType<T>) =>
      registry[frameworkComponent](name, schema),
    entity: (...args: Parameters<Transaction["entity"]>) =>
      active().entity(...args),
    lookup: (...args: Parameters<Transaction["lookup"]>) =>
      active().lookup(...args),
    getScope: () => active().getScope(),
    getPath: (...args: Parameters<Transaction["getPath"]>) =>
      active().getPath(...args),
    setScope: (...args: Parameters<Transaction["setScope"]>) =>
      active().setScope(...args),
    pair: (...args: Parameters<Transaction["pair"]>) => active().pair(...args),
    progress: () => schedule.progress(active()),
    runPipeline: buildRunPipeline(schedule, active),
    import: <T>(module: EcsModule<T>): T => registry.import(module),
    query: (terms?: readonly QueryId[]) =>
      createQuery(registry, terms, () => current.getStore()),
    readOnlyQuery: (terms?: readonly QueryId[]) =>
      createQuery(registry, terms, () => current.getStore()?.readOnlyView()),
    transaction: <T>(
      context: VerifiedTenantContext,
      callback: (tx: CommandTransaction) => Promise<T>,
      txOptions?: Readonly<{
        isolation?: TransactionIsolation;
        command?: string;
      }>,
    ): Promise<T> =>
      runBasicTransaction(txParams, context, callback, txOptions),
  });
}

type PolicyMethodDeps = Readonly<{
  registry: Registry;
  storage: PolicyStorage;
  snapshots: SnapshotConfig;
  scoped: ScopedRunner;
  scopedRead: ReturnType<typeof createRuntimeScopes>["scopedRead"];
  isOpen: () => boolean;
  seal: () => void;
}>;

function buildPolicyQueryMethods(deps: PolicyMethodDeps) {
  const { registry, storage, scopedRead, isOpen, seal } = deps;
  return {
    query: (terms?: readonly QueryId[]) => createQuery(registry, terms),
    assertQuery: (query: Query) => {
      if (!Query.belongsTo(query, registry)) {
        throw new InvariantError("foreign query registry");
      }
    },
    readQuery: (readOptions: {
      permission: string;
      feature: string;
      terms?: readonly QueryId[];
    }) => {
      if (!isOpen()) {
        throw new InvariantError("read query registration closed");
      }

      return authorizedReadQuery(
        registry,
        storage,
        scopedRead,
        seal,
        readOptions,
      );
    },
  };
}

function runMemberRead<T>(
  storage: PolicyStorage,
  scopedRead: PolicyMethodDeps["scopedRead"],
  seal: () => void,
  context: VerifiedTenantContext,
  work: (
    tx: ReadTransaction,
    featureEnabled: (name: string) => Promise<boolean>,
  ) => Promise<T>,
): Promise<T> {
  seal();
  return span("read", "member self-read", () =>
    storage.transaction(
      context,
      (tx) => {
        const flags = tx.capabilities.featureFlags;
        const checkFeature = flags
          ? (name: string) => flags.featureEnabled(name)
          : async () => false;
        return scopedRead(context, tx, (readTx) => work(readTx, checkFeature));
      },
      { isolation: "read_only" },
    ),
  );
}

function buildPolicyMethods(deps: PolicyMethodDeps) {
  const { storage, snapshots, scoped, scopedRead, seal } = deps;

  return {
    ...buildPolicyQueryMethods(deps),
    authenticate: (
      credential: string,
      tenant: string,
      authOptions?: AuthenticateOptions,
    ): Promise<VerifiedTenantContext> => {
      seal();
      return storage.authenticate(credential, tenant, authOptions);
    },
    read: <T>(
      context: VerifiedTenantContext,
      permission: string,
      feature: string,
      work: (tx: ReadTransaction) => Promise<T>,
    ) => {
      seal();
      return span("read", "feature read", () =>
        storage.featureRead(context, permission, feature, (tx) =>
          scopedRead(context, tx, work),
        ),
      );
    },
    memberRead: <T>(
      context: VerifiedTenantContext,
      work: (
        tx: ReadTransaction,
        featureEnabled: (name: string) => Promise<boolean>,
      ) => Promise<T>,
    ): Promise<T> => runMemberRead(storage, scopedRead, seal, context, work),
    stream: <T>(
      context: VerifiedTenantContext,
      streamOptions: StreamReadOptions<T>,
    ): Promise<StreamPage<T>> => {
      seal();
      return readStreamPage(storage, scopedRead, context, streamOptions);
    },
    command: <R extends string | CommandResult<unknown>>(
      context: VerifiedTenantContext,
      commandOptions: StorageCommandOptions<ReadTransaction>,
      execute: (tx: CommandTransaction) => Promise<R>,
    ): Promise<R> =>
      runPolicyCommand({
        storage,
        scoped,
        scopedRead,
        snapshots,
        sealReadRegistrations: seal,
        context,
        commandOptions,
        execute,
      }),
  };
}

/** Compose policy and receipts with public ECS transactions, never storage callbacks. */
export function createPolicyEcs(options: {
  registry: Registry;
  storage: PolicyStorage;
  guards: readonly Guard[];
  snapshots?: SnapshotConfig;
}) {
  const { storage, registry } = options;
  assertStorageAdapter(storage, true);
  const snapshots: SnapshotConfig = options.snapshots ?? {
    mode: "diff-and-checkpoint",
    checkpointEvery: 10,
  };
  registry.lockPolicyVocabulary();
  registry.freeze();
  const { schedule, observer, scoped, scopedRead } = createRuntimeScopes(
    registry,
    [...options.guards],
  );
  let registrationsOpen = true;

  return Object.freeze({
    ...schedule,
    observer,
    ...buildPolicyMethods({
      registry,
      storage,
      snapshots,
      scoped,
      scopedRead,
      isOpen: () => registrationsOpen,
      seal: () => {
        registrationsOpen = false;
      },
    }),
  });
}
