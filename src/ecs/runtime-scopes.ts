import type { VerifiedTenantContext } from "../contracts/context";
import type { Guard } from "./mutation";
import { createObservers } from "./observer";
import type { ReadTransaction } from "./read-transaction";
import type { Registry } from "./registry";
import { createSchedule } from "./schedule";
import { TxStateStore } from "./state-store";
import type {
  CommandResult,
  PolicyStorage,
  StorageCommandOptions,
  StorageTransaction,
} from "./storage";
import { assertStorageContract } from "./storage-contract";
import { span } from "./telemetry";
import { Transaction } from "./transaction";
import type { CommandTransaction, SnapshotConfig } from "./transaction";
import { commandCapability, readCapability } from "./transaction-capability";

/** Execute a read-only ECS callback over an adapter storage transaction. */
export async function runScopedRead<T>(
  registry: Registry,
  context: VerifiedTenantContext,
  storage: StorageTransaction,
  work: (tx: ReadTransaction) => Promise<T>,
  state?: TxStateStore,
): Promise<T> {
  assertStorageContract(storage);
  const tx = new Transaction({
    storage,
    registry,
    context,
    guards: [],
    access: {},
    state,
  });

  try {
    const result = await work(readCapability(tx));
    await tx.finish();
    return result;
  } finally {
    tx.close();
  }
}

/** Bind a managed policy resolver to ECS handles on the adapter's transaction. */
export function bindManagedPolicy(options: {
  registry: Registry;
  guards?: readonly Guard[];
  resolve: (
    tx: ReadTransaction,
    context: VerifiedTenantContext,
    permission: string,
  ) => Promise<boolean>;
}) {
  return (
    context: VerifiedTenantContext,
    storage: StorageTransaction,
    permission: string,
  ) =>
    runScopedRead(options.registry, context, storage, (tx) =>
      options.resolve(tx, context, permission),
    );
}

/** Build the schedule, observer registry, and scoped transaction runners for one runtime. */
export function createRuntimeScopes(
  registry: Registry,
  guards: readonly Guard[],
  resolveTransaction?: () => Transaction | undefined,
) {
  const transactions = new WeakSet<Transaction>();
  const schedule = createSchedule(
    registry,
    (tx) => transactions.has(tx),
    resolveTransaction,
  );
  const observers = createObservers(registry);

  async function scoped<T>(
    context: VerifiedTenantContext,
    storage: StorageTransaction,
    work: (tx: Transaction) => Promise<T>,
    state?: TxStateStore,
    txOptions?: Readonly<{
      command?: string;
      snapshots?: SnapshotConfig;
      readOnly?: boolean;
    }>,
  ): Promise<T> {
    assertStorageContract(storage);
    const tx = new Transaction({
      storage,
      registry,
      context,
      guards: txOptions?.readOnly ? [] : guards,
      observers: txOptions?.readOnly ? undefined : observers.dispatch,
      ...(txOptions?.readOnly ? { access: {} } : {}),
      state,
      command: txOptions?.command,
      snapshots: txOptions?.snapshots,
    });
    transactions.add(tx);

    try {
      const result = await work(tx);
      await tx.finish();
      return result;
    } finally {
      tx.close();
    }
  }

  const scopedRead = <T>(
    context: VerifiedTenantContext,
    storage: StorageTransaction,
    work: (tx: ReadTransaction) => Promise<T>,
    state?: TxStateStore,
  ): Promise<T> => runScopedRead(registry, context, storage, work, state);

  return { schedule, observer: observers.observer, scoped, scopedRead };
}

export type ScopedRunner = ReturnType<typeof createRuntimeScopes>["scoped"];
export type ScopedRead = ReturnType<typeof createRuntimeScopes>["scopedRead"];

/** Execute one policy-guarded command sharing a single per-attempt `TxStateStore`. */
export async function runPolicyCommand<
  R extends string | CommandResult<unknown>,
>(params: {
  storage: PolicyStorage;
  scoped: ScopedRunner;
  scopedRead: ScopedRead;
  snapshots: SnapshotConfig;
  sealReadRegistrations: () => void;
  context: VerifiedTenantContext;
  commandOptions: StorageCommandOptions<ReadTransaction>;
  execute: (tx: CommandTransaction) => Promise<R>;
}): Promise<R> {
  const {
    storage,
    scoped,
    scopedRead,
    snapshots,
    sealReadRegistrations,
    context,
    commandOptions,
    execute,
  } = params;
  sealReadRegistrations();
  let attemptState: TxStateStore | undefined;

  try {
    return await span("command", "authorized command", () =>
      storage.command(
        context,
        {
          ...commandOptions,
          checkInput: (tx) => {
            attemptState?.reset();
            attemptState = undefined;
            return scopedRead(context, tx, commandOptions.checkInput);
          },
          checkResult: (tx, id, payload) =>
            scopedRead(
              context,
              tx,
              (ecs) =>
                commandOptions.checkResult(ecs, id, payload, {
                  destructed: new Set(attemptState?.destructedIds()),
                }),
              attemptState,
            ),
        },
        (tx) => {
          attemptState = new TxStateStore();
          return scoped(
            context,
            tx,
            (cmd) => execute(commandCapability(cmd)),
            attemptState,
            { command: commandOptions.command, snapshots },
          );
        },
      ),
    );
  } finally {
    attemptState?.reset();
    attemptState = undefined;
  }
}
