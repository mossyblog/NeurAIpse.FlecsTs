/**
 * The one internal door into a `Transaction` for package code that must work on its state or
 * storage directly (today `Session` and its flush, which read and write the attempt's state
 * store). Nothing here is exported from `packages/server/src/index.ts`, and nothing is
 * reachable from a capability handed to user code.
 */
import type { CommandEffectsCollector } from "./command-effects";
import type { StorageReadGateway } from "./read-gateway";
import type { StorageTransaction } from "./storage";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";

/** Slot every `Transaction` carries; read it only through the accessors below. */
export const internals = Symbol("transaction.internals");

/** What a `Transaction` was built over. */
export type TransactionInternals = Readonly<{
  /** This attempt's state; guard readers share their parent's. */
  state: TxStateStore;
  /** The transaction-scoped storage, for writes and locks. */
  storage: StorageTransaction;
  /** Every storage read of the attempt; guard readers share their parent's. */
  reads: StorageReadGateway;
  /** What guards required of the command and the writes that settled it. */
  effects: CommandEffectsCollector;
}>;

/**
 * Read the attempt's state store while its transaction remains usable.
 * @param tx - Transaction whose state is requested.
 * @returns The store the transaction reads and writes.
 */
export function internalStateOf(tx: Transaction): TxStateStore {
  tx.check();
  return tx[internals].state;
}

/**
 * Read the transaction-scoped storage while its transaction remains usable. Reads go through
 * `internalReadsOf`, never through this.
 * @param tx - Transaction whose storage is requested.
 * @returns The storage the transaction was built over.
 */
export function internalStorageOf(tx: Transaction): StorageTransaction {
  tx.check();
  return tx[internals].storage;
}

/**
 * Read the gateway every storage read of the attempt goes through while its transaction remains
 * usable.
 * @param tx - Transaction whose gateway is requested.
 * @returns The gateway the transaction and its guard readers read through.
 */
export function internalReadsOf(tx: Transaction): StorageReadGateway {
  tx.check();
  return tx[internals].reads;
}

/**
 * Read the collector of what guards required of the command while its transaction remains
 * usable.
 * @param tx - Transaction whose effects are requested.
 * @returns The collector `finish` checks.
 */
export function internalEffectsOf(tx: Transaction): CommandEffectsCollector {
  tx.check();
  return tx[internals].effects;
}
