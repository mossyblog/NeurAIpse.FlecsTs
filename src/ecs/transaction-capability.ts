import type { Transaction, CommandTransaction } from "./transaction";
import type { ReadTransaction, GuardTransaction } from "./read-transaction";
import { InvariantError } from "./errors";
import { internals } from "./transaction-internals";

const rawByHandle = new WeakMap<object, Transaction>();
const commandNames = [
  "entity",
  "getScope",
  "getPath",
  "setScope",
  "lookup",
  "entityExists",
  "hasResourceAccess",
  "enqueue",
  "publishView",
  "requirePublication",
  "requireVisibilityInvalidation",
  "invalidateVisibility",
  "projectionRevision",
  "hasOperationAccess",
  "entityById",
  "history",
  "query",
  "lockEntities",
  "pair",
  "queryPairs",
  "matchTargets",
] as const satisfies readonly (keyof CommandTransaction)[];
const readNames = [
  "entityExists",
  "hasResourceAccess",
  "hasOperationAccess",
  "projectionRevision",
  "lookup",
  "entityById",
  "history",
  "query",
  "pair",
  "queryPairs",
  "matchTargets",
] as const satisfies readonly (keyof ReadTransaction)[];

function make(tx: Transaction, names: readonly string[]): object {
  const result: Record<string, unknown> = Object.create(null);

  for (const name of names) {
    const method = Reflect.get(tx, name);

    if (typeof method !== "function") {
      throw new InvariantError("invalid transaction capability");
    }

    Object.defineProperty(result, name, {
      value: method.bind(tx),
      enumerable: true,
    });
  }

  Object.freeze(result);
  rawByHandle.set(result, tx);
  return result;
}

export function commandCapability(tx: Transaction): CommandTransaction {
  return make(tx, commandNames) as CommandTransaction;
}

export function readCapability(tx: Transaction): ReadTransaction {
  return make(tx, readNames) as ReadTransaction;
}

export function guardCapability(tx: Transaction): GuardTransaction {
  return make(tx, [
    ...readNames,
    "requirePublication",
    "requireVisibilityInvalidation",
  ]) as GuardTransaction;
}

/**
 * Whether a value is a raw `Transaction`, recognised by the slot every one carries. Not an
 * `instanceof` check: that would make every module that unwraps a handle import the class, and
 * the class imports the query module.
 */
function isTransaction(value: unknown): value is Transaction {
  return typeof value === "object" && value !== null && internals in value;
}

/**
 * The raw transaction behind a capability.
 * @param value - A capability made from a transaction.
 * @returns The raw transaction, or `undefined` for anything else (a raw transaction included).
 */
export function unwrapCapability(value: object): Transaction | undefined {
  return rawByHandle.get(value);
}

/**
 * The raw transaction behind a handle: the transaction itself, or what a capability wraps.
 * @param value - A transaction or a capability made from one.
 * @returns The raw transaction, or `undefined` for anything else.
 */
export function unwrapHandle(value: object): Transaction | undefined {
  return isTransaction(value) ? value : rawByHandle.get(value);
}
