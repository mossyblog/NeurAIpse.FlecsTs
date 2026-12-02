import type { PoolClient } from "pg";
import { InvariantError } from "../ecs/errors";
import type { StorageQueryOptions } from "../ecs/query-storage";
import type { StorageTransaction } from "../ecs/storage";
import { aggregateQueryStorage, queryStorage } from "./query";
import { flushBatch } from "./flush-batch";
import {
  componentStorage,
  pairStorage,
  tagStorage,
} from "./storage-components";
import { edgeStorage } from "./storage-edges";
import { entityShapeStorage, entityStorage } from "./storage-entities";
import { historyStorage } from "./storage-history";
import { hierarchyStorage } from "./storage-hierarchy";
import { capabilitiesOf, lockStorage } from "./storage-locks";
import type {
  OperationAccess,
  PostgresExtensionFactory,
} from "./storage-locks";

export { maxChildOfDepth } from "./storage-hierarchy";
export type {
  OperationAccess,
  PostgresExtensionFactory,
  PostgresTransactionScope,
} from "./storage-locks";

/**
 * Bind storage queries to the transaction and its tenant. Each concern lives in its own
 * `storage-*` module; this composes them into the one object the engine sees.
 * @param c - Transaction client.
 * @param tenant - Tenant used to scope queries.
 * @param operationAccess - Answers `hasOperationAccess` inside the command's scoped storage.
 * @param extensions - Optional host storage extension factories bound to this transaction scope.
 * @returns Storage operations bound to the client and tenant.
 */
function storage(
  c: PoolClient,
  tenant: string,
  operationAccess?: OperationAccess,
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>,
  extensionClient?: PoolClient,
): StorageTransaction {
  const scope = { client: c, tenant };
  const hierarchy = hierarchyStorage(scope);
  return {
    capabilities: capabilitiesOf(
      scope,
      operationAccess,
      extensions,
      extensionClient,
    ),
    ...lockStorage(scope),
    ...entityStorage(scope),
    ...entityShapeStorage(scope),
    ...componentStorage(scope),
    ...tagStorage(scope),
    ...pairStorage(scope),
    ...edgeStorage(scope, hierarchy),
    ...historyStorage(scope),
    childIds: hierarchy.childIds,
    query(terms, grouped, subject, options?: StorageQueryOptions) {
      return queryStorage(c, tenant, terms, grouped, subject, options);
    },
    aggregateQuery(terms, spec, subject, options?: StorageQueryOptions) {
      return aggregateQueryStorage(c, tenant, terms, spec, subject, options);
    },
    flushBatch(batch) {
      return flushBatch(
        {
          client: c,
          tenant,
          reparent: hierarchy.reparent,
          detach: hierarchy.detach,
        },
        batch,
      );
    },
  };
}

/**
 * Wrap every function reachable from the declared capabilities so an escaped reference expires
 * with its scope, exactly like the core methods.
 * @param capabilities - The capabilities the storage declares.
 * @param isActive - Whether the owning scope is still open.
 * @returns A copy whose functions reject after the scope ends.
 */
function guardCapabilities(
  capabilities: StorageTransaction["capabilities"],
  isActive: () => boolean,
): StorageTransaction["capabilities"] {
  const wrap = (value: unknown, receiver?: unknown): unknown => {
    if (typeof value === "function") {
      return async (...args: unknown[]) => {
        if (!isActive()) {
          throw new InvariantError("transaction expired");
        }

        return Reflect.apply(value, receiver, args) as unknown;
      };
    }

    if (typeof value === "object" && value !== null) {
      const proto = Object.getPrototypeOf(value) as unknown;

      if (proto === Object.prototype || proto === null) {
        return Object.fromEntries(
          Object.entries(value).map(([key, member]) => [
            key,
            wrap(member, value),
          ]),
        );
      }
    }

    return value;
  };

  return wrap(capabilities) as StorageTransaction["capabilities"];
}

/**
 * Invalidate storage methods as soon as their callback completes.
 * @param c - Transaction client.
 * @param tenant - Tenant used to scope queries.
 * @param callback - Work to run with scoped storage.
 * @returns A promise resolving to the callback result.
 */
export async function scopedStorage<T>(
  c: PoolClient,
  tenant: string,
  callback: (tx: StorageTransaction) => Promise<T>,
  operationAccess?: OperationAccess,
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>,
  extensionClient?: PoolClient,
): Promise<T> {
  let active = true;
  const original = storage(
    c,
    tenant,
    operationAccess,
    extensions,
    extensionClient,
  );
  const capabilities = guardCapabilities(original.capabilities, () => active);
  const methods = new Set(
    Reflect.ownKeys(original).filter(
      /** Identify methods requiring lifetime guards.
       * @param key - Property key to inspect.
       * @returns Whether the property is callable.
       */
      (key) => typeof Reflect.get(original, key) === "function",
    ),
  );
  const guarded = new Proxy(original, {
    /**
     * Wrap each storage method so escaped references expire with the scope.
     * @param target - Underlying storage object.
     * @param key - Storage method being accessed.
     * @param receiver - Proxy receiver used to resolve properties.
     * @returns A wrapper that rejects use after the scope ends.
     */
    get(target, key, receiver) {
      if (key === "capabilities") {
        return capabilities;
      }

      const method: unknown = Reflect.get(target, key, receiver);

      if (!methods.has(key) || typeof method !== "function") {
        return method;
      }

      /**
       * Reject expired storage calls and forward active calls.
       * @param args - Arguments for the underlying storage method.
       * @returns A promise resolving to the method result.
       */
      return async (...args: unknown[]) => {
        if (!active) {
          throw new InvariantError("transaction expired");
        }

        return Reflect.apply(method, target, args) as unknown;
      };
    },
  });

  try {
    return await callback(guarded);
  } finally {
    active = false;
  }
}
