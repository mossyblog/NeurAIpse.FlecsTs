import type { PoolClient } from "pg";
import { InvariantError } from "../ecs/errors";
import type { MembershipAdmin, StorageTransaction } from "../ecs/storage";
import { membershipAdmin } from "./membership-admin";
import type { PostgresSchemaConfig } from "./schema";
import { scopedStorage } from "./storage";
import type { OperationAccess, PostgresExtensionFactory } from "./storage";

/**
 * A command's execute scope: the ordinary scoped storage plus the platform-only `membershipAdmin`
 * capability (spec §5.5). Only a command the engine marks `provisionsMembership` (one issued by the slice that
 * declares it, the security slice) gets it: every other slice's command execute scope, the plain transaction,
 * feature reads, the input check and the managed-policy resolver all build their scope with `scopedStorage` alone. The capability
 * expires with the scope, like every other member, so a leaked reference cannot provision later.
 * @param c - The command transaction's client; the tenant and actor are its session settings.
 * @param tenant - Tenant used to scope queries.
 * @param callback - Work to run with the provisioning scope.
 * @param operationAccess - Answers `hasOperationAccess` inside the command's scoped storage.
 * @param extensions - Optional host storage extension factories bound to this transaction scope.
 * @param db - Optional PostgreSQL schema and refusal SQLSTATE overrides.
 * @param extensionClient - Optional unwrapped traced client passed to host extension factories.
 * @returns A promise resolving to the callback result.
 */
export async function provisionedStorage<T>(
  c: PoolClient,
  tenant: string,
  callback: (tx: StorageTransaction) => Promise<T>,
  operationAccess?: OperationAccess,
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>,
  db?: PostgresSchemaConfig,
  extensionClient?: PoolClient,
): Promise<T> {
  let active = true;
  const admin = membershipAdmin(c, db);

  const live =
    <A extends unknown[], R>(call: (...args: A) => Promise<R>) =>
    async (...args: A): Promise<R> => {
      if (!active) {
        throw new InvariantError("transaction expired");
      }

      return call(...args);
    };

  const guarded: MembershipAdmin = Object.freeze({
    add: live(admin.add),
    remove: live(admin.remove),
    superuserActors: live(admin.superuserActors),
  });

  try {
    return await scopedStorage(
      c,
      tenant,
      (tx) =>
        callback(
          new Proxy(tx, {
            get(target, key, receiver) {
              return key === "capabilities"
                ? { ...target.capabilities, membershipAdmin: guarded }
                : (Reflect.get(target, key, receiver) as unknown);
            },
          }),
        ),
      operationAccess,
      extensions,
      extensionClient,
    );
  } finally {
    active = false;
  }
}
