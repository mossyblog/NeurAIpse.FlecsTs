import type { EntityId } from "../contracts/context";
import type { StorageTransaction } from "../ecs/storage";
import { streamJournal } from "./stream";
import { actorSettingSql, lockEntityRows, tenantQuery } from "./tenant-query";
import type { TenantScope } from "./tenant-query";

/** Whether the active policy scope grants a separate operation (permission, feature). */
export type OperationAccess = (
  permission: string,
  feature: string,
) => Promise<boolean>;

/** Transaction client and tenant passed to host Postgres storage extension factories. */
export type PostgresTransactionScope = TenantScope;

/** Factory creating a transaction-scoped storage extension for one Postgres transaction. */
export type PostgresExtensionFactory = (
  scope: PostgresTransactionScope,
) => unknown;

async function enqueueEvent(
  scope: TenantScope,
  event: Readonly<{ id: EntityId; name: string; payload: unknown }>,
) {
  const q = tenantQuery(scope);
  await q(
    "INSERT INTO jarvis.durable_events (tenant_id,event_id,event_type,payload) VALUES ($1,$2,$3,$4::jsonb)",
    [event.id, event.name, JSON.stringify(event.payload)],
  );
}

/**
 * What the storage declares it can do: SQL grant filtering, the stream journal, durable events,
 * feature flags and, when the caller supplies one, operation access or host storage extensions.
 * @param scope - Transaction client and tenant.
 * @param operationAccess - Answers `hasOperationAccess` inside the command's scoped storage.
 * @param extensions - Optional host-registered extension factories bound to this transaction scope.
 * @returns The capability declaration.
 */
export function capabilitiesOf(
  scope: TenantScope,
  operationAccess?: OperationAccess,
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>,
): StorageTransaction["capabilities"] {
  const q = tenantQuery(scope);
  const builtExtensions =
    extensions && Object.keys(extensions).length
      ? Object.freeze(
          Object.fromEntries(
            Object.entries(extensions).map(([name, build]) => [
              name,
              build(scope),
            ]),
          ),
        )
      : undefined;
  return {
    sqlGrantFiltering: true,
    streamJournal: streamJournal(scope.client, scope.tenant),
    durableEvents: { enqueue: (event) => enqueueEvent(scope, event) },
    featureFlags: {
      async featureEnabled(name) {
        const { rows } = await q(
          "SELECT enabled FROM jarvis.features WHERE tenant_id=$1 AND name=$2",
          [name],
        );
        return rows[0]?.enabled === true;
      },
    },
    ...(builtExtensions ? { extensions: builtExtensions } : {}),
    ...(operationAccess
      ? { operationAccess: { hasOperationAccess: operationAccess } }
      : {}),
  };
}

/**
 * Lock and access storage methods: row locks for concurrent writers and the resource-grant read.
 * @param scope - Transaction client and tenant.
 * @returns The lock and grant methods.
 */
export function lockStorage(
  scope: TenantScope,
): Pick<StorageTransaction, "lockEntities" | "hasResourceAccess"> {
  const q = tenantQuery(scope);
  return {
    async lockEntities(ids) {
      const unique = [...new Set(ids)];

      if (!unique.length) {
        return true;
      }

      return (await lockEntityRows(scope, unique)) === unique.length;
    },
    async hasResourceAccess(id, permission) {
      return !!(
        await q(
          `SELECT 1 FROM jarvis.resource_grants WHERE tenant_id=$1 AND resource_id=$2 AND permission=$3 AND actor_id=${actorSettingSql}`,
          [id, permission],
        )
      ).rowCount;
    },
  };
}
