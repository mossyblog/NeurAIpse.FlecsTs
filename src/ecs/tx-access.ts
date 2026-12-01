import { InvariantError } from "./errors";
import { internalStorageOf, internals } from "./transaction-internals";
import type { EntityId } from "../contracts/context";
import type { Transaction } from "./transaction";

/**
 * The actor's grant for an existing resource, memoised in the attempt's state.
 * @param tx - Transaction asking, inside one of its tracked operations.
 * @param id - Resource entity.
 * @param permission - Permission the grant must carry.
 * @returns Whether the grant exists and the entity is readable.
 */
export async function resourceAccess(
  tx: Transaction,
  id: EntityId,
  permission: string,
): Promise<boolean> {
  const { state, reads } = tx[internals];
  const known = state.knownGrant(id, permission);

  if (known !== undefined) {
    return known;
  }

  // The grant is asked first, so a denied id (hidden or missing) is one read either way and
  // the existence read only follows a grant (ecs-core.md D7, timing).
  const sqlFiltered =
    internalStorageOf(tx).capabilities.sqlGrantFiltering === true;
  const allowed =
    (await reads.hasResourceAccess(id, permission)) &&
    (sqlFiltered || (await tx.txEntityExists(id)));
  state.setGrant(id, permission, allowed);
  return allowed;
}

/**
 * Whether the active policy scope grants a separate operation, memoised in the attempt's state.
 * @param tx - Transaction asking, inside one of its tracked operations.
 * @param permission - Permission the operation needs.
 * @param feature - Feature flag the operation needs.
 * @returns The storage adapter's verdict.
 */
export async function operationAccess(
  tx: Transaction,
  permission: string,
  feature: string,
): Promise<boolean> {
  const { state, reads } = tx[internals];
  const known = state.knownOperationAccess(permission, feature);

  if (known !== undefined) {
    return known;
  }

  const access = internalStorageOf(tx).capabilities.operationAccess;

  if (!access) {
    throw new InvariantError("operation access unavailable");
  }

  const allowed = await reads.hasOperationAccess(() =>
    access.hasOperationAccess(permission, feature),
  );
  state.setOperationAccess(permission, feature, allowed);
  return allowed;
}

/**
 * A protected projection's durable revision, only when its cache flag is enabled.
 * @param tx - Transaction asking, inside one of its tracked operations.
 * @param cacheFlag - Feature flag that enables the projection cache.
 * @param view - Stream view whose head is read.
 * @returns The head revision, or `undefined` when the cache is off.
 */
export async function projectionRevisionOf(
  tx: Transaction,
  cacheFlag: string,
  view?: string,
) {
  const { featureFlags, streamJournal } = internalStorageOf(tx).capabilities;

  if (!featureFlags || !streamJournal) {
    throw new InvariantError("projection revision unavailable");
  }

  return (await featureFlags.featureEnabled(cacheFlag))
    ? streamJournal.readStreamHead(view)
    : undefined;
}
