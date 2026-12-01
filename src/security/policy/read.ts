import { pair, Wildcard } from "../../index";
import type { Component, ReadSession, ReadSessionEntity } from "../../index";
import { securityRoleContainerPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { isMalformed } from "../shared/entities";

export { loadPermissionActions } from "../shared/authority";

export const malformed = Symbol("malformed");
export type EdgeValues<T> = ReadonlyMap<string, T | typeof malformed>;
/** The stored values of the edges that exist, by source entity and then target; a missing target has no value (the default). */
export type EdgeIndex<T> = ReadonlyMap<string, EdgeValues<T>>;

/** The values of `component` stored on one entity's edges to `targets`; a failed list read is repeated edge by edge. */
async function loadEntityEdges<T>(
  entity: ReadSessionEntity,
  component: Component<T>,
  targets: readonly string[],
): Promise<EdgeValues<T>> {
  const values = new Map<string, T | typeof malformed>();

  try {
    for (const { target, value } of await entity.pairs(component)) {
      if (targets.includes(target)) {
        values.set(target, value);
      }
    }

    return values;
  } catch (error) {
    if (!isMalformed(error)) {
      throw error;
    }
  }

  values.clear();

  for (const target of targets) {
    try {
      const value = await entity.fetch(component, target);

      if (value !== undefined) {
        values.set(target, value);
      }
    } catch (error) {
      if (!isMalformed(error)) {
        throw error;
      }

      values.set(target, malformed);
    }
  }

  return values;
}

/**
 * The pair values on the given edges. Only the listed edges are looked at, so a value stored without its edge confers
 * nothing.
 */
export async function loadEdgeValues<T>(
  read: ReadSession,
  component: Component<T>,
  edges: ReadonlyMap<string, readonly string[]>,
  sources: ReadonlyMap<string, ReadSessionEntity>,
): Promise<EdgeIndex<T>> {
  const index = new Map<string, EdgeValues<T>>();

  if (
    ![...edges.values()].some((targets) => targets.length) ||
    !(await read.query([pair(component, Wildcard)]).count())
  ) {
    return index;
  }

  for (const [source, targets] of edges) {
    const entity = sources.get(source);

    if (entity && targets.length) {
      index.set(source, await loadEntityEdges(entity, component, targets));
    }
  }

  return index;
}

/** The live roles among `roleIds` with the permission entities each grants. */
export async function loadRoleGrants(
  read: ReadSession,
  definitions: SecurityDefinitions,
  roleIds: ReadonlySet<string>,
) {
  const grantIds = new Map<string, readonly string[]>();
  const permissionIds = new Set<string>();

  if ((await read.lookup(securityRoleContainerPath))?.isArchived) {
    return {
      grantIds,
      permissionIds,
      roles: new Map<string, ReadSessionEntity>(),
    };
  }

  const loadedRoles = await read.loadMany([...roleIds], {
    include: [definitions.grants],
  });

  for (const roleId of roleIds) {
    const role = loadedRoles.get(roleId);

    if (!role || role.isArchived || !role.has(definitions.role)) {
      continue;
    }

    const granted = role.targets(definitions.grants);

    if (!granted.length) {
      continue;
    }

    grantIds.set(roleId, granted);

    for (const permissionId of granted) {
      permissionIds.add(permissionId);
    }
  }

  return { grantIds, permissionIds, roles: loadedRoles };
}
