import type {
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
} from "../../index";
import { securityPermissionContainerPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction } from "../permissions";
import { findSubject, sameActor } from "./entities";
import { declaredActions, holdsSuperuser, isSuperuser } from "./superuser";
import type { Authority } from "./types";

/** The action string of each live permission entity among `permissionIds`, excluding the bootstrap capability. */
export async function loadPermissionActions(
  read: ReadSession,
  definitions: SecurityDefinitions,
  permissionIds: ReadonlySet<string>,
): Promise<Map<string, string>> {
  const actions = new Map<string, string>();

  if (
    !permissionIds.size ||
    (await read.lookup(securityPermissionContainerPath))?.isArchived
  ) {
    return actions;
  }

  const loaded = await read.loadMany([...permissionIds], {
    include: [definitions.action],
  });

  for (const [permissionId, permission] of loaded) {
    if (permission.isArchived || !permission.has(definitions.permission)) {
      continue;
    }

    const action = permission.get(definitions.action);

    if (typeof action === "string" && action && action !== bootstrapAction) {
      actions.set(permissionId, action);
    }
  }

  return actions;
}

/** Resolve sorted action strings granted or delegated by an entity via PK lookups. */
export async function actionsOn(
  read: ReadSession,
  entity: ReadSessionEntity,
  definitions: SecurityDefinitions,
  relationship:
    | SecurityDefinitions["grants"]
    | SecurityDefinitions["delegates"],
): Promise<string[]> {
  const targetIds = entity.targets(relationship);

  if (!targetIds.length) {
    return [];
  }

  const actions = await loadPermissionActions(
    read,
    definitions,
    new Set(targetIds),
  );
  return [...new Set(actions.values())].sort();
}

/**
 * The authority of an actor now: a Superuser may hand out every declared action, anyone else the actions of its
 * `Delegates` ceiling (I2). `undefined` when the actor has no active Subject, which has no authority at all.
 */
export async function authorityOf(
  read: ReadSession,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  actor: string,
): Promise<Authority | undefined> {
  const subject = await findSubject(read, definitions, actor);

  if (!subject || subject.get(definitions.state) !== "active") {
    return undefined;
  }

  return (await holdsSuperuser(read, definitions, subject))
    ? { superuser: true, ceiling: declaredActions(catalogue) }
    : {
        superuser: false,
        ceiling: new Set(
          await actionsOn(read, subject, definitions, definitions.delegates),
        ),
      };
}

/**
 * Whether the authority may touch a role or hold whose actions are `actions` (I2). A Superuser may touch what it
 * can no longer hand out, such as a grant of an action nobody declares any more, so it can always take it away.
 */
export function withinCeiling(
  authority: Authority,
  actions: Iterable<string>,
): boolean {
  return (
    authority.superuser ||
    [...actions].every((action) => authority.ceiling.has(action))
  );
}

/** The per-entity `security.*` grant check, with the Superuser exempt from it (D-6). */
export async function hasSecurityAccess(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
  id: string,
  permission: string,
): Promise<boolean> {
  return (
    (await isSuperuser(read, definitions, actor)) ||
    (await read.hasResourceAccess(id, permission))
  );
}

/**
 * Whether the caller may administer the target Subject's access, judged before the command runs (and on every replay).
 */
export async function mayAdminister(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
  target: string,
  permission: string,
): Promise<boolean> {
  const caller = await findSubject(read, definitions, actor);

  if (
    !caller ||
    caller.get(definitions.state) !== "active" ||
    sameActor(actor, target)
  ) {
    return false;
  }

  if (await holdsSuperuser(read, definitions, caller)) {
    return true;
  }

  const subject = await findSubject(read, definitions, target);
  return !!subject && (await read.hasResourceAccess(subject.id, permission));
}
