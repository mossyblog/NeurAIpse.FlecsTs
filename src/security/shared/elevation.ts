import { resolveGrant } from "../../contracts/security-model";
import type { Grant } from "../../contracts/security-model";
import type { SecurityRules } from "../../contracts/security";
import type { ReadSession, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import {
  evaluateCohorts,
  evaluateSecurityCohort,
  loadCohorts,
} from "../policy/cohorts";
import { actionsOn, authorityOf, loadPermissionActions } from "./authority";
import { findSubject, isMalformed } from "./entities";
import { isSuperuser } from "./superuser";

/** How long an allow lets an action through and how long a deny holds it back, as the instant each lapses. */
export type Reach = Readonly<{ allow: number; deny: number }>;

/** `Infinity` is "never lapses"; `-Infinity` is "does not apply at all". */
export const none: Reach = { allow: -Infinity, deny: -Infinity };

function lapse(expiresAt: string | undefined, unreadable: number): number {
  if (expiresAt === undefined) {
    return Infinity;
  }

  const time = Date.parse(expiresAt);
  return Number.isNaN(time) ? unreadable : time;
}

/** What one effective grant lets through (an enabled allow) or holds back (an enabled deny). */
export function reachOf(grant: Grant): Reach {
  if (!grant.enabled) {
    return none;
  }

  return grant.effect === "allow"
    ? { allow: lapse(grant.expiresAt, Infinity), deny: -Infinity }
    : { allow: -Infinity, deny: lapse(grant.expiresAt, -Infinity) };
}

function merge(left: Reach | undefined, right: Reach): Reach {
  return left
    ? {
        allow: Math.max(left.allow, right.allow),
        deny: Math.max(left.deny, right.deny),
      }
    : right;
}

/** Whether replacing `before` by `after` could let through what was held back. */
export function widens(before: Reach, after: Reach): boolean {
  return after.allow > before.allow || after.deny < before.deny;
}

/** The stored `Grant` value of one edge of a role, or `undefined` for the default; `null` when it cannot be read. */
export async function storedGrant(
  role: ReadSessionEntity,
  definitions: SecurityDefinitions,
  target: string,
): Promise<Grant | undefined | null> {
  try {
    return await role.fetch(definitions.grant, target);
  } catch (error) {
    if (isMalformed(error)) {
      return null;
    }

    throw error;
  }
}

/**
 * What each action a role grants lets through or holds back, from its live `Grants` edges and their `Grant` values.
 */
async function reachOfRole(
  read: ReadSession,
  definitions: SecurityDefinitions,
  role: ReadSessionEntity,
): Promise<Map<string, Reach> | undefined> {
  const targets = role.targets(definitions.grants);
  const reaches = new Map<string, Reach>();

  if (!targets.length) {
    return reaches;
  }

  let stored: Map<string, Grant>;

  try {
    stored = new Map(
      (await role.pairs(definitions.grant)).map(
        ({ target, value }): [string, Grant] => [target, value],
      ),
    );
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }

  const actions = await loadPermissionActions(
    read,
    definitions,
    new Set(targets),
  );

  for (const target of targets) {
    const action = actions.get(target);

    if (action) {
      reaches.set(
        action,
        merge(reaches.get(action), reachOf(resolveGrant(stored.get(target)))),
      );
    }
  }

  return reaches;
}

/** The roles a Subject receives directly or through any cohort whose rules include it now. */
export async function rolesReceivedBy(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<ReadonlySet<string>> {
  const { included } = evaluateCohorts(
    subject.get(definitions.facts) ?? {},
    await loadCohorts(read, definitions),
    undefined,
  );
  return new Set([
    ...subject.targets(definitions.receives),
    ...included.flatMap((cohort) => cohort.roleIds),
  ]);
}

/** What a Subject holds: every action its live roles grant (allow or deny), its holds and its ceiling, and whether one role is a System role. */
export type Held = Readonly<{ actions: ReadonlySet<string>; system: boolean }>;

/** Everything a Subject could confer once it is active again, whatever its `State` is now. */
export async function heldBy(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<Held> {
  const actions = new Set<string>();
  let system = false;
  const roles = await read.loadMany([
    ...(await rolesReceivedBy(read, definitions, subject)),
  ]);

  for (const role of roles.values()) {
    if (role.isArchived || !role.has(definitions.role)) {
      continue;
    }

    system ||= role.has(definitions.system);

    for (const action of await actionsOn(
      read,
      role,
      definitions,
      definitions.grants,
    )) {
      actions.add(action);
    }
  }

  for (const relationship of [definitions.holds, definitions.delegates]) {
    for (const action of await actionsOn(
      read,
      subject,
      definitions,
      relationship,
    )) {
      actions.add(action);
    }
  }

  return { actions, system };
}

/** Whether the actor may bring a Subject back from suspension. */
export async function mayReactivate(
  read: ReadSession,
  definitions: SecurityDefinitions,
  catalogue: Parameters<typeof authorityOf>[2],
  actor: string,
  subject: ReadSessionEntity,
): Promise<boolean> {
  if (await isSuperuser(read, definitions, actor)) {
    return true;
  }

  const authority = await authorityOf(read, definitions, catalogue, actor);

  if (!authority) {
    return false;
  }

  const held = await heldBy(read, definitions, subject);
  return (
    !held.system && [...held.actions].every((a) => authority.ceiling.has(a))
  );
}

/** Whether an edit of a role would let through more than the role does now. */
export async function widensReceivedRole(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: ReadSessionEntity,
  role: ReadSessionEntity,
  requested: ReadonlyMap<string, Grant> | undefined,
): Promise<boolean> {
  if (
    !requested ||
    !(await rolesReceivedBy(read, definitions, actor)).has(role.id)
  ) {
    return false;
  }

  const before = await reachOfRole(read, definitions, role);

  if (!before) {
    return true;
  }

  for (const [action, grant] of requested) {
    const prior = before.get(action);

    if (!prior || widens(prior, reachOf(grant))) {
      return true;
    }
  }

  return [...before].some(
    ([action, prior]) => !requested.has(action) && widens(prior, none),
  );
}

function includes(
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
  cohort: ReadSessionEntity,
  planned?: SecurityRules,
): boolean {
  return evaluateSecurityCohort(
    subject.get(definitions.facts) ?? {},
    planned ?? cohort.get(definitions.policy) ?? [],
  ).included;
}

/** Whether the actor falls under a cohort: its rules include the actor now, or would under the planned rules. */
export async function cohortCoversActor(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
  cohort: ReadSessionEntity,
  planned?: SecurityRules,
): Promise<boolean> {
  const subject = await findSubject(read, definitions, actor);

  return (
    !!subject &&
    (includes(definitions, subject, cohort) ||
      (planned !== undefined &&
        includes(definitions, subject, cohort, planned)))
  );
}
