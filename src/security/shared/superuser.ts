import { AccessError } from "../../index";
import type {
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
  Session,
  SessionEntity,
} from "../../index";
import {
  securityRoleContainerPath,
  securityRootContainerPath,
  securityRootPath,
  securitySubjectContainerPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction } from "../permissions";
import {
  canonicalSubjectActor,
  findSubject,
  isMalformed,
  isSuperuserGrant,
  subjectScheduleOf,
  subjectStateOf,
} from "./entities";

/** The path segments above every Subject and Role entity; an archived one retires everything below it (D-31). */
const containerPaths = [
  securityRootContainerPath,
  securitySubjectContainerPath,
  securityRoleContainerPath,
];

/** Subjects read per page while looking for a surviving Superuser; one page almost always settles it. */
const survivorPage = 100;

/**
 * The id of the Superuser role when the Subject holds it, otherwise `undefined` (spec 5.4, D-1). A Subject
 * holds it when it is a live, active Subject named for a canonical lowercase actor UUID at
 * `Security::Subject::<actor>` that `Receives` the live role `Security::Role::superuser` (tags `Role` and
 * `System`) through an assignment that `isSuperuserGrant` accepts, is within its schedule bounds, and the
 * `Security`, `Subject` and `Role` path segments are all live.
 */
export async function superuserRoleOf(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
  at?: string,
): Promise<string | undefined> {
  if (subject.isArchived || !subject.has(definitions.subject)) {
    return undefined;
  }

  const actor = canonicalSubjectActor(subject.name);

  if (!actor || !subject.targets(definitions.receives).length) {
    return undefined;
  }

  if (subjectStateOf(subject, definitions) !== "active") {
    return undefined;
  }

  const schedule = subjectScheduleOf(subject, definitions);
  const now = at ?? new Date().toISOString();

  if (
    schedule === "malformed" ||
    (schedule.startsAt !== undefined && schedule.startsAt > now) ||
    (schedule.offboardAt !== undefined && schedule.offboardAt <= now)
  ) {
    return undefined;
  }

  for (const path of containerPaths) {
    const container = await read.lookup(path);

    if (!container || container.isArchived) {
      return undefined;
    }
  }

  if ((await read.lookup(securitySubjectPath(actor)))?.id !== subject.id) {
    return undefined;
  }

  const role = await read.lookup(securitySuperuserRolePath);

  if (
    !role ||
    role.isArchived ||
    !role.has(definitions.role) ||
    !role.has(definitions.system) ||
    !subject.has(definitions.receives, role.id)
  ) {
    return undefined;
  }

  try {
    return isSuperuserGrant(
      await subject.fetch(definitions.assignment, role.id),
    )
      ? role.id
      : undefined;
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

/** Whether the Subject is a Superuser now (see `superuserRoleOf`). */
export async function holdsSuperuser(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<boolean> {
  return (await superuserRoleOf(read, definitions, subject)) !== undefined;
}

/** Whether the actor is a Superuser now: it has a live Subject that holds the role. */
export async function isSuperuser(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
): Promise<boolean> {
  const subject = await findSubject(read, definitions, actor);
  return !!subject && (await holdsSuperuser(read, definitions, subject));
}

/** Every action the registered slices declared, except the seed capability. */
export function declaredActions(catalogue: PermissionCatalogue): Set<string> {
  return new Set(
    catalogue.entries
      .map((entry) => entry.action)
      .filter((action) => action !== bootstrapAction),
  );
}

/**
 * Take the lock that serialises everything that can change who the Superusers are, together with the entities the
 * command writes, in one call (spec 5.8, I4).
 */
export async function lockSecurity(
  session: Session,
  definitions: SecurityDefinitions,
  targets: readonly SessionEntity[],
  rootRequired: boolean,
): Promise<boolean> {
  const found = await session.lookup(securityRootPath);
  const root = found?.has(definitions.root) ? found : undefined;

  if (!root && rootRequired) {
    throw new AccessError("forbidden");
  }

  if (!(await session.lockEntities(root ? [root, ...targets] : targets))) {
    throw new AccessError("not_found");
  }

  return root !== undefined;
}

/** Read the caller's authority again after the lock, refusing if no longer a Superuser. */
export async function requireSuperuser(
  session: Session,
  definitions: SecurityDefinitions,
  actor: string,
): Promise<SessionEntity> {
  const subject = await findSubject(session, definitions, actor);

  if (!subject || !(await holdsSuperuser(session, definitions, subject))) {
    throw new AccessError("forbidden");
  }

  return subject;
}

/** The Subjects that hold the Superuser role now (D-11), up to `limit`. */
export async function superusersOf(
  read: ReadSession,
  definitions: SecurityDefinitions,
  limit: number,
): Promise<string[]> {
  const found: string[] = [];

  if (limit <= 0) {
    return found;
  }

  const role = await read.lookup(securitySuperuserRolePath);

  if (
    !role ||
    role.isArchived ||
    !role.has(definitions.role) ||
    !role.has(definitions.system)
  ) {
    return found;
  }

  let cursor: string | undefined;

  do {
    const base = read
      .query([definitions.subject, read.pair(definitions.receives, role)])
      .limit(survivorPage);
    const page = await (cursor ? base.after(cursor) : base).page();

    for (const row of page.rows) {
      const candidate = await read.tryLoad(row.entity.id);

      if (candidate && (await holdsSuperuser(read, definitions, candidate))) {
        found.push(candidate.id);

        if (found.length >= limit) {
          return found;
        }
      }
    }

    cursor = page.hasMore ? page.nextCursor : undefined;
  } while (cursor);

  return found;
}

/** Whether the tenant has at least one Superuser (see `superusersOf`). */
export async function hasSuperuser(
  read: ReadSession,
  definitions: SecurityDefinitions,
): Promise<boolean> {
  return (await superusersOf(read, definitions, 1)).length > 0;
}

/** I4: a command that removed authority from a Superuser must leave one. */
export async function requireSurvivor(
  session: Session,
  definitions: SecurityDefinitions,
): Promise<void> {
  if (!(await hasSuperuser(session, definitions))) {
    throw new AccessError("last_superuser", "conflict");
  }
}
