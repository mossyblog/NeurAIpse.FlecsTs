import { AccessError } from "../../index";
import type { Session, SessionEntity } from "../../index";
import { securitySubjectPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { isSuperuserRole } from "../shared/entities";
import { accessRelationships } from "../shared/types";

/**
 * Whether an archived Subject still holds anything that confers or limits authority. Offboarding removes
 * all of it, so a trace means rows were edited out of band: staging refuses rather than resurrecting old access.
 */
function holdsResidue(
  subject: SessionEntity,
  definitions: SecurityDefinitions,
): boolean {
  return (
    subject.has(definitions.facts) ||
    subject.has(definitions.subjectSchedule) ||
    accessRelationships(definitions).some(
      (relationship) => subject.targets(relationship).length > 0,
    )
  );
}

/**
 * The Subject entity a create writes: a new one at `Security::Subject::<actor>`, or the archived one an offboarding left
 * there, restored. A live Subject at the path is `subject_exists`; the path held by something that is not a Subject is
 * `not_found`, as in `ensurePermission`. A restored Subject must hold no residue: the offboarding already removed its
 * roles, holds, ceiling and facts, so nothing of its earlier authority comes back (D-41).
 */
export async function stageSubject(
  session: Session,
  definitions: SecurityDefinitions,
  actor: string,
): Promise<{ subject: SessionEntity; version: number }> {
  const path = securitySubjectPath(actor);
  const found = await session.lookup(path);

  if (found) {
    if (!found.has(definitions.subject)) {
      throw new AccessError("not_found");
    }

    if (!found.isArchived) {
      throw new AccessError("subject_exists", "conflict");
    }

    if (holdsResidue(found, definitions)) {
      throw new AccessError(
        "subject_exists",
        "conflict",
        "the archived Subject of this actor still holds roles, direct grants, a ceiling or facts; remove them with admin SQL or use another actor",
      );
    }

    found.restore();
    return {
      subject: found,
      version: (found.get(definitions.version) ?? 0) + 1,
    };
  }

  // `create` finds an entity a command that committed meanwhile made: it is then a live Subject.
  const subject = await session.create({ path });

  if (subject.has(definitions.subject)) {
    throw new AccessError("subject_exists", "conflict");
  }

  if (subject.isArchived) {
    throw new AccessError("not_found");
  }

  subject.add(definitions.subject);
  return { subject, version: 0 };
}

/** Validate the roles a Subject creation names: live roles, with a System role allowed only for the Superuser role. */
export async function loadCreateRoles(
  session: Session,
  definitions: SecurityDefinitions,
  roleIds: readonly string[],
): Promise<SessionEntity[]> {
  const roles: SessionEntity[] = [];

  for (const roleId of roleIds) {
    const role = await session.tryLoad(roleId);

    if (!role?.has(definitions.role) || role.isArchived) {
      throw new AccessError("not_found");
    }

    if (
      role.has(definitions.system) &&
      !(await isSuperuserRole(session, role))
    ) {
      throw new AccessError("forbidden");
    }

    roles.push(role);
  }

  return roles;
}

/** Take every access edge and pair value off a Subject, and its facts, so an archived Subject keeps no authority to come back. */
export function clearAccess(
  subject: SessionEntity,
  definitions: SecurityDefinitions,
): void {
  for (const role of [...subject.targets(definitions.receives)]) {
    subject.remove(definitions.receives, role);
    subject.remove(definitions.assignment, role);
  }

  for (const permission of [...subject.targets(definitions.holds)]) {
    subject.remove(definitions.holds, permission);
    subject.remove(definitions.grant, permission);
  }

  for (const permission of [...subject.targets(definitions.delegates)]) {
    subject.remove(definitions.delegates, permission);
  }

  subject.remove(definitions.facts);
  subject.remove(definitions.subjectSchedule);
}
