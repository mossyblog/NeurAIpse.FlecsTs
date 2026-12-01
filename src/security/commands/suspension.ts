import type { VerifiedTenantContext } from "../../contracts/context";
import { securitySuspensionPlan } from "../../contracts/security";
import type { SecuritySuspensionPlan } from "../../contracts/security";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securitySuspend } from "../permissions";
import { loadCohorts } from "../policy/cohorts";
import { hasSecurityAccess } from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import { heldBy, mayReactivate, rolesReceivedBy } from "../shared/elevation";
import { advanceVersion, findSubject, sameActor } from "../shared/entities";
import {
  holdsSuperuser,
  isSuperuser,
  requireSurvivor,
} from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

/** Load cohorts and received roles to lock alongside a Subject when reactivating it. */
async function collectReactivationEntities(
  session: Session,
  definitions: SecurityDefinitions,
  subject: SessionEntity,
): Promise<SessionEntity[]> {
  const cohorts = await loadCohorts(session, definitions);
  const relatedIds = [
    ...new Set([
      ...cohorts.policies.keys(),
      ...(await rolesReceivedBy(session, definitions, subject)),
    ]),
  ];
  return [...(await session.loadMany(relatedIds)).values()];
}

/** Verify locked Subject liveness and reactivation ceiling under the lock. */
async function verifySuspensionWrite(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  options: Readonly<{
    actorId: string;
    subject: SessionEntity;
    caller: SessionEntity;
    change: SecuritySuspensionPlan;
  }>,
): Promise<boolean> {
  const { actorId, subject, caller, change } = options;

  if (caller.id === subject.id) {
    throw new AccessError("forbidden");
  }

  if (!subject.has(definitions.subject) || subject.isArchived) {
    throw new AccessError("not_found");
  }

  const held = await holdsSuperuser(session, definitions, subject);

  if (
    !change.suspended &&
    subject.get(definitions.state) !== "active" &&
    !(await mayReactivate(session, definitions, catalogue, actorId, subject))
  ) {
    throw new AccessError("forbidden");
  }

  return held;
}

/** Lock the target Subject, caller, related reactivation entities, and Root when needed, then apply suspension. */
async function writeSuspension(
  session: Session,
  ctx: SecurityContext,
  actorId: string,
  change: SecuritySuspensionPlan,
): Promise<string> {
  const { definitions, catalogue } = ctx;
  const subject = await findSubject(session, definitions, change.actor);

  if (!subject) {
    throw new AccessError("not_found");
  }

  if (sameActor(change.actor, actorId)) {
    throw new AccessError("forbidden");
  }

  const extra = change.suspended
    ? []
    : await collectReactivationEntities(session, definitions, subject);
  const rootNeeded =
    (await holdsSuperuser(session, definitions, subject)) ||
    (!change.suspended && (await heldBy(session, definitions, subject)).system);
  const { caller } = await openLockedWrite(session, definitions, catalogue, {
    actor: actorId,
    targets: [subject, ...extra],
    rootRequired: rootNeeded,
    permission: securitySuspend,
    accessEntity: subject,
  });
  const held = await verifySuspensionWrite(session, ctx, {
    actorId,
    subject,
    caller,
    change,
  });
  advanceVersion(subject, definitions, change.version);
  subject.set(definitions.state, change.suspended ? "suspended" : "active");

  // Checked under the Root lock and before the visibility bump, which would otherwise serialise by accident.
  if (held && change.suspended) {
    await requireSurvivor(session, definitions);
  }

  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Suspend or restore a Subject. The caller needs `security.suspend` on it (a Superuser needs no per-entity grant) and
 * never acts on itself (I1). A command that suspends a Superuser locks `Security::Root` with the Subject, reads the
 * caller's grant again under the lock and must leave a Superuser behind (I4); a tenant that has none behaves as before.
 * Bringing a Subject back hands out everything it holds, so it also needs the caller's ceiling to cover it and a
 * Superuser to bring back a Superuser (I2, I3, D-65): the caller's Subject is locked with the target's then, and the
 * caller's authority is read again under the lock. `lockSecurity` takes the Root with them whenever the tenant has
 * one, and refuses a missing Root when the target holds or receives the Superuser role.
 */
export async function trySuspendSubject(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecuritySuspensionPlan,
  key: string,
) {
  const { definitions } = ctx;
  const change = securitySuspensionPlan.parse(input);
  const may = (read: ReadSession, id: string) =>
    hasSecurityAccess(read, definitions, context.actorId, id, securitySuspend);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securitySuspend,
      command: "security.subjects.suspend",
      key,
      input: change,
      async checkInput(read) {
        if (sameActor(change.actor, context.actorId)) {
          return false;
        }

        const subject = await findSubject(read, definitions, change.actor);
        return subject
          ? may(read, subject.id)
          : isSuperuser(read, definitions, context.actorId);
      },
      checkResult: (read, id) => may(read, id),
    },
    (session) => writeSuspension(session, ctx, context.actorId, change),
  );
}
