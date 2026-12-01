import { actorIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { securityFactsSchema } from "../../contracts/security";
import type { SecurityFacts } from "../../contracts/security";
import {
  instantSchema,
  labelSchema,
  subjectScheduleSchema,
} from "../../contracts/security-model";
import type { SubjectSchedule } from "../../contracts/security-model";
import {
  securityOffboardPlan,
  securitySubjectPlan,
} from "../../contracts/security-subjects";
import type {
  SecurityOffboardPlan,
  SecuritySubjectPlan,
} from "../../contracts/security-subjects";
import { AccessError, InvariantError } from "../../index";
import type { Session } from "../../index";
import { securitySubjectPath } from "../data";
import { securityUsersDelete, securityUsersSave } from "../permissions";
import { hasSecurityAccess } from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import {
  advanceVersion,
  findSubject,
  sameActor,
  subjectScheduleOf,
} from "../shared/entities";
import {
  holdsSuperuser,
  isSuperuser,
  requireSurvivor,
  superusersOf,
} from "../shared/superuser";
import type { SecurityContext } from "../shared/types";
import { clearAccess, loadCreateRoles, stageSubject } from "./subject-staging";

type MembershipAdmin = NonNullable<SecurityContext["membershipAdmin"]>;

type ScheduledOffboardPlan = SecurityOffboardPlan &
  Readonly<{
    offboardAt?: string;
    reason?: string;
  }>;

/** Extract optional schedule fields from a Subject creation plan. */
function buildSubjectSchedule(
  plan: SecuritySubjectPlan,
): SubjectSchedule | undefined {
  const raw: SubjectSchedule = {
    ...(plan.startsAt !== undefined ? { startsAt: plan.startsAt } : {}),
    ...(plan.offboardAt !== undefined ? { offboardAt: plan.offboardAt } : {}),
    ...(plan.offboardReason !== undefined
      ? { offboardReason: plan.offboardReason }
      : {}),
  };

  if (Object.keys(raw).length === 0) {
    return undefined;
  }

  return subjectScheduleSchema.parse(raw);
}

/** Extract optional directory fact fields from a Subject creation plan. */
function buildSubjectFacts(
  plan: SecuritySubjectPlan,
): SecurityFacts | undefined {
  const raw: SecurityFacts = {
    ...(plan.email !== undefined ? { email: plan.email } : {}),
    ...(plan.jobTitle !== undefined ? { jobTitle: plan.jobTitle } : {}),
    ...(plan.team !== undefined ? { team: plan.team } : {}),
    ...(plan.site !== undefined ? { site: plan.site } : {}),
  };

  if (Object.keys(raw).length === 0) {
    return undefined;
  }

  return securityFactsSchema.parse(raw);
}

/** Parse an offboard plan, allowing optional future scheduling fields while keeping the base schema strict. */
function parseOffboardPlan(
  input: ScheduledOffboardPlan,
): ScheduledOffboardPlan {
  const base = securityOffboardPlan.parse({ version: input.version });
  const offboardAt =
    input.offboardAt !== undefined
      ? instantSchema.parse(input.offboardAt)
      : undefined;
  const reason =
    input.reason !== undefined ? labelSchema.parse(input.reason) : undefined;
  return {
    ...base,
    ...(offboardAt !== undefined ? { offboardAt } : {}),
    ...(reason !== undefined ? { reason } : {}),
  };
}

/** Lock caller, target path, roles and Root, stage the Subject, attach roles, and provision membership. */
async function writeSubject(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  membershipAdmin: MembershipAdmin,
  actorId: string,
  plan: SecuritySubjectPlan,
): Promise<string> {
  const existing = await session.lookup(securitySubjectPath(plan.actor));
  const roles = await loadCreateRoles(session, definitions, plan.roleIds ?? []);
  await openLockedWrite(session, definitions, catalogue, {
    actor: actorId,
    targets: [...(existing ? [existing] : []), ...roles],
    rootRequired: true,
    superuserOnly: true,
  });
  const verifiedRoles = await loadCreateRoles(
    session,
    definitions,
    plan.roleIds ?? [],
  );
  const { subject, version } = await stageSubject(
    session,
    definitions,
    plan.actor,
  );
  const now = new Date().toISOString();
  const isInvited =
    plan.state === "invited" ||
    (plan.startsAt !== undefined && plan.startsAt > now);
  subject.set(
    definitions.state,
    isInvited ? "invited" : (plan.state ?? "active"),
  );
  subject.set(definitions.label, plan.name);
  subject.set(definitions.version, version);

  const schedule = buildSubjectSchedule(plan);

  if (schedule) {
    subject.set(definitions.subjectSchedule, schedule);
  } else {
    subject.remove(definitions.subjectSchedule);
  }

  const facts = buildSubjectFacts(plan);

  if (facts) {
    subject.set(definitions.facts, facts);
  }

  for (const role of verifiedRoles) {
    subject.add(definitions.receives, role);
  }

  await membershipAdmin(session).add(plan.actor);
  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Create a user: a Subject and its tenant membership, in one transaction (spec 5.5, I3, I10). Only a Superuser may, and
 * the database function checks it again. `add` never changes an existing membership, so an actor that already had
 * a legacy row keeps its permissions until the legacy tenant tool flips it (D-42).
 */
async function trySaveSubject(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecuritySubjectPlan,
  key: string,
) {
  const { definitions, membershipAdmin } = ctx;
  const plan = securitySubjectPlan.parse(input);

  if (!membershipAdmin) {
    throw new InvariantError("membership administration unavailable");
  }

  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersSave,
      command: "security.subject.save",
      key,
      input: plan,
      checkInput: (read) => isSuperuser(read, definitions, context.actorId),
      checkResult: (read, id) =>
        hasSecurityAccess(
          read,
          definitions,
          context.actorId,
          id,
          securityUsersSave,
        ),
    },
    (session) =>
      writeSubject(session, ctx, membershipAdmin, context.actorId, plan),
  );
}

/** Lock Subject and Root, clear all access edges/facts, archive, check survivor invariant, and delete membership. */
async function writeOffboardSubject(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  request: Readonly<{
    membershipAdmin: MembershipAdmin;
    actorId: string;
    target: string;
    plan: ScheduledOffboardPlan;
  }>,
): Promise<string> {
  const { membershipAdmin, actorId, target, plan } = request;
  const found = await findSubject(session, definitions, target);

  if (!found) {
    throw new AccessError("not_found");
  }

  const { caller } = await openLockedWrite(session, definitions, catalogue, {
    actor: actorId,
    targets: [found],
    rootRequired: true,
    superuserOnly: true,
  });

  if (caller.id === found.id || sameActor(target, actorId)) {
    throw new AccessError("forbidden");
  }

  const subject = await findSubject(session, definitions, target);

  if (!subject) {
    throw new AccessError("not_found");
  }

  advanceVersion(subject, definitions, plan.version);
  const held = await holdsSuperuser(session, definitions, subject);
  const now = new Date().toISOString();

  if (plan.offboardAt !== undefined && plan.offboardAt > now) {
    if (held) {
      const survivors = (await superusersOf(session, definitions, 2)).filter(
        (id) => id !== subject.id,
      );

      if (survivors.length === 0) {
        throw new AccessError("last_superuser", "conflict");
      }
    }

    const existingSchedule = subjectScheduleOf(subject, definitions);
    const base = existingSchedule === "malformed" ? {} : existingSchedule;
    const nextSchedule = subjectScheduleSchema.parse({
      ...base,
      offboardAt: plan.offboardAt,
      ...(plan.reason !== undefined ? { offboardReason: plan.reason } : {}),
    });
    subject.set(definitions.subjectSchedule, nextSchedule);
    await session.invalidateVisibility();
    return subject.id;
  }

  clearAccess(subject, definitions);
  subject.archive();

  // Checked under the Root lock and before the membership delete and the visibility bump, which serialise by accident.
  if (held) {
    await requireSurvivor(session, definitions);
  }

  await membershipAdmin(session).remove(target);
  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Offboard a user: archive the Subject, take its access, and delete its membership row, in one transaction (I10, D-12).
 * The next request of that actor fails `membership_revoked`. Only a Superuser may, never on itself (I1). The
 * command locks `Security::Root` with the Subject and reads the caller's authority again under the lock.
 */
async function tryOffboardSubject(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  rawActor: string,
  input: ScheduledOffboardPlan,
  key: string,
) {
  const { definitions, membershipAdmin } = ctx;
  const target = actorIdSchema.parse(rawActor);
  const plan = parseOffboardPlan(input);

  if (!membershipAdmin) {
    throw new InvariantError("membership administration unavailable");
  }

  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersDelete,
      command: "security.subject.offboard",
      key,
      input: { actor: target, ...plan },
      checkInput: async (read) =>
        !sameActor(target, context.actorId) &&
        (await isSuperuser(read, definitions, context.actorId)),
      checkResult: (read, id) =>
        hasSecurityAccess(
          read,
          definitions,
          context.actorId,
          id,
          securityUsersDelete,
        ),
    },
    (session) =>
      writeOffboardSubject(session, ctx, {
        membershipAdmin,
        actorId: context.actorId,
        target,
        plan,
      }),
  );
}

/**
 * The user lifecycle commands of the security administration: create and offboard a user.
 * @param ctx - The slice context `setup` received.
 * @returns The commands the routes call.
 */
export function buildSubjectCommands(ctx: SecurityContext) {
  return {
    trySave: (
      context: VerifiedTenantContext,
      input: SecuritySubjectPlan,
      key: string,
    ) => trySaveSubject(ctx, context, input, key),
    tryOffboard: (
      context: VerifiedTenantContext,
      actor: string,
      input: ScheduledOffboardPlan,
      key: string,
    ) => tryOffboardSubject(ctx, context, actor, input, key),
  };
}
