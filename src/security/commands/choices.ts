import { actorIdSchema, entityIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import {
  securityApprovalDecisionPlan,
  securityOptInRequestPlan,
  securityOptOutPlan,
} from "../../contracts/security-choices";
import type {
  SecurityApprovalDecisionPlan,
  SecurityOptInRequestPlan,
  SecurityOptOutPlan,
} from "../../contracts/security-choices";
import { assignmentSchema } from "../../contracts/security-model";
import type { Assignment } from "../../contracts/security-model";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityUsersAssign } from "../permissions";
import { resolveSubjectRoles } from "../policy/roles";
import {
  actionsOn,
  hasSecurityAccess,
  mayAdminister,
  withinCeiling,
} from "../shared/authority";
import {
  buildAssignChecks,
  openAccess,
  openLockedWrite,
  runSecurityCommand,
  stageEdgeValue,
} from "../shared/command";
import {
  advanceVersion,
  findSubject,
  requireGrantable,
  requireLive,
  sameActor,
} from "../shared/entities";
import type { SecurityContext } from "../shared/types";

export { tryQueryChoices } from "./choices-read";
export type { SecurityChoiceQuery } from "./choices-read";

async function mayActForChoice(
  read: ReadSession,
  security: SecurityContext,
  callerActor: string,
  targetActor: string,
): Promise<boolean> {
  if (sameActor(callerActor, targetActor)) {
    const subject = await findSubject(read, security.definitions, callerActor);
    return !!subject && subject.get(security.definitions.state) === "active";
  }

  return mayAdminister(
    read,
    security.definitions,
    callerActor,
    targetActor,
    securityUsersAssign,
  );
}

async function openChoiceWrite(
  session: Session,
  security: SecurityContext,
  options: Readonly<{
    callerActor: string;
    targetActor: string;
    roleId: string;
  }>,
) {
  const { definitions: defs, catalogue } = security;
  const self = sameActor(options.callerActor, options.targetActor);
  const subject = await findSubject(session, defs, options.targetActor);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const role = await requireLive(session, options.roleId, defs.role);
  await openLockedWrite(session, defs, catalogue, {
    actor: options.callerActor,
    targets: self ? [role] : [subject, role],
    ...(self ? {} : { permission: securityUsersAssign, accessEntity: subject }),
  });

  if (
    !subject.has(defs.subject) ||
    subject.isArchived ||
    !role.has(defs.role) ||
    role.isArchived
  ) {
    throw new AccessError("not_found");
  }

  if (role.has(defs.system)) {
    throw new AccessError("forbidden");
  }

  return { subject, role };
}

function stageChoiceAssignment(
  subject: SessionEntity,
  defs: SecurityDefinitions,
  role: SessionEntity,
  value: Assignment,
): void {
  // Stage Assignment before Receives so addEdge sees the validated self-service choice.
  subject.set(defs.assignment, role, value);

  if (!subject.has(defs.receives, role)) {
    subject.add(defs.receives, role);
  }
}

/** Request to opt into an eligible non-system Role (self-service or delegated admin). */
export async function tryRequestOptIn(
  security: SecurityContext,
  context: VerifiedTenantContext,
  actor: string,
  input: SecurityOptInRequestPlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions: defs } = security;
  const targetActor = actorIdSchema.parse(actor);
  const plan = securityOptInRequestPlan.parse(input);
  const self = sameActor(context.actorId, targetActor);
  return runSecurityCommand(
    security,
    context,
    {
      permission: securityUsersAssign,
      command: "security.choices.requestOptIn",
      key,
      input: { actor: targetActor, ...plan },
      checkInput: (read) =>
        mayActForChoice(read, security, context.actorId, targetActor),
      checkResult: async (read, id) =>
        self ||
        hasSecurityAccess(read, defs, context.actorId, id, securityUsersAssign),
    },
    async (session) => {
      const { subject, role } = await openChoiceWrite(session, security, {
        callerActor: context.actorId,
        targetActor,
        roleId: plan.roleId,
      });
      requireGrantable(subject, defs);
      const now = new Date().toISOString();
      const resolved = await resolveSubjectRoles(session, defs, {
        subject,
        at: now,
      });
      const eligible = resolved.eligibleOptInRoles.find(
        (e) => e.roleId === role.id,
      );

      if (!eligible) {
        throw new AccessError("choice_not_eligible", "conflict");
      }

      const value: Assignment = {
        kind: "choice",
        choice: "optIn",
        enabled: true,
        approval: eligible.approvalRequired ? "pending" : "notRequired",
        requestedAt: now,
        ...(plan.expiresAt === undefined ? {} : { expiresAt: plan.expiresAt }),
      };

      if (!assignmentSchema.safeParse(value).success) {
        throw new AccessError("validation_failed");
      }

      advanceVersion(subject, defs, plan.version);
      stageChoiceAssignment(subject, defs, role, value);
      await session.invalidateVisibility();
      return subject.id;
    },
  );
}

/** Record an explicit opt-out from a non-system Role assignment. */
export async function tryRecordOptOut(
  security: SecurityContext,
  context: VerifiedTenantContext,
  actor: string,
  input: SecurityOptOutPlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions: defs } = security;
  const targetActor = actorIdSchema.parse(actor);
  const plan = securityOptOutPlan.parse(input);
  const self = sameActor(context.actorId, targetActor);
  return runSecurityCommand(
    security,
    context,
    {
      permission: securityUsersAssign,
      command: "security.choices.recordOptOut",
      key,
      input: { actor: targetActor, ...plan },
      checkInput: (read) =>
        mayActForChoice(read, security, context.actorId, targetActor),
      checkResult: async (read, id) =>
        self ||
        hasSecurityAccess(read, defs, context.actorId, id, securityUsersAssign),
    },
    async (session) => {
      const { subject, role } = await openChoiceWrite(session, security, {
        callerActor: context.actorId,
        targetActor,
        roleId: plan.roleId,
      });
      advanceVersion(subject, defs, plan.version);
      stageChoiceAssignment(subject, defs, role, {
        kind: "choice",
        choice: "optOut",
        enabled: true,
      });
      await session.invalidateVisibility();
      return subject.id;
    },
  );
}

async function applyApprovalDecision(
  session: Session,
  security: SecurityContext,
  req: Readonly<{
    callerActor: string;
    targetActor: string;
    roleId: string;
    plan: SecurityApprovalDecisionPlan;
  }>,
): Promise<string> {
  const { definitions: defs, catalogue } = security;
  const { callerActor, targetActor, roleId, plan } = req;

  if (sameActor(callerActor, targetActor)) {
    throw new AccessError("forbidden");
  }

  const subject = await findSubject(session, defs, targetActor);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const role = await requireLive(session, roleId, defs.role);
  const auth = await openAccess(session, defs, catalogue, {
    actor: callerActor,
    subject,
    permission: securityUsersAssign,
    extra: [role],
  });

  if (!role.has(defs.role) || role.isArchived) {
    throw new AccessError("not_found");
  }

  if (
    role.has(defs.system) ||
    !withinCeiling(auth, await actionsOn(session, role, defs, defs.grants))
  ) {
    throw new AccessError("forbidden");
  }

  const prior = subject.has(defs.receives, role)
    ? await subject.fetch(defs.assignment, role.id)
    : undefined;

  if (
    !prior ||
    prior.choice !== "optIn" ||
    prior.approval !== "pending" ||
    prior.requestedAt === undefined
  ) {
    throw new AccessError("choice_not_pending", "conflict");
  }

  const now = new Date().toISOString();
  const expiresAt = plan.expiresAt ?? prior.expiresAt;
  const next: Assignment = {
    kind: "choice",
    choice: "optIn",
    enabled: plan.decision === "approved",
    approval: plan.decision,
    requestedAt: prior.requestedAt,
    decidedAt: now < prior.requestedAt ? prior.requestedAt : now,
    ...(expiresAt === undefined ? {} : { expiresAt }),
  };

  if (!assignmentSchema.safeParse(next).success) {
    throw new AccessError("validation_failed");
  }

  advanceVersion(subject, defs, plan.version);
  stageEdgeValue(subject, defs.receives, defs.assignment, {
    target: role,
    value: next,
    isDefault: false,
  });
  await session.invalidateVisibility();
  return subject.id;
}

/** Approve or reject a pending opt-in request; self-approval is always refused. */
export async function tryDecideOptInApproval(
  security: SecurityContext,
  context: VerifiedTenantContext,
  target: Readonly<{ actor: string; roleId: string }>,
  input: SecurityApprovalDecisionPlan,
  key: string,
): Promise<{ id: string }> {
  const targetActor = actorIdSchema.parse(target.actor);
  const roleId = entityIdSchema.parse(target.roleId);
  const plan = securityApprovalDecisionPlan.parse(input);
  return runSecurityCommand(
    security,
    context,
    {
      permission: securityUsersAssign,
      command: "security.choices.decideApproval",
      key,
      input: { actor: targetActor, roleId, ...plan },
      ...buildAssignChecks(
        security.definitions,
        context.actorId,
        targetActor,
        securityUsersAssign,
      ),
    },
    (session) =>
      applyApprovalDecision(session, security, {
        callerActor: context.actorId,
        targetActor,
        roleId,
        plan,
      }),
  );
}
