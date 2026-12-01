import { actorIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { actionSchema } from "../../contracts/security-catalogue";
import {
  securityHoldPlan,
  securityRemovalPlan,
} from "../../contracts/security-assignments";
import type {
  SecurityHoldPlan,
  SecurityRemovalPlan,
} from "../../contracts/security-assignments";
import type { Grant } from "../../contracts/security-model";
import { AccessError } from "../../index";
import type { Session } from "../../index";
import { ensurePermission } from "./catalogue";
import { securityPermissionPath } from "../data";
import { securityUsersAssign } from "../permissions";
import { withinCeiling } from "../shared/authority";
import {
  buildAssignChecks,
  openAccess,
  runSecurityCommand,
  stageEdgeValue,
} from "../shared/command";
import {
  advanceVersion,
  findSubject,
  isDefaultGrant,
  requireGrantable,
} from "../shared/entities";
import type { SecurityContext } from "../shared/types";

/** The value a plan stores on the `Holds` edge. */
function valueOf(plan: SecurityHoldPlan): Grant {
  return {
    effect: plan.effect,
    enabled: plan.enabled,
    ...(plan.expiresAt === undefined ? {} : { expiresAt: plan.expiresAt }),
  };
}

/** Stage a direct hold create or update under lock and invalidate visibility. */
async function writeHold(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  request: Readonly<{
    actorId: string;
    target: string;
    action: string;
    plan: SecurityHoldPlan;
  }>,
): Promise<string> {
  const { actorId, target, action, plan } = request;
  const subject = await findSubject(session, definitions, target);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const authority = await openAccess(session, definitions, catalogue, {
    actor: actorId,
    subject,
    permission: securityUsersAssign,
  });
  requireGrantable(subject, definitions);
  advanceVersion(subject, definitions, plan.version);
  const permission = await ensurePermission(
    session,
    definitions,
    catalogue,
    authority.ceiling,
    action,
  );
  const exists = subject.has(definitions.holds, permission);

  if (plan.revise && !exists) {
    throw new AccessError("not_found");
  }

  if (!plan.revise && exists) {
    throw new AccessError("assignment_exists", "conflict");
  }

  const value = valueOf(plan);
  stageEdgeValue(subject, definitions.holds, definitions.grant, {
    target: permission,
    value,
    isDefault: isDefaultGrant(value),
  });
  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Give a Subject a direct allow or deny of one declared action, or change the one it has (D-45): the `Holds` edge to the
 * action's `Permission` entity and its `Grant` value. The action must be declared and inside the caller's ceiling, a deny
 * as much as an allow (I2); the Subject must be active (I5). A second create is `assignment_exists`, `revise` changes.
 */
async function trySaveHold(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  request: Readonly<{
    actor: string;
    action: string;
    input: SecurityHoldPlan;
    key: string;
  }>,
) {
  const target = actorIdSchema.parse(request.actor);
  const action = actionSchema.parse(request.action);
  const plan = securityHoldPlan.parse(request.input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersAssign,
      command: "security.hold.save",
      key: request.key,
      input: { actor: target, action, ...plan },
      ...buildAssignChecks(
        ctx.definitions,
        context.actorId,
        target,
        securityUsersAssign,
      ),
    },
    (session) =>
      writeHold(session, ctx, {
        actorId: context.actorId,
        target,
        action,
        plan,
      }),
  );
}

/** Stage removing a direct hold edge and its `Grant` pair value under lock. */
async function writeRemoveHold(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  request: Readonly<{
    actorId: string;
    target: string;
    action: string;
    plan: SecurityRemovalPlan;
  }>,
): Promise<string> {
  const { actorId, target, action, plan } = request;
  const subject = await findSubject(session, definitions, target);
  const permission = await session.lookup(securityPermissionPath(action));

  if (
    !subject ||
    !permission?.has(definitions.permission) ||
    permission.isArchived
  ) {
    throw new AccessError("not_found");
  }

  const authority = await openAccess(session, definitions, catalogue, {
    actor: actorId,
    subject,
    permission: securityUsersAssign,
    extra: [permission],
  });

  if (!permission.has(definitions.permission) || permission.isArchived) {
    throw new AccessError("not_found");
  }

  if (!withinCeiling(authority, [action])) {
    throw new AccessError("forbidden");
  }

  advanceVersion(subject, definitions, plan.version);

  if (!subject.has(definitions.holds, permission)) {
    throw new AccessError("not_found");
  }

  subject.remove(definitions.holds, permission);
  subject.remove(definitions.grant, permission);
  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Take a direct hold away from a Subject: the edge and its `Grant` value. Allowed on a suspended Subject, and for an
 * action nobody declares any more when the caller is a Superuser; a Subject that holds nothing of the action is `not_found`.
 */
async function tryRemoveHold(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  request: Readonly<{
    actor: string;
    action: string;
    input: SecurityRemovalPlan;
    key: string;
  }>,
) {
  const target = actorIdSchema.parse(request.actor);
  const action = actionSchema.parse(request.action);
  const plan = securityRemovalPlan.parse(request.input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersAssign,
      command: "security.hold.remove",
      key: request.key,
      input: { actor: target, action, ...plan },
      ...buildAssignChecks(
        ctx.definitions,
        context.actorId,
        target,
        securityUsersAssign,
      ),
    },
    (session) =>
      writeRemoveHold(session, ctx, {
        actorId: context.actorId,
        target,
        action,
        plan,
      }),
  );
}

/**
 * The direct hold commands of the security administration (spec 5.7): give, change and take a hold.
 * @param ctx - The slice context `setup` received.
 * @returns The commands the routes call.
 */
export function buildHoldCommands(ctx: SecurityContext) {
  return {
    trySave: (
      context: VerifiedTenantContext,
      actor: string,
      action: string,
      input: SecurityHoldPlan,
      key: string,
    ) => trySaveHold(ctx, context, { actor, action, input, key }),
    tryRemove: (
      context: VerifiedTenantContext,
      actor: string,
      action: string,
      input: SecurityRemovalPlan,
      key: string,
    ) => tryRemoveHold(ctx, context, { actor, action, input, key }),
  };
}
