import { actorIdSchema, entityIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import {
  securityAssignmentPlan,
  securityRemovalPlan,
} from "../../contracts/security-assignments";
import type {
  SecurityAssignmentPlan,
  SecurityRemovalPlan,
} from "../../contracts/security-assignments";
import type { Assignment } from "../../contracts/security-model";
import { AccessError } from "../../index";
import type { Session, SessionEntity } from "../../index";
import { securityUsersAssign } from "../permissions";
import { actionsOn, withinCeiling } from "../shared/authority";
import {
  buildAssignChecks,
  openAccess,
  runSecurityCommand,
  stageEdgeValue,
} from "../shared/command";
import {
  advanceVersion,
  findSubject,
  isDefaultAssignment,
  isSuperuserRole,
  requireGrantable,
  requireLive,
} from "../shared/entities";
import { holdsSuperuser, requireSurvivor } from "../shared/superuser";
import type { Authority, SecurityContext } from "../shared/types";

/** The Subject and role of an assignment command, locked, with the caller's authority read again under the lock. */
type Opened = Readonly<{
  subject: SessionEntity;
  role: SessionEntity;
  authority: Authority;
  /** The role is the Superuser role: only a Superuser may give or take it, and it can change who the Superusers are. */
  system: boolean;
}>;

/**
 * Find the Subject and the role (`not_found` before anything is said about authority, so a foreign id is never
 * `forbidden`), lock them with the caller and `Security::Root` when the Superuser role is involved, and check what the
 * caller may hand out: the Superuser role needs a Superuser, any other role needs its grants inside the caller's ceiling (I2, I3).
 */
async function open(
  session: Session,
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  target: string,
  roleId: string,
): Promise<Opened> {
  const { definitions, catalogue } = ctx;
  const subject = await findSubject(session, definitions, target);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const role = await requireLive(session, roleId, definitions.role);
  const system = role.has(definitions.system);
  const authority = await openAccess(session, definitions, catalogue, {
    actor: context.actorId,
    subject,
    permission: securityUsersAssign,
    extra: [role],
    root: system,
    superuserOnly: system,
  });

  if (!role.has(definitions.role) || role.isArchived) {
    throw new AccessError("not_found");
  }

  if (system) {
    // The one System role there is; a System role is never given by an assignment command otherwise (I6).
    if (!(await isSuperuserRole(session, role))) {
      throw new AccessError("forbidden");
    }
  } else if (
    !withinCeiling(
      authority,
      await actionsOn(session, role, definitions, definitions.grants),
    )
  ) {
    throw new AccessError("forbidden");
  }

  return { subject, role, authority, system };
}

/** The value a plan stores: always manual (the opt-in flow is a later unit). */
function valueOf(plan: SecurityAssignmentPlan): Assignment {
  return {
    kind: "manual",
    enabled: plan.enabled,
    ...(plan.expiresAt === undefined ? {} : { expiresAt: plan.expiresAt }),
  };
}

/** Stage a role assignment create or update under lock and enforce the last-Superuser survivor invariant. */
async function writeAssignment(
  session: Session,
  ctx: SecurityContext,
  request: Readonly<{
    context: VerifiedTenantContext;
    target: string;
    roleId: string;
    plan: SecurityAssignmentPlan;
  }>,
): Promise<string> {
  const { definitions } = ctx;
  const { context, target, roleId, plan } = request;
  const { subject, role, system } = await open(
    session,
    ctx,
    context,
    target,
    roleId,
  );
  requireGrantable(subject, definitions);

  // A Superuser assignment cannot expire (D-1, D-23): it is refused as invalid input, not as missing authority.
  if (system && plan.expiresAt !== undefined) {
    throw new AccessError("validation_failed");
  }

  advanceVersion(subject, definitions, plan.version);
  const exists = subject.has(definitions.receives, role);

  if (plan.revise && !exists) {
    throw new AccessError("not_found");
  }

  if (!plan.revise && exists) {
    throw new AccessError("assignment_exists", "conflict");
  }

  const held = system && (await holdsSuperuser(session, definitions, subject));
  const value = valueOf(plan);
  stageEdgeValue(subject, definitions.receives, definitions.assignment, {
    target: role,
    value,
    isDefault: isDefaultAssignment(value),
  });

  // After the writes, which the read session sees, and before the visibility bump, which would serialise by accident.
  if (held) {
    await requireSurvivor(session, definitions);
  }

  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Give a Subject a role, or change the assignment it has (D-45). The call creates by default and `revise` changes; a
 * second create is `assignment_exists`. Only the Subject's `Version` is checked (I7). A value that means the default is not stored, so
 * an edge with no pair value and an edge with the default are one thing. Disabling the Superuser role of a Superuser
 * must leave one (I4), checked under the Root lock.
 */
async function trySaveAssignment(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  request: Readonly<{
    actor: string;
    roleId: string;
    input: SecurityAssignmentPlan;
    key: string;
  }>,
) {
  const target = actorIdSchema.parse(request.actor);
  const roleId = entityIdSchema.parse(request.roleId);
  const plan = securityAssignmentPlan.parse(request.input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersAssign,
      command: "security.assignment.save",
      key: request.key,
      input: { actor: target, roleId, ...plan },
      ...buildAssignChecks(
        ctx.definitions,
        context.actorId,
        target,
        securityUsersAssign,
      ),
    },
    (session) =>
      writeAssignment(session, ctx, { context, target, roleId, plan }),
  );
}

/** Stage removing a role edge and its `Assignment` pair value under lock, preserving the Superuser survivor invariant. */
async function writeRemoveAssignment(
  session: Session,
  ctx: SecurityContext,
  request: Readonly<{
    context: VerifiedTenantContext;
    target: string;
    roleId: string;
    plan: SecurityRemovalPlan;
  }>,
): Promise<string> {
  const { definitions } = ctx;
  const { context, target, roleId, plan } = request;
  const { subject, role, system } = await open(
    session,
    ctx,
    context,
    target,
    roleId,
  );
  advanceVersion(subject, definitions, plan.version);

  if (!subject.has(definitions.receives, role)) {
    throw new AccessError("not_found");
  }

  const held = system && (await holdsSuperuser(session, definitions, subject));
  subject.remove(definitions.receives, role);
  subject.remove(definitions.assignment, role);

  if (held) {
    await requireSurvivor(session, definitions);
  }

  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Take a role away from a Subject: the edge and its `Assignment` value. Allowed on a suspended Subject (taking access
 * away is never refused for it); a Subject that does not hold the role is `not_found`. Taking the Superuser role from a
 * Superuser must leave one (I4).
 */
async function tryRemoveAssignment(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  request: Readonly<{
    actor: string;
    roleId: string;
    input: SecurityRemovalPlan;
    key: string;
  }>,
) {
  const target = actorIdSchema.parse(request.actor);
  const roleId = entityIdSchema.parse(request.roleId);
  const plan = securityRemovalPlan.parse(request.input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersAssign,
      command: "security.assignment.remove",
      key: request.key,
      input: { actor: target, roleId, ...plan },
      ...buildAssignChecks(
        ctx.definitions,
        context.actorId,
        target,
        securityUsersAssign,
      ),
    },
    (session) =>
      writeRemoveAssignment(session, ctx, { context, target, roleId, plan }),
  );
}

/**
 * The role assignment commands of the security administration (spec 5.7): give, change and take a role.
 * @param ctx - The slice context `setup` received.
 * @returns The commands the routes call.
 */
export function buildAssignmentCommands(ctx: SecurityContext) {
  return {
    trySave: (
      context: VerifiedTenantContext,
      actor: string,
      roleId: string,
      input: SecurityAssignmentPlan,
      key: string,
    ) => trySaveAssignment(ctx, context, { actor, roleId, input, key }),
    tryRemove: (
      context: VerifiedTenantContext,
      actor: string,
      roleId: string,
      input: SecurityRemovalPlan,
      key: string,
    ) => tryRemoveAssignment(ctx, context, { actor, roleId, input, key }),
  };
}
