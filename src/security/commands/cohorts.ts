import type { VerifiedTenantContext } from "../../contracts/context";
import {
  securityCohortPlan,
  securityCohortRegistrationPlan,
} from "../../contracts/security-cohorts";
import type {
  SecurityCohortPlan,
  SecurityCohortRegistrationPlan,
} from "../../contracts/security-cohorts";
import { defaultCohortAssignment } from "../../contracts/security-model";
import type { CohortAssignment } from "../../contracts/security-model";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityConfigure } from "../permissions";
import { actionsOn, authorityOf, hasSecurityAccess } from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import { cohortCoversActor } from "../shared/elevation";
import { advanceVersion, findLive, requireLive } from "../shared/entities";
import type { Authority, SecurityContext } from "../shared/types";
import { tryRegisterSecurityEntity } from "./register";

/** Whether a `CohortAssignment` matches the default automatic-membership value (no pair component needed). */
function isDefaultCohortAssignment(value: CohortAssignment): boolean {
  return (
    value.kind === defaultCohortAssignment.kind &&
    value.approval === defaultCohortAssignment.approval &&
    value.defaultOptedIn === defaultCohortAssignment.defaultOptedIn
  );
}

/** Reconcile `Assigns` edges and optional `CohortAssignment` pair values on a Cohort. */
async function applyCohortRoleAssignments(
  session: Session,
  definitions: SecurityDefinitions,
  cohort: SessionEntity,
  plan: SecurityCohortPlan,
): Promise<void> {
  const desired = new Set(plan.roleIds);

  for (const prior of [...cohort.targets(definitions.assigns)]) {
    if (!desired.has(prior)) {
      cohort.remove(definitions.assigns, prior);
      cohort.remove(definitions.cohortAssignment, prior);
    }
  }

  const assignmentByRole = new Map(
    (plan.roleAssignments ?? []).map((entry) => [
      entry.roleId,
      entry.assignment,
    ]),
  );

  for (const id of plan.roleIds) {
    const roleRef = await session.ref(id);

    if (!cohort.has(definitions.assigns, roleRef)) {
      cohort.add(definitions.assigns, roleRef);
    }

    if (plan.roleAssignments !== undefined) {
      const assignment = assignmentByRole.get(id);

      if (assignment && !isDefaultCohortAssignment(assignment)) {
        cohort.set(definitions.cohortAssignment, roleRef, assignment);
      } else {
        cohort.remove(definitions.cohortAssignment, roleRef);
      }
    }
  }
}

/** Whether every role the cohort assigns now or will assign grants only actions the administrator may delegate. */
async function mayAssignRoles(
  read: ReadSession,
  definitions: SecurityDefinitions,
  scope: ReadonlySet<string>,
  cohortRoleIds: readonly string[],
  plannedRoleIds: readonly string[],
): Promise<boolean> {
  for (const id of new Set([...cohortRoleIds, ...plannedRoleIds])) {
    const role = await findLive(read, id, definitions.role);

    // A System role is held only by being made a Superuser, one Subject at a time; no cohort may assign it (I3, I6).
    if (
      !role ||
      role.has(definitions.system) ||
      !(await actionsOn(read, role, definitions, definitions.grants)).every(
        (action) => scope.has(action),
      )
    ) {
      return false;
    }
  }

  return true;
}

/** Collect all planned and currently assigned role entities for deterministic locking alongside caller and cohort. */
async function collectCohortRolesToLock(
  session: Session,
  definitions: SecurityDefinitions,
  cohort: SessionEntity,
  plannedRoleIds: readonly string[],
): Promise<SessionEntity[]> {
  const rolesToLock: SessionEntity[] = [];
  const seenRoleIds = new Set<string>();

  for (const id of plannedRoleIds) {
    const role = await requireLive(session, id, definitions.role);
    seenRoleIds.add(role.id);
    rolesToLock.push(role);
  }

  for (const id of cohort.targets(definitions.assigns)) {
    if (!seenRoleIds.has(id)) {
      const prior = await session.tryLoad(id);

      if (prior) {
        seenRoleIds.add(prior.id);
        rolesToLock.push(prior);
      }
    }
  }

  return rolesToLock;
}

/** Re-verify cohort/role liveness, assignable ceiling, and non-self-covering rules after locking. */
async function verifyCohortWrite(
  session: Session,
  { definitions }: SecurityContext,
  options: Readonly<{
    actor: string;
    authority: Authority;
    cohort: SessionEntity;
    plan: SecurityCohortPlan;
  }>,
): Promise<void> {
  const { actor, authority, cohort, plan } = options;

  if (!cohort.has(definitions.cohort) || cohort.isArchived) {
    throw new AccessError("not_found");
  }

  for (const id of plan.roleIds) {
    await requireLive(session, id, definitions.role);
  }

  if (
    !(await mayAssignRoles(
      session,
      definitions,
      authority.ceiling,
      cohort.targets(definitions.assigns),
      plan.roleIds,
    )) ||
    (!authority.superuser &&
      (await cohortCoversActor(
        session,
        definitions,
        actor,
        cohort,
        plan.rules,
      )))
  ) {
    throw new AccessError("forbidden");
  }
}

/**
 * Stage a cohort's new rules and role assignments under the lock, then publish the visibility change. The caller's
 * Subject, the cohort, and all involved roles are locked together and authority is read again under the lock, so a
 * ceiling narrowed or role widened while this command waited is honoured (D-48, D-65). A cohort that includes the
 * caller, now or under the new rules, is refused for anyone who is not a Superuser: the caller would be deciding its own roles.
 */
async function writeCohort(
  session: Session,
  ctx: SecurityContext,
  actor: string,
  plan: SecurityCohortPlan,
): Promise<string> {
  const { definitions, catalogue } = ctx;
  const cohort = await requireLive(session, plan.cohortId, definitions.cohort);
  const rolesToLock = await collectCohortRolesToLock(
    session,
    definitions,
    cohort,
    plan.roleIds,
  );
  // The lock sorts the ids itself, so caller, cohort and roles are taken in the one deterministic order.
  const { authority } = await openLockedWrite(session, definitions, catalogue, {
    actor,
    targets: [cohort, ...rolesToLock],
    permission: securityConfigure,
    accessEntity: cohort,
  });
  await verifyCohortWrite(session, ctx, { actor, authority, cohort, plan });
  advanceVersion(cohort, definitions, plan.version);

  if (plan.name !== undefined) {
    cohort.set(definitions.label, plan.name);
  }

  cohort.set(definitions.policy, plan.rules);
  await applyCohortRoleAssignments(session, definitions, cohort, plan);

  await session.invalidateVisibility();
  return cohort.id;
}

/** Pre-flight authority check for saving a cohort before entering the write transaction. */
async function checkCohortSaveInput(
  read: ReadSession,
  { definitions, catalogue }: SecurityContext,
  actor: string,
  plan: SecurityCohortPlan,
): Promise<boolean> {
  const cohort = await findLive(read, plan.cohortId, definitions.cohort);
  const authority = await authorityOf(read, definitions, catalogue, actor);

  // A cohort that is absent here (another tenant's included) is the command's `not_found`, never a refusal (I9).
  if (authority && !cohort) {
    return true;
  }

  if (
    !cohort ||
    !authority ||
    !(await hasSecurityAccess(
      read,
      definitions,
      actor,
      cohort.id,
      securityConfigure,
    ))
  ) {
    return false;
  }

  // A role that is absent here (another tenant's included) is the command's `not_found`, never a refusal (I9).
  for (const id of plan.roleIds) {
    if (!(await findLive(read, id, definitions.role))) {
      return true;
    }
  }

  return mayAssignRoles(
    read,
    definitions,
    authority.ceiling,
    cohort.targets(definitions.assigns),
    plan.roleIds,
  );
}

async function trySaveCohort(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityCohortPlan,
  key: string,
) {
  const { definitions } = ctx;
  const plan = securityCohortPlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityConfigure,
      command: "security.cohort.save",
      key,
      input: plan,
      checkInput: (read) =>
        checkCohortSaveInput(read, ctx, context.actorId, plan),
      checkResult: (read, id) =>
        hasSecurityAccess(
          read,
          definitions,
          context.actorId,
          id,
          securityConfigure,
        ),
    },
    (session) => writeCohort(session, ctx, context.actorId, plan),
  );
}

/**
 * The cohort commands of the security administration (spec 5.7): register a cohort and save its rules and roles.
 * @param ctx - The slice context `setup` received.
 * @returns The commands the routes call.
 */
export function buildCohortCommands(ctx: SecurityContext) {
  return {
    tryRegister: (
      context: VerifiedTenantContext,
      input: SecurityCohortRegistrationPlan,
      key: string,
    ) =>
      tryRegisterSecurityEntity(ctx, context, {
        command: "security.cohort.register",
        tag: ctx.definitions.cohort,
        plan: securityCohortRegistrationPlan.parse(input),
        key,
      }),
    trySave: (
      context: VerifiedTenantContext,
      input: SecurityCohortPlan,
      key: string,
    ) => trySaveCohort(ctx, context, input, key),
  };
}
