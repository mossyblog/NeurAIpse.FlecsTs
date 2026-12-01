import type { VerifiedTenantContext } from "../../contracts/context";
import {
  securityRolePlan,
  securityRoleRegistrationPlan,
} from "../../contracts/security-roles";
import type {
  SecurityRolePlan,
  SecurityRoleRegistrationPlan,
} from "../../contracts/security-roles";
import type { RoleMembershipPolicy } from "../../contracts/security";
import type { Grant } from "../../contracts/security-model";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity } from "../../index";
import { ensurePermission } from "./catalogue";
import { securityConfigure } from "../permissions";
import {
  actionsOn,
  authorityOf,
  hasSecurityAccess,
  withinCeiling,
} from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import { widensReceivedRole } from "../shared/elevation";
import {
  advanceVersion,
  findLive,
  isDefaultGrant,
  requireLive,
} from "../shared/entities";
import type { Authority, SecurityContext } from "../shared/types";
import { tryRegisterSecurityEntity } from "./register";

/** The grants a plan asks for, by action, or `undefined` when it leaves the role's grants as they are (D-46). */
function requestedGrants(
  plan: SecurityRolePlan,
): Map<string, Grant> | undefined {
  if (plan.actions === undefined && plan.grants === undefined) {
    return undefined;
  }

  const requested = new Map<string, Grant>();

  for (const action of plan.actions ?? []) {
    requested.set(action, { effect: "allow", enabled: true });
  }

  for (const { action, ...value } of plan.grants ?? []) {
    requested.set(action, value);
  }

  return requested;
}

/** Re-verify role liveness, immutability, ceiling, and self-widening under the lock. */
async function verifyRoleWrite(
  session: Session,
  { definitions }: SecurityContext,
  options: Readonly<{
    authority: Authority;
    caller: SessionEntity;
    role: SessionEntity;
    requested: ReadonlyMap<string, Grant> | undefined;
  }>,
): Promise<void> {
  const { authority, caller, role, requested } = options;

  if (!role.has(definitions.role) || role.isArchived) {
    throw new AccessError("not_found");
  }

  // A System role is immutable through every route, a Superuser's included (I6).
  if (role.has(definitions.system)) {
    throw new AccessError("forbidden");
  }

  if (
    !withinCeiling(
      authority,
      await actionsOn(session, role, definitions, definitions.grants),
    ) ||
    (!authority.superuser &&
      (await widensReceivedRole(session, definitions, caller, role, requested)))
  ) {
    throw new AccessError("forbidden");
  }
}

/** Reconcile a role's `Grants` edges and `Grant` pair values to match `requested`. */
async function applyRoleGrants(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  authority: Authority,
  role: SessionEntity,
  requested: ReadonlyMap<string, Grant>,
): Promise<void> {
  const targets = new Map<string, SessionEntity>();

  for (const action of requested.keys()) {
    targets.set(
      action,
      await ensurePermission(
        session,
        definitions,
        catalogue,
        authority.ceiling,
        action,
      ),
    );
  }

  const keep = new Set([...targets.values()].map(({ id }) => id));

  for (const prior of [...role.targets(definitions.grants)]) {
    // The edge goes first: the guard judges each write on its own, and a value taken off an edge that is still
    // there would read as a role widening for a moment (D-65).
    if (!keep.has(prior)) {
      role.remove(definitions.grants, prior);
      role.remove(definitions.grant, prior);
    }
  }

  for (const [action, permission] of targets) {
    const value = requested.get(action);

    if (!role.has(definitions.grants, permission)) {
      role.add(definitions.grants, permission);
    }

    if (value && !isDefaultGrant(value)) {
      role.set(definitions.grant, permission, value);
    } else {
      role.remove(definitions.grant, permission);
    }
  }
}

/**
 * Stage a role's new name and grants under the lock, then publish the visibility change. The role and the caller's
 * Subject are locked together and the caller's authority is read again under the lock, so a ceiling narrowed
 * while this command waited is honoured (D-48). A role the caller receives, directly or through a cohort, may only
 * shrink for a caller who is not a Superuser (D-65). A grant whose value is the default stores no `Grant` value.
 */
async function writeRole(
  session: Session,
  ctx: SecurityContext,
  actor: string,
  plan: SecurityRolePlan,
): Promise<string> {
  const { definitions, catalogue } = ctx;
  const role = await requireLive(session, plan.roleId, definitions.role);
  const cohortIds: string[] = [];
  await session
    .query([definitions.cohort, session.pair(definitions.assigns, role)])
    .each((row) => {
      cohortIds.push(row.entity.id);
    });
  const cohorts = [...(await session.loadMany(cohortIds)).values()];
  const { caller, authority } = await openLockedWrite(
    session,
    definitions,
    catalogue,
    {
      actor,
      targets: [role, ...cohorts],
      permission: securityConfigure,
      accessEntity: role,
    },
  );
  const requested = requestedGrants(plan);
  await verifyRoleWrite(session, ctx, { authority, caller, role, requested });
  advanceVersion(role, definitions, plan.version);

  if (plan.name !== undefined) {
    role.set(definitions.label, plan.name);
  }

  if (plan.policy !== undefined) {
    applyRolePolicy(role, definitions.rolePolicy, plan.policy);
  }

  if (requested) {
    await applyRoleGrants(session, ctx, authority, role, requested);
  }

  await session.invalidateVisibility();
  return role.id;
}

/** Set or clear a non-system Role's `RolePolicy` component. */
function applyRolePolicy(
  role: SessionEntity,
  rolePolicy: SecurityContext["definitions"]["rolePolicy"],
  policy: RoleMembershipPolicy,
): void {
  if (Object.keys(policy).length === 0) {
    role.remove(rolePolicy);
  } else {
    role.set(rolePolicy, policy);
  }
}

/** Register a new Role entity with optional `RolePolicy`. */
async function tryRegisterRole(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityRoleRegistrationPlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions, catalogue } = ctx;
  const plan = securityRoleRegistrationPlan.parse(input);

  if (plan.policy === undefined) {
    return tryRegisterSecurityEntity(ctx, context, {
      command: "security.role.register",
      tag: definitions.role,
      plan,
      key,
    });
  }

  const may = async (read: ReadSession) =>
    !!(await authorityOf(read, definitions, catalogue, context.actorId));
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityConfigure,
      command: "security.role.register",
      key,
      input: plan,
      checkInput: may,
      checkResult: async (read, id) =>
        !!(await findLive(read, id, definitions.role)) && (await may(read)),
    },
    async (session) => {
      const role = session.create();
      role.add(definitions.role);
      role.set(definitions.label, plan.name);
      role.set(definitions.version, 0);

      if (plan.policy) {
        applyRolePolicy(role, definitions.rolePolicy, plan.policy);
      }

      await session.invalidateVisibility();
      return role.id;
    },
  );
}

/** Pre-flight authority check for saving a role before entering the write transaction. */
async function checkRoleSaveInput(
  read: ReadSession,
  { definitions, catalogue }: SecurityContext,
  actorId: string,
  plan: SecurityRolePlan,
): Promise<boolean> {
  const role = await findLive(read, plan.roleId, definitions.role);
  const authority = await authorityOf(read, definitions, catalogue, actorId);

  if (!authority) {
    return false;
  }

  // Absent is the command's `not_found`; a role the caller may not see differs from one it may not edit.
  if (!role) {
    return true;
  }

  if (
    role.has(definitions.system) ||
    !(await hasSecurityAccess(
      read,
      definitions,
      actorId,
      role.id,
      securityConfigure,
    ))
  ) {
    return false;
  }

  const before = await actionsOn(read, role, definitions, definitions.grants);
  const wanted = [
    ...(plan.actions ?? []),
    ...(plan.grants ?? []).map(({ action }) => action),
  ];
  return (
    withinCeiling(authority, before) &&
    wanted.every(
      (action) =>
        authority.ceiling.has(action) ||
        (authority.superuser && !catalogue.has(action)),
    )
  );
}

/**
 * Save a role: its `Label` and its grants with their `Grant` values (spec 5.7). The caller needs `security.configure` on it
 * (a Superuser needs no per-entity grant), every action the role holds before or after must be inside the caller's
 * ceiling, and a System role is refused (I6). A role that does not exist, or is not readable in this tenant, is `not_found`.
 */
async function trySaveRole(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityRolePlan,
  key: string,
) {
  const { definitions } = ctx;
  const plan = securityRolePlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityConfigure,
      command: "security.role.save",
      key,
      input: plan,
      checkInput: (read) =>
        checkRoleSaveInput(read, ctx, context.actorId, plan),
      checkResult: (read, role) =>
        hasSecurityAccess(
          read,
          definitions,
          context.actorId,
          role,
          securityConfigure,
        ),
    },
    (session) => writeRole(session, ctx, context.actorId, plan),
  );
}

/**
 * The role commands of the security administration (spec 5.7): register a role and save its name and grants.
 * @param ctx - The slice context `setup` received.
 * @returns The commands the routes call.
 */
export function buildRoleCommands(ctx: SecurityContext) {
  return {
    tryRegister: (
      context: VerifiedTenantContext,
      input: SecurityRoleRegistrationPlan,
      key: string,
    ) => tryRegisterRole(ctx, context, input, key),
    trySave: (
      context: VerifiedTenantContext,
      input: SecurityRolePlan,
      key: string,
    ) => trySaveRole(ctx, context, input, key),
  };
}
