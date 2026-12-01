import { actorIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { securityDelegationPlan } from "../../contracts/security-assignments";
import type { SecurityDelegationPlan } from "../../contracts/security-assignments";
import { AccessError } from "../../index";
import type { Session, SessionEntity } from "../../index";
import { ensurePermission } from "./catalogue";
import { securityDelegationSave } from "../permissions";
import { openAccess, runSecurityCommand } from "../shared/command";
import { advanceVersion, findSubject, sameActor } from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

/** Reconcile a Subject's `Delegates` ceiling edges under lock and invalidate visibility. */
async function writeDelegation(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  actorId: string,
  target: string,
  plan: SecurityDelegationPlan,
): Promise<string> {
  const subject = await findSubject(session, definitions, target);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const authority = await openAccess(session, definitions, catalogue, {
    actor: actorId,
    subject,
    permission: securityDelegationSave,
    superuserOnly: true,
  });
  advanceVersion(subject, definitions, plan.version);
  const before = new Set(subject.targets(definitions.delegates));
  const desired: SessionEntity[] = [];

  for (const action of plan.actions) {
    desired.push(
      await ensurePermission(
        session,
        definitions,
        catalogue,
        authority.ceiling,
        action,
      ),
    );
  }

  const keep = new Set(desired.map((permission) => permission.id));

  if (
    subject.get(definitions.state) !== "active" &&
    [...keep].some((permission) => !before.has(permission))
  ) {
    throw new AccessError("forbidden");
  }

  for (const prior of before) {
    if (!keep.has(prior)) {
      subject.remove(definitions.delegates, prior);
    }
  }

  for (const permission of desired) {
    if (!before.has(permission.id)) {
      subject.add(definitions.delegates, permission);
    }
  }

  await session.invalidateVisibility();
  return subject.id;
}

/**
 * Set the ceiling of a Subject: the complete set of actions it may hand out to others, as `Delegates` edges to the
 * declared actions' `Permission` entities (spec 5.2). Only a Superuser may (I3) and never on itself (I1). A reduction
 * is allowed on a suspended Subject; adding to its ceiling is not (I5), since nothing new is given to it until it is
 * active again. Taking an action out of a ceiling does not undo what the Subject already handed out (D-48).
 */
async function trySaveDelegation(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  rawActor: string,
  input: SecurityDelegationPlan,
  key: string,
) {
  const { definitions } = ctx;
  const target = actorIdSchema.parse(rawActor);
  const plan = securityDelegationPlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityDelegationSave,
      command: securityDelegationSave,
      key,
      input: { actor: target, ...plan },
      checkInput: async (read) =>
        !sameActor(target, context.actorId) &&
        (await isSuperuser(read, definitions, context.actorId)),
      checkResult: (read) => isSuperuser(read, definitions, context.actorId),
    },
    (session) => writeDelegation(session, ctx, context.actorId, target, plan),
  );
}

/**
 * The ceiling command of the security administration (spec 5.7): save what a Subject may hand out.
 * @param ctx - The slice context `setup` received.
 * @returns The command the route calls.
 */
export function buildDelegationCommands(ctx: SecurityContext) {
  return {
    trySave: (
      context: VerifiedTenantContext,
      actor: string,
      input: SecurityDelegationPlan,
      key: string,
    ) => trySaveDelegation(ctx, context, actor, input, key),
  };
}
