import { actorIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { securityFactsSchema } from "../../contracts/security";
import { securityFactsSavePlan } from "../../contracts/security-discovery";
import type { SecurityFactsSavePlan } from "../../contracts/security-discovery";
import { AccessError } from "../../index";
import type { Session } from "../../index";
import type { SecurityDefinitions, SecurityFacts } from "../data";
import { securityUsersSave } from "../permissions";
import { hasSecurityAccess } from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import { advanceVersion, findSubject } from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

/** Apply authoritative facts supplied by a guarded feature writer. */
export async function recordSecurityFacts(
  session: Session,
  definitions: SecurityDefinitions,
  actor: string,
  facts: SecurityFacts,
): Promise<void> {
  const subject = await findSubject(session, definitions, actor);

  if (!subject) {
    throw new AccessError("not_found");
  }

  const value = securityFactsSchema.parse(facts);

  if (Object.keys(value).length) {
    subject.set(definitions.facts, value);
  } else {
    subject.remove(definitions.facts);
  }

  await session.invalidateVisibility();
}

/** Lock caller, target Subject and Root, verify version, and save the Subject's assignment facts. */
async function writeSubjectFacts(
  session: Session,
  { definitions, catalogue }: SecurityContext,
  actorId: string,
  target: string,
  plan: SecurityFactsSavePlan,
): Promise<string> {
  const found = await findSubject(session, definitions, target);

  if (!found) {
    throw new AccessError("not_found");
  }

  await openLockedWrite(session, definitions, catalogue, {
    actor: actorId,
    targets: [found],
    rootRequired: true,
    superuserOnly: true,
  });
  const subject = await findSubject(session, definitions, target);

  if (!subject) {
    throw new AccessError("not_found");
  }

  advanceVersion(subject, definitions, plan.version);
  await recordSecurityFacts(session, definitions, target, plan.facts);
  return subject.id;
}

/** Save assignment facts (`Attributes` component) for a Subject with optimistic version control. */
export async function trySaveSubjectFacts(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  rawActor: string,
  input: SecurityFactsSavePlan,
  key: string,
) {
  const { definitions } = ctx;
  const target = actorIdSchema.parse(rawActor);
  const plan = securityFactsSavePlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityUsersSave,
      command: "security.facts.save",
      key,
      input: { actor: target, ...plan },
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
    (session) => writeSubjectFacts(session, ctx, context.actorId, target, plan),
  );
}
