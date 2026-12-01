import { actorIdSchema, entityIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { matchingCatalogueActions } from "../../contracts/security-catalogue";
import type { AccessRuleSpec } from "../../contracts/security-model";
import {
  securityAccessRuleRegistrationPlan,
  securityAccessRuleRemovePlan,
  securityAccessRuleReorderPlan,
  securityAccessRuleSavePlan,
} from "../../contracts/security-rules";
import type {
  SecurityAccessRuleRegistrationPlan,
  SecurityAccessRuleRemovePlan,
  SecurityAccessRuleReorderPlan,
  SecurityAccessRuleSavePlan,
} from "../../contracts/security-rules";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity } from "../../index";
import { everyoneRoleLabel, securityEveryoneRolePath } from "../data";
import type { SecurityDefinitions } from "../data";
import { securityConfigure, securityFeature } from "../permissions";
import {
  authorityOf,
  hasSecurityAccess,
  withinCeiling,
} from "../shared/authority";
import { openLockedWrite, runSecurityCommand } from "../shared/command";
import {
  accessRuleSpecOf,
  advanceVersion,
  findLive,
  findSubject,
  requireLive,
} from "../shared/entities";
import type { SecurityContext } from "../shared/types";

export { tryQueryAccessRules } from "./rules-read";
export type { SecurityAccessRuleQuery } from "./rules-read";

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function specActions(ctx: SecurityContext, spec: AccessRuleSpec): string[] {
  if (spec.scope.kind === "action" && !ctx.catalogue.has(spec.scope.action)) {
    throw new AccessError("validation_failed", "undeclared permission");
  }

  return matchingCatalogueActions(ctx.catalogue, [spec.scope], spec.verbs);
}

/** Ensure the built-in `Everyone` system role (`Security::Role::everyone`) exists and is live. */
export async function ensureEveryoneRole(
  session: Session,
  definitions: SecurityDefinitions,
): Promise<SessionEntity> {
  const found = await session.lookup(securityEveryoneRolePath);

  if (found) {
    if (
      found.isArchived ||
      !found.has(definitions.role) ||
      !found.has(definitions.system)
    ) {
      throw new AccessError("not_found");
    }

    return found;
  }

  const role = await session.create({ path: securityEveryoneRolePath });

  if (!role.has(definitions.role) || !role.has(definitions.system)) {
    role.add(definitions.role);
    role.add(definitions.system);
    role.set(definitions.label, everyoneRoleLabel);
    role.set(definitions.version, 0);
  }

  return role;
}

async function resolveTarget(
  session: Session,
  defs: SecurityDefinitions,
  plan: SecurityAccessRuleRegistrationPlan,
): Promise<SessionEntity> {
  if (plan.targetKind === "everyone") {
    return ensureEveryoneRole(session, defs);
  }

  if (plan.targetKind === "role") {
    const role = await requireLive(
      session,
      entityIdSchema.parse(plan.targetId),
      defs.role,
    );

    if (role.has(defs.system)) {
      throw new AccessError("forbidden");
    }

    return role;
  }

  if (plan.targetKind === "cohort") {
    return requireLive(
      session,
      entityIdSchema.parse(plan.targetId),
      defs.cohort,
    );
  }

  const subject = await findSubject(
    session,
    defs,
    actorIdSchema.parse(plan.actor),
  );

  if (!subject) {
    throw new AccessError("not_found");
  }

  return subject;
}

async function checkRuleWrite(
  read: ReadSession,
  ctx: SecurityContext,
  actorId: string,
  ruleId: string,
  actions?: readonly string[],
): Promise<boolean> {
  const { definitions: defs, catalogue } = ctx;
  const auth = await authorityOf(read, defs, catalogue, actorId);

  if (!auth || (actions && !withinCeiling(auth, actions))) {
    return false;
  }

  const rule = await findLive(read, ruleId, defs.accessRule);
  return (
    !rule || hasSecurityAccess(read, defs, actorId, rule.id, securityConfigure)
  );
}

async function openRuleWrite(
  session: Session,
  ctx: SecurityContext,
  actorId: string,
  ruleId: string,
) {
  const { definitions: defs, catalogue } = ctx;
  const rule = await requireLive(session, ruleId, defs.accessRule);
  const targetIds = [...rule.targets(defs.appliesTo)];
  const targets = targetIds.length
    ? [...(await session.loadMany(targetIds)).values()]
    : [];
  const { authority } = await openLockedWrite(session, defs, catalogue, {
    actor: actorId,
    targets: [rule, ...targets],
    permission: securityConfigure,
    accessEntity: rule,
  });

  if (!rule.has(defs.accessRule) || rule.isArchived) {
    throw new AccessError("not_found");
  }

  const prior = accessRuleSpecOf(rule, defs);
  const priorActions = prior
    ? matchingCatalogueActions(catalogue, [prior.scope], prior.verbs)
    : [];

  if (!withinCeiling(authority, priorActions)) {
    throw new AccessError("forbidden");
  }

  return { rule, authority };
}

/** Register a new ordered `AccessRule` targeting a Role, Cohort, Subject, or Everyone. */
export async function tryRegisterAccessRule(
  security: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityAccessRuleRegistrationPlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions: defs, catalogue } = security;
  const plan = securityAccessRuleRegistrationPlan.parse(input);
  const actions = specActions(security, plan.spec);

  const may = async (read: ReadSession) => {
    const auth = await authorityOf(read, defs, catalogue, context.actorId);
    return !!auth && withinCeiling(auth, actions);
  };

  return runSecurityCommand(
    security,
    context,
    {
      permission: securityConfigure,
      command: "security.rules.register",
      key,
      input: plan,
      checkInput: may,
      checkResult: async (read, id) =>
        !!(await findLive(read, id, defs.accessRule)) && (await may(read)),
    },
    async (session) => {
      const target = await resolveTarget(session, defs, plan);
      const { authority } = await openLockedWrite(session, defs, catalogue, {
        actor: context.actorId,
        targets: [target],
      });

      if (!withinCeiling(authority, actions)) {
        throw new AccessError("forbidden");
      }

      const rule = session.create();
      rule.add(defs.accessRule);
      rule.set(defs.accessRuleSpec, plan.spec);
      rule.set(defs.version, 0);

      if (plan.spec.note !== undefined) {
        rule.set(defs.label, plan.spec.note);
      }

      rule.add(defs.appliesTo, target);
      await session.invalidateVisibility();
      return rule.id;
    },
  );
}

/** Save updated `AccessRuleSpec` on an existing ordered `AccessRule`. */
export async function trySaveAccessRule(
  security: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityAccessRuleSavePlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions: defs } = security;
  const plan = securityAccessRuleSavePlan.parse(input);
  const nextActions = specActions(security, plan.spec);
  return runSecurityCommand(
    security,
    context,
    {
      permission: securityConfigure,
      command: "security.rules.save",
      key,
      input: plan,
      checkInput: (read) =>
        checkRuleWrite(
          read,
          security,
          context.actorId,
          plan.ruleId,
          nextActions,
        ),
      checkResult: (read, id) =>
        hasSecurityAccess(read, defs, context.actorId, id, securityConfigure),
    },
    async (session) => {
      const { rule, authority } = await openRuleWrite(
        session,
        security,
        context.actorId,
        plan.ruleId,
      );

      if (!withinCeiling(authority, nextActions)) {
        throw new AccessError("forbidden");
      }

      advanceVersion(rule, defs, plan.version);
      rule.set(defs.accessRuleSpec, plan.spec);

      if (plan.spec.note !== undefined) {
        rule.set(defs.label, plan.spec.note);
      }

      await session.invalidateVisibility();
      return rule.id;
    },
  );
}

/** Archive an existing ordered `AccessRule` at its expected version. */
export async function tryRemoveAccessRule(
  security: SecurityContext,
  context: VerifiedTenantContext,
  ruleId: string,
  input: SecurityAccessRuleRemovePlan,
  key: string,
): Promise<{ id: string }> {
  const { definitions: defs } = security;
  const id = entityIdSchema.parse(ruleId);
  const plan = securityAccessRuleRemovePlan.parse(input);
  return runSecurityCommand(
    security,
    context,
    {
      permission: securityConfigure,
      command: "security.rules.remove",
      key,
      input: { ruleId: id, ...plan },
      checkInput: (read) => checkRuleWrite(read, security, context.actorId, id),
      checkResult: (read, resId) =>
        hasSecurityAccess(
          read,
          defs,
          context.actorId,
          resId,
          securityConfigure,
        ),
    },
    async (session) => {
      const { rule } = await openRuleWrite(
        session,
        security,
        context.actorId,
        id,
      );
      advanceVersion(rule, defs, plan.version);
      rule.archive();
      await session.invalidateVisibility();
      return rule.id;
    },
  );
}

async function applyReorder(
  session: Session,
  ctx: SecurityContext,
  actorId: string,
  plan: SecurityAccessRuleReorderPlan,
): Promise<string> {
  const { definitions: defs, catalogue } = ctx;
  const byId = new Map<string, SessionEntity>();

  for (const item of plan.items) {
    byId.set(
      item.ruleId,
      await requireLive(session, item.ruleId, defs.accessRule),
    );
  }

  const targets = [...byId.values()].sort((a, b) => cmp(a.id, b.id));
  const { authority } = await openLockedWrite(session, defs, catalogue, {
    actor: actorId,
    targets,
  });

  for (const item of plan.items) {
    const rule = byId.get(item.ruleId);

    if (!rule || !rule.has(defs.accessRule) || rule.isArchived) {
      throw new AccessError("not_found");
    }

    if (
      !authority.superuser &&
      !(await session.hasResourceAccess(rule.id, securityConfigure))
    ) {
      throw new AccessError("forbidden");
    }

    const prior = accessRuleSpecOf(rule, defs);

    if (!prior) {
      throw new AccessError("not_found");
    }

    if (
      !withinCeiling(
        authority,
        matchingCatalogueActions(catalogue, [prior.scope], prior.verbs),
      )
    ) {
      throw new AccessError("forbidden");
    }

    advanceVersion(rule, defs, item.version);
    rule.set(defs.accessRuleSpec, { ...prior, priority: item.priority });
  }

  await session.invalidateVisibility();
  return plan.items[0]?.ruleId ?? "";
}

/** Atomically reorder priorities across multiple `AccessRule` entities. */
export async function tryReorderAccessRules(
  security: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityAccessRuleReorderPlan,
  key: string,
): Promise<{ ids: string[] }> {
  const { definitions: defs, catalogue } = security;
  const plan = securityAccessRuleReorderPlan.parse(input);
  const may = async (read: ReadSession) =>
    !!(await authorityOf(read, defs, catalogue, context.actorId));
  await security.command(
    context,
    {
      permission: securityConfigure,
      feature: securityFeature,
      command: "security.rules.reorder",
      key,
      input: plan,
      checkInput: may,
      checkResult: may,
    },
    (session) => applyReorder(session, security, context.actorId, plan),
  );
  return { ids: plan.items.map((item) => item.ruleId) };
}
