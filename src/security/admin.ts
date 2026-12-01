import type { VerifiedTenantContext } from "../contracts/context";
import type {
  SecurityPreviewPlan,
  SecuritySuspensionPlan,
} from "../contracts/security";
import type {
  SecurityApprovalDecisionPlan,
  SecurityOptInRequestPlan,
  SecurityOptOutPlan,
} from "../contracts/security-choices";
import type {
  SecurityAccessCheckPlan,
  SecurityAuditQuery,
  SecurityFactsSavePlan,
  SecurityHypotheticalPreviewPlan,
  SecuritySearchQuery,
} from "../contracts/security-discovery";
import type { SecurityListPage } from "../contracts/security-read";
import type {
  SecurityAccessRuleRegistrationPlan,
  SecurityAccessRuleRemovePlan,
  SecurityAccessRuleReorderPlan,
  SecurityAccessRuleSavePlan,
} from "../contracts/security-rules";
import type { SecuritySubjectPage } from "../contracts/security-subjects";
import { buildAssignmentCommands } from "./commands/assignments";
import { tryQueryAudit } from "./commands/audit";
import { buildBootstrapCommands } from "./commands/bootstrap";
import { queryCatalogue } from "./commands/catalogue";
import {
  tryDecideOptInApproval,
  tryQueryChoices,
  tryRecordOptOut,
  tryRequestOptIn,
} from "./commands/choices";
import type { SecurityChoiceQuery } from "./commands/choices";
import { buildCohortCommands } from "./commands/cohorts";
import { buildDelegationCommands } from "./commands/delegation";
import {
  tryReadCohortDetail,
  tryReadRoleDetail,
  tryReadSubjectDetail,
} from "./commands/detail";
import {
  tryPreviewHypothetical,
  tryQueryAttention,
  trySearchSecurity,
} from "./commands/discovery";
import { trySaveSubjectFacts } from "./commands/facts";
import { buildHoldCommands } from "./commands/holds";
import { tryInspectSelf } from "./commands/me";
import { tryCheckAccess, tryReadModuleAccess } from "./commands/module-access";
import type { ModuleAccessQuery } from "./commands/module-access";
import {
  explain,
  queryCohorts,
  queryHolders,
  queryRoles,
  querySubjects,
} from "./commands/read";
import { buildRoleCommands } from "./commands/roles";
import {
  tryQueryAccessRules,
  tryRegisterAccessRule,
  tryRemoveAccessRule,
  tryReorderAccessRules,
  trySaveAccessRule,
} from "./commands/rules";
import type { SecurityAccessRuleQuery } from "./commands/rules";
import { buildSubjectCommands } from "./commands/subjects";
import { trySuspendSubject } from "./commands/suspension";
import type { SecurityContext } from "./shared/types";

function buildRuleFeature(ctx: SecurityContext) {
  return Object.freeze({
    tryRegister: (
      context: VerifiedTenantContext,
      input: SecurityAccessRuleRegistrationPlan,
      key: string,
    ) => tryRegisterAccessRule(ctx, context, input, key),
    trySave: (
      context: VerifiedTenantContext,
      input: SecurityAccessRuleSavePlan,
      key: string,
    ) => trySaveAccessRule(ctx, context, input, key),
    tryRemove: (
      context: VerifiedTenantContext,
      ruleId: string,
      input: SecurityAccessRuleRemovePlan,
      key: string,
    ) => tryRemoveAccessRule(ctx, context, ruleId, input, key),
    tryReorder: (
      context: VerifiedTenantContext,
      input: SecurityAccessRuleReorderPlan,
      key: string,
    ) => tryReorderAccessRules(ctx, context, input, key),
    tryQuery: (
      context: VerifiedTenantContext,
      query?: SecurityAccessRuleQuery,
    ) => tryQueryAccessRules(ctx, context, query),
  });
}

function buildChoiceFeature(ctx: SecurityContext) {
  return Object.freeze({
    tryRequestOptIn: (
      context: VerifiedTenantContext,
      actor: string,
      input: SecurityOptInRequestPlan,
      key: string,
    ) => tryRequestOptIn(ctx, context, actor, input, key),
    tryRecordOptOut: (
      context: VerifiedTenantContext,
      actor: string,
      input: SecurityOptOutPlan,
      key: string,
    ) => tryRecordOptOut(ctx, context, actor, input, key),
    tryDecideApproval: (
      context: VerifiedTenantContext,
      target: Readonly<{ actor: string; roleId: string }>,
      input: SecurityApprovalDecisionPlan,
      key: string,
    ) => tryDecideOptInApproval(ctx, context, target, input, key),
    tryQuery: (context: VerifiedTenantContext, query?: SecurityChoiceQuery) =>
      tryQueryChoices(ctx, context, query),
  });
}

function buildDiscoveryFeature(ctx: SecurityContext) {
  return {
    me: Object.freeze({
      tryInspect: (context: VerifiedTenantContext) =>
        tryInspectSelf(ctx, context),
    }),
    access: Object.freeze({
      tryCheck: (
        context: VerifiedTenantContext,
        plan: SecurityAccessCheckPlan,
      ) => tryCheckAccess(ctx, context, plan),
    }),
    modules: Object.freeze({
      tryRead: (context: VerifiedTenantContext, query: ModuleAccessQuery) =>
        tryReadModuleAccess(ctx, context, query),
    }),
    attention: Object.freeze({
      tryQuery: (context: VerifiedTenantContext) =>
        tryQueryAttention(ctx, context),
    }),
    search: Object.freeze({
      tryQuery: (context: VerifiedTenantContext, input: SecuritySearchQuery) =>
        trySearchSecurity(ctx, context, input),
    }),
    preview: Object.freeze({
      tryHypothetical: (
        context: VerifiedTenantContext,
        input: SecurityHypotheticalPreviewPlan,
      ) => tryPreviewHypothetical(ctx, context, input),
    }),
    audit: Object.freeze({
      tryQuery: (context: VerifiedTenantContext, input?: SecurityAuditQuery) =>
        tryQueryAudit(ctx, context, input),
    }),
  };
}

/**
 * The security feature: nested fluent namespaces for subjects, roles, cohorts, assignments, holds,
 * delegations, rules, choices, discovery, catalogue, holders, maintenance, and bootstrap. Every
 * write is an authorized, idempotent `ctx.command`.
 * @param ctx - The slice context `setup` received.
 * @returns The commands and reads the routes call.
 */
export function buildSecurityFeature(ctx: SecurityContext) {
  const subjects = buildSubjectCommands(ctx);
  const roles = buildRoleCommands(ctx);
  const cohorts = buildCohortCommands(ctx);
  const assignments = buildAssignmentCommands(ctx);
  const holds = buildHoldCommands(ctx);
  const delegations = buildDelegationCommands(ctx);
  const bootstrap = buildBootstrapCommands(ctx);

  return Object.freeze({
    subjects: Object.freeze({
      trySave: subjects.trySave,
      trySaveFacts: (
        context: VerifiedTenantContext,
        rawActor: string,
        input: SecurityFactsSavePlan,
        key: string,
      ) => trySaveSubjectFacts(ctx, context, rawActor, input, key),
      tryRead: (context: VerifiedTenantContext, rawActor: string) =>
        tryReadSubjectDetail(ctx, context, rawActor),
      tryQuery: (
        context: VerifiedTenantContext,
        input: SecuritySubjectPage = {},
      ) => querySubjects(ctx, context, input),
      tryExplain: (context: VerifiedTenantContext, rawActor: string) =>
        explain(ctx, context, rawActor),
      tryPreview: (
        context: VerifiedTenantContext,
        rawActor: string,
        proposed: SecurityPreviewPlan,
      ) => explain(ctx, context, rawActor, proposed),
      trySuspend: (
        context: VerifiedTenantContext,
        input: SecuritySuspensionPlan,
        key: string,
      ) => trySuspendSubject(ctx, context, input, key),
      tryOffboard: subjects.tryOffboard,
    }),
    roles: Object.freeze({
      tryRegister: roles.tryRegister,
      trySave: roles.trySave,
      tryRead: (context: VerifiedTenantContext, rawRoleId: string) =>
        tryReadRoleDetail(ctx, context, rawRoleId),
      tryQuery: (context: VerifiedTenantContext, input?: SecurityListPage) =>
        queryRoles(ctx, context, input),
    }),
    cohorts: Object.freeze({
      tryRegister: cohorts.tryRegister,
      trySave: cohorts.trySave,
      tryRead: (context: VerifiedTenantContext, rawCohortId: string) =>
        tryReadCohortDetail(ctx, context, rawCohortId),
      tryQuery: (context: VerifiedTenantContext, input?: SecurityListPage) =>
        queryCohorts(ctx, context, input),
    }),
    assignments: Object.freeze(assignments),
    holds: Object.freeze(holds),
    delegations: Object.freeze(delegations),
    rules: buildRuleFeature(ctx),
    choices: buildChoiceFeature(ctx),
    ...buildDiscoveryFeature(ctx),
    catalogue: Object.freeze({
      tryQuery: (context: VerifiedTenantContext) =>
        queryCatalogue(ctx, context),
    }),
    holders: Object.freeze({
      tryQuery: (
        context: VerifiedTenantContext,
        action: string,
        input?: SecurityListPage,
      ) => queryHolders(ctx, context, action, input),
    }),
    maintenance: Object.freeze({
      tryRepair: bootstrap.tryRepair,
    }),
    bootstrap: Object.freeze({
      tryGenerateSeed: bootstrap.tryGenerateSeed,
    }),
  });
}

export type SecurityFeature = ReturnType<typeof buildSecurityFeature>;
