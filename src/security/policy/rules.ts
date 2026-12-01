import type { AccessCheckStep } from "../../contracts/security";
import { matchingCatalogueActions } from "../../contracts/security-catalogue";
import type { PermissionCatalogue } from "../../contracts/security-catalogue";
import type { AccessRuleSpec } from "../../contracts/security-model";
import { pair, Wildcard } from "../../index";
import type { ReadSession } from "../../index";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction } from "../permissions";
import { accessRuleSpecOf } from "../shared/entities";
import type { EntrySource, Verdict } from "./verdict";

export type AccessRuleTargetKind = "everyone" | "cohort" | "role" | "subject";

export type LoadedAccessRule = Readonly<{
  id: string;
  key?: string;
  path?: string;
  targetKind: AccessRuleTargetKind;
  targetId: string;
  targetName?: string;
  spec: AccessRuleSpec;
}>;

export type LoadAccessRulesTargets = Readonly<{
  subjectId: string;
  everyoneRoleId?: string;
  matchedCohortIds: ReadonlySet<string>;
  activeRoleIds: ReadonlySet<string>;
}>;

export type ActionRuleEvaluation = Readonly<{
  allowed: boolean;
  decided: boolean;
  source: EntrySource;
  expiresAt?: string;
  decidedBy?: AccessCheckStep;
  steps: readonly AccessCheckStep[];
  matchedRule: boolean;
}>;

type RuleCandidate = Readonly<{
  ruleId: string;
  targetId: string;
  targetKind: AccessRuleTargetKind;
}>;

type EvalState = {
  steps: AccessCheckStep[];
  decided: boolean;
  allowed: boolean;
  source: EntrySource;
  expiresAt: string | undefined;
  winningIndex: number;
  matchedRule: boolean;
};

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Deterministic ascending order by `(priority, path ?? id)` using UTF-16 code units. */
export function sortAccessRules(
  rules: readonly LoadedAccessRule[],
): LoadedAccessRule[] {
  return [...rules].sort((left, right) => {
    if (left.spec.priority !== right.spec.priority) {
      return left.spec.priority - right.spec.priority;
    }

    return compareUtf16(left.path ?? left.id, right.path ?? right.id);
  });
}

function tierOf(kind: AccessRuleTargetKind): AccessCheckStep["tier"] {
  switch (kind) {
    case "everyone":
      return "everyoneRule";
    case "cohort":
      return "cohortRule";
    case "role":
      return "roleRule";
    case "subject":
      return "personalRule";
  }
}

function ruleMatchesAction(
  rule: LoadedAccessRule,
  action: string,
  catalogue: PermissionCatalogue | undefined,
): boolean {
  if (action === bootstrapAction) {
    return false;
  }

  if (catalogue) {
    return matchingCatalogueActions(
      catalogue,
      [rule.spec.scope],
      rule.spec.verbs,
    ).includes(action);
  }

  return (
    rule.spec.scope.kind === "action" &&
    rule.spec.scope.action === action &&
    (!rule.spec.verbs || rule.spec.verbs.length === 0)
  );
}

function targetKindFor(
  targetId: string,
  targets: LoadAccessRulesTargets,
): AccessRuleTargetKind | undefined {
  if (targetId === targets.subjectId) {
    return "subject";
  }

  if (targets.everyoneRoleId && targetId === targets.everyoneRoleId) {
    return "everyone";
  }

  if (targets.matchedCohortIds.has(targetId)) {
    return "cohort";
  }

  if (targets.activeRoleIds.has(targetId)) {
    return "role";
  }

  return undefined;
}

async function collectRuleCandidates(
  read: ReadSession,
  definitions: SecurityDefinitions,
  targets: LoadAccessRulesTargets,
): Promise<RuleCandidate[]> {
  const candidates: RuleCandidate[] = [];
  const seen = new Set<string>();
  await read
    .query([definitions.accessRule, definitions.accessRuleSpec])
    .optional(pair(definitions.appliesTo, Wildcard))
    .each((row) => {
      const target = row.target(definitions.appliesTo);

      if (!target) {
        return;
      }

      const targetKind = targetKindFor(target.id, targets);

      if (!targetKind) {
        return;
      }

      const dedupeKey = `${row.entity.id}:${target.id}`;

      if (seen.has(dedupeKey)) {
        return;
      }

      seen.add(dedupeKey);
      candidates.push({
        ruleId: row.entity.id,
        targetId: target.id,
        targetKind,
      });
    });
  return candidates;
}

/** Load every live `AccessRule` applying to `everyone`, matched cohorts, active roles, or the subject. */
export async function loadAccessRules(
  read: ReadSession,
  definitions: SecurityDefinitions,
  targets: LoadAccessRulesTargets,
): Promise<LoadedAccessRule[]> {
  const candidates = await collectRuleCandidates(read, definitions, targets);

  if (!candidates.length) {
    return [];
  }

  const allIds = new Set<string>();

  for (const candidate of candidates) {
    allIds.add(candidate.ruleId);
    allIds.add(candidate.targetId);
  }

  const loadedEntities = await read.loadMany([...allIds]);
  const loaded: LoadedAccessRule[] = [];

  for (const candidate of candidates) {
    const entity = loadedEntities.get(candidate.ruleId);
    const target = loadedEntities.get(candidate.targetId);

    if (!entity || entity.isArchived || !target || target.isArchived) {
      continue;
    }

    const spec = accessRuleSpecOf(entity, definitions);

    if (!spec) {
      continue;
    }

    const targetName =
      target.get(definitions.label) ?? target.name ?? undefined;
    loaded.push({
      id: entity.id,
      ...(entity.name ? { key: entity.name, path: entity.name } : {}),
      targetKind: candidate.targetKind,
      targetId: target.id,
      ...(targetName ? { targetName } : {}),
      spec,
    });
  }

  return loaded;
}

/** All catalogue actions matched by any non-expired rule (always excludes `security.bootstrap`). */
export function actionsCoveredByRules(
  rules: readonly LoadedAccessRule[],
  catalogue: PermissionCatalogue | undefined,
  now: string,
): Set<string> {
  const actions = new Set<string>();

  for (const rule of rules) {
    if (rule.spec.expiresAt !== undefined && rule.spec.expiresAt <= now) {
      continue;
    }

    if (catalogue) {
      for (const action of matchingCatalogueActions(
        catalogue,
        [rule.spec.scope],
        rule.spec.verbs,
      )) {
        actions.add(action);
      }
    } else if (
      rule.spec.scope.kind === "action" &&
      rule.spec.scope.action !== bootstrapAction &&
      (!rule.spec.verbs || rule.spec.verbs.length === 0)
    ) {
      actions.add(rule.spec.scope.action);
    }
  }

  return actions;
}

function buildRuleStep(
  rule: LoadedAccessRule,
  matched: boolean,
  reason: string,
): AccessCheckStep {
  return {
    tier: tierOf(rule.targetKind),
    ruleId: rule.id,
    ...(rule.key ? { ruleKey: rule.key } : {}),
    ...(rule.path ? { rulePath: rule.path } : {}),
    targetKind: rule.targetKind,
    targetId: rule.targetId,
    ...(rule.targetName ? { targetName: rule.targetName } : {}),
    effect: rule.spec.effect,
    scope: rule.spec.scope,
    matched,
    reason,
    priority: rule.spec.priority,
    ...(rule.spec.expiresAt ? { expiresAt: rule.spec.expiresAt } : {}),
    ...(rule.spec.note ? { note: rule.spec.note } : {}),
  };
}

function applyOrderedRules(
  state: EvalState,
  group: readonly LoadedAccessRule[],
  context: Readonly<{
    action: string;
    catalogue: PermissionCatalogue | undefined;
    now: string;
    entrySource: EntrySource;
  }>,
): void {
  for (const rule of sortAccessRules(group)) {
    if (
      rule.spec.expiresAt !== undefined &&
      rule.spec.expiresAt <= context.now
    ) {
      state.steps.push(buildRuleStep(rule, false, "expired"));
      continue;
    }

    if (!ruleMatchesAction(rule, context.action, context.catalogue)) {
      continue;
    }

    state.matchedRule = true;
    state.decided = true;
    state.allowed = rule.spec.effect === "allow";
    state.source = context.entrySource;
    state.expiresAt = rule.spec.expiresAt;
    state.winningIndex = state.steps.length;
    state.steps.push(
      buildRuleStep(
        rule,
        true,
        `${rule.targetKind} rule ${rule.spec.effect}s ${context.action}`,
      ),
    );
  }
}

function applyLegacyVerdict(
  state: EvalState,
  verdict: Verdict | undefined,
  step: Readonly<{
    source: EntrySource;
    tier: "roleGrant" | "personalHold";
    targetKind: "role" | "subject";
    targetId?: string;
    label: string;
    action: string;
  }>,
): void {
  if (!verdict?.decided) {
    return;
  }

  state.decided = true;
  state.allowed = verdict.allowed;
  state.source = step.source;
  state.expiresAt = verdict.expiresAt;
  state.winningIndex = state.steps.length;
  state.steps.push({
    tier: step.tier,
    targetKind: step.targetKind,
    ...(step.targetId ? { targetId: step.targetId } : {}),
    effect: verdict.allowed ? "allow" : "deny",
    matched: true,
    reason: verdict.allowed
      ? `${step.label} allows ${step.action}`
      : `${step.label} denies ${step.action}`,
    ...(verdict.expiresAt ? { expiresAt: verdict.expiresAt } : {}),
  });
}

function finalizeRuleEvaluation(state: EvalState): ActionRuleEvaluation {
  if (!state.decided) {
    state.winningIndex = state.steps.length;
    state.steps.push({
      tier: "default",
      targetKind: "system",
      effect: "deny",
      matched: true,
      deciding: true,
      reason: "default deny",
    });
  } else if (state.winningIndex >= 0) {
    const winner = state.steps[state.winningIndex];

    if (winner) {
      state.steps[state.winningIndex] = { ...winner, deciding: true };
    }
  }

  const decidedBy =
    state.winningIndex >= 0 ? state.steps[state.winningIndex] : undefined;
  return {
    allowed: state.allowed,
    decided: state.decided,
    source: state.source,
    ...(state.expiresAt ? { expiresAt: state.expiresAt } : {}),
    ...(decidedBy ? { decidedBy } : {}),
    steps: state.steps,
    matchedRule: state.matchedRule,
  };
}

/**
 * Evaluate ordered `AccessRule`s and legacy grants/holds for one action.
 * Precedence:
 * 1. `Everyone` ordered rules ascending by `(priority, path ?? id)` (later wins)
 * 2. Legacy `Role` `Grants` baseline + ordered `Cohort` & `Role` rules ascending by `(priority, path ?? id)` (later wins)
 * 3. Legacy `Subject` `Holds` + ordered `Personal` rules ascending by `(priority, path ?? id)` (later wins)
 * 4. Default deny
 */
export function evaluateAccessRulesForAction(
  params: Readonly<{
    action: string;
    catalogue: PermissionCatalogue | undefined;
    rules: readonly LoadedAccessRule[];
    now: string;
    subjectId: string;
    legacyRoleVerdict?: Verdict;
    legacyPersonalVerdict?: Verdict;
  }>,
): ActionRuleEvaluation {
  const {
    action,
    catalogue,
    rules,
    now,
    subjectId,
    legacyRoleVerdict,
    legacyPersonalVerdict,
  } = params;
  const state: EvalState = {
    steps: [],
    decided: false,
    allowed: false,
    source: "role",
    expiresAt: undefined,
    winningIndex: -1,
    matchedRule: false,
  };
  applyOrderedRules(
    state,
    rules.filter((rule) => rule.targetKind === "everyone"),
    { action, catalogue, now, entrySource: "role" },
  );
  applyLegacyVerdict(state, legacyRoleVerdict, {
    source: "role",
    tier: "roleGrant",
    targetKind: "role",
    label: "role grant",
    action,
  });
  applyOrderedRules(
    state,
    rules.filter(
      (rule) => rule.targetKind === "cohort" || rule.targetKind === "role",
    ),
    { action, catalogue, now, entrySource: "role" },
  );
  applyLegacyVerdict(state, legacyPersonalVerdict, {
    source: "personal",
    tier: "personalHold",
    targetKind: "subject",
    targetId: subjectId,
    label: "personal hold",
    action,
  });
  applyOrderedRules(
    state,
    rules.filter((rule) => rule.targetKind === "subject"),
    { action, catalogue, now, entrySource: "personal" },
  );
  return finalizeRuleEvaluation(state);
}
