import { securityFactKinds } from "../../contracts/security";
import { evaluate, ruleOutcome } from "../../rules";
import type { Rule } from "../../rules";
import { pair, Wildcard } from "../../index";
import type { ReadSession } from "../../index";
import type {
  SecurityDefinitions,
  SecurityFactField,
  SecurityFacts,
  SecurityRules,
} from "../data";

/** One route from a Subject to a role: directly (`cohortId` absent) or through an included cohort. */
export type Path = Readonly<{
  roleId: string;
  cohortId?: string;
  includedBy: readonly string[];
}>;
export type CohortExplanation = Readonly<{
  cohortId: string;
  included: boolean;
  includedBy: readonly string[];
  excludedBy: readonly string[];
  unresolvedBy: readonly string[];
}>;

/** Stored rules as engine rules: each criterion compares in the type its fact field declares. */
export function cohortRules(rules: SecurityRules): Rule<SecurityFactField>[] {
  return rules.map(({ key, criteria, ...rule }) => ({
    id: key,
    ...rule,
    criteria: [
      withKind(criteria[0]),
      ...criteria.slice(1).map((entry) => withKind(entry)),
    ],
  }));
}

function withKind(criterion: SecurityRules[number]["criteria"][number]) {
  return { ...criterion, kind: securityFactKinds[criterion.field] };
}

/**
 * Evaluate a cohort's rules for one subject's facts. Any matching exclude defeats every include, so
 * rule order carries no meaning.
 */
export function evaluateSecurityCohort(
  facts: SecurityFacts,
  stored: SecurityRules,
) {
  const rules = cohortRules(stored);
  const outcome = evaluate(facts, rules);
  const unresolvedBy = rules
    .filter(
      (rule) =>
        rule.then === "exclude" && ruleOutcome(facts, rule) === "unresolved",
    )
    .map((rule) => rule.id);
  return {
    ...outcome,
    included: outcome.included && !unresolvedBy.length,
    unresolvedBy,
  };
}

export type Cohorts = Readonly<{
  policies: ReadonlyMap<string, SecurityRules | undefined>;
  roleIds: ReadonlyMap<string, readonly string[]>;
}>;

/** Every cohort with its stored rules and the roles it assigns, in one query over the cohort tag. */
export async function loadCohorts(
  read: ReadSession,
  definitions: SecurityDefinitions,
): Promise<Cohorts> {
  const policies = new Map<string, SecurityRules | undefined>();
  const roleIds = new Map<string, string[]>();
  await read
    .query([definitions.cohort])
    .optional(definitions.policy)
    .optional(pair(definitions.assigns, Wildcard))
    .each((row) => {
      if (!policies.has(row.entity.id)) {
        policies.set(row.entity.id, row.get(definitions.policy));
        roleIds.set(row.entity.id, []);
      }

      const assignedRole = row.target(definitions.assigns);

      if (assignedRole) {
        roleIds.get(row.entity.id)?.push(assignedRole.id);
      }
    });
  return { policies, roleIds };
}

export type IncludedCohort = Readonly<{
  cohortId: string;
  includedBy: readonly string[];
  roleIds: readonly string[];
}>;

/** Evaluate every cohort against the facts; a proposed rule set replaces the stored one for its cohort. */
export function evaluateCohorts(
  facts: SecurityFacts,
  cohorts: Cohorts,
  proposals: ReadonlyMap<string, SecurityRules> | undefined,
) {
  const explained: CohortExplanation[] = [];
  const included: IncludedCohort[] = [];

  for (const [cohortId, policy] of cohorts.policies) {
    const rules = proposals?.get(cohortId) ?? policy ?? [];
    const explanation = evaluateSecurityCohort(facts, rules);
    explained.push({ cohortId, ...explanation });

    if (explanation.included) {
      included.push({
        cohortId,
        includedBy: explanation.includedBy,
        roleIds: cohorts.roleIds.get(cohortId) ?? [],
      });
    }
  }

  return { explained, included };
}
