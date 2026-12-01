import type { ActionEffect, Path, SecurityDecision } from "../policy/resolve";

/** The wire form of one allowed action of a decision: its effect, source and expiry, and the paths that allow it. */
export function wirePermission(
  paths: readonly Path[],
  effect: ActionEffect | undefined,
) {
  return {
    ...effect,
    paths: paths.map((path) => ({
      roleId: path.roleId,
      ...(path.cohortId === undefined ? {} : { cohortId: path.cohortId }),
      includedBy: [...path.includedBy],
    })),
  };
}

/** The refused actions that left a trace: the effects of actions that are not among the permissions. */
function denied(decision: SecurityDecision) {
  return [...(decision.effects ?? [])]
    .filter(([action]) => !decision.permissions.has(action))
    .map(([action, effect]) => ({
      action,
      effect: "deny" as const,
      source: effect.source,
      ...(effect.expiresAt === undefined
        ? {}
        : { expiresAt: effect.expiresAt }),
    }));
}

/**
 * The wire form of a decision: the permission map becomes an array of plain, mutable records. The additive fields
 * (`effect`, `source`, `expiresAt`, `denied`, `errors`) appear only when the decision carries them.
 */
export function wireDecision(decision: SecurityDecision) {
  const effects = decision.effects ?? new Map();
  const refused = denied(decision);
  return {
    state: decision.state,
    cohorts: decision.cohorts.map((cohort) => ({
      cohortId: cohort.cohortId,
      included: cohort.included,
      includedBy: [...cohort.includedBy],
      excludedBy: [...cohort.excludedBy],
      unresolvedBy: [...cohort.unresolvedBy],
    })),
    permissions: [...decision.permissions].map(([action, paths]) => ({
      action,
      ...wirePermission(paths, effects.get(action)),
    })),
    ...(refused.length ? { denied: refused } : {}),
    ...(decision.errors?.length
      ? { errors: decision.errors.map((error) => ({ ...error })) }
      : {}),
  };
}
