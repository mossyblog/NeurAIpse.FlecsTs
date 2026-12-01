import { InvariantError } from "../../index";
import type {
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
} from "../../index";
import type { SecurityDefinitions, SecurityRules } from "../data";
import { bootstrapAction } from "../permissions";
import {
  effectiveSubjectState,
  findSubject,
  subjectScheduleOf,
  subjectStateOf,
} from "../shared/entities";
import { declaredActions, superuserRoleOf } from "../shared/superuser";
import { evaluateCohorts, loadCohorts } from "./cohorts";
import type { CohortExplanation, Path } from "./cohorts";
import { legacyVerdictsFor, prepareActiveSubject } from "./explain";
import { decision, settle } from "./ledger";
import type { ResolveOptions, SecurityDecision } from "./ledger";
import { actionsCoveredByRules, evaluateAccessRulesForAction } from "./rules";
import { effectOf } from "./verdict";
import type { ActionEffect } from "./verdict";

export type { ActionEffect } from "./verdict";
export type { CohortExplanation, Path } from "./cohorts";
export type {
  EligibleOptInRole,
  ResolvedRole,
  ResolvedSubjectRoles,
  RoleProvenance,
} from "./roles";
export { resolveSubjectRoles } from "./roles";
export { explainAccessCheck } from "./explain";
export type { ExplainAccessCheckParams } from "./explain";
export { findSubject } from "../shared/entities";
export type {
  ResolutionError,
  ResolveOptions,
  SecurityDecision,
} from "./ledger";

/**
 * The decision of a Superuser (spec 5.6 step 2, D-1): every declared action, through the path `{role: superuser}`.
 */
function superuserDecision(
  cohorts: readonly CohortExplanation[],
  roleId: string,
  catalogue: PermissionCatalogue | undefined,
): SecurityDecision {
  if (!catalogue) {
    throw new InvariantError("superuser resolution needs the catalogue");
  }

  return decision(
    "active",
    cohorts,
    new Map(
      [...declaredActions(catalogue)].map(
        (action): [string, readonly Path[]] => [
          action,
          [{ roleId, includedBy: [] }],
        ],
      ),
    ),
  );
}

/** Collect role, personal, and ordered AccessRule grants for an active non-superuser Subject. */
async function resolveActiveSubject(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
  input: Readonly<{
    now: string;
    proposals?: ReadonlyMap<string, SecurityRules>;
    options: ResolveOptions;
  }>,
): Promise<SecurityDecision> {
  const { now, proposals, options } = input;
  const { resolved, ledger, rules } = await prepareActiveSubject(
    read,
    definitions,
    subject,
    { now, ...(proposals ? { proposals } : {}) },
  );
  const base = settle("active", resolved.cohorts, ledger, options);

  if (!rules.length) {
    return base;
  }

  const permissions = new Map<string, readonly Path[]>(base.permissions);
  const effects = new Map<string, ActionEffect>(base.effects ?? []);
  const candidateActions = new Set<string>([
    ...ledger.byAction.keys(),
    ...actionsCoveredByRules(rules, options.catalogue, now),
  ]);
  const permanentOnly = options.permanentOnly ?? false;

  for (const action of candidateActions) {
    if (action === bootstrapAction) {
      continue;
    }

    const legacy = legacyVerdictsFor(ledger, action, now, permanentOnly);
    const evaluated = evaluateAccessRulesForAction({
      action,
      catalogue: options.catalogue,
      rules,
      now,
      subjectId: subject.id,
      ...(legacy.role ? { legacyRoleVerdict: legacy.role } : {}),
      ...(legacy.personal ? { legacyPersonalVerdict: legacy.personal } : {}),
    });

    if (!evaluated.matchedRule) {
      continue;
    }

    if (evaluated.allowed) {
      permissions.set(action, permissions.get(action) ?? []);
    } else {
      permissions.delete(action);
    }

    const effect = effectOf({
      allowed: evaluated.allowed,
      decided: evaluated.decided,
      source: evaluated.source,
      ...(evaluated.expiresAt ? { expiresAt: evaluated.expiresAt } : {}),
      paths: [],
    });

    if (effect) {
      effects.set(action, effect);
    } else {
      effects.delete(action);
    }
  }

  return decision(
    "active",
    resolved.cohorts,
    permissions,
    effects,
    base.errors,
  );
}

/**
 * Resolve every action the Subject may take (spec §5.6).
 */
export async function explainPermissions(
  read: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
  proposals?: ReadonlyMap<string, SecurityRules>,
  options: ResolveOptions = {},
): Promise<SecurityDecision> {
  const now = (options.now ?? new Date()).toISOString();
  const subject = await findSubject(read, definitions, actor);
  const storedState = subject
    ? subjectStateOf(subject, definitions)
    : undefined;
  const schedule = subject ? subjectScheduleOf(subject, definitions) : {};
  const state = effectiveSubjectState(storedState, schedule, now);

  if (!subject || state === "unresolved") {
    return decision("unresolved", [], new Map());
  }

  if (state !== "active") {
    const { explained: cohorts } = evaluateCohorts(
      subject.get(definitions.facts) ?? {},
      await loadCohorts(read, definitions),
      proposals,
    );
    return decision(state, cohorts, new Map());
  }

  const superuserRole = await superuserRoleOf(read, definitions, subject, now);

  if (superuserRole) {
    const { explained: cohorts } = evaluateCohorts(
      subject.get(definitions.facts) ?? {},
      await loadCohorts(read, definitions),
      proposals,
    );
    return superuserDecision(cohorts, superuserRole, options.catalogue);
  }

  return resolveActiveSubject(read, definitions, subject, {
    now,
    ...(proposals ? { proposals } : {}),
    options,
  });
}

/** The managed-policy check: whether the actor's Subject may take `permission` now. */
export function buildSecurityResolver(
  definitions: SecurityDefinitions,
  catalogue?: PermissionCatalogue,
) {
  return async (
    read: ReadSession,
    context: { actorId: string },
    permission: string,
  ) =>
    (
      await explainPermissions(
        read,
        definitions,
        context.actorId,
        undefined,
        catalogue ? { catalogue } : {},
      )
    ).permissions.has(permission);
}
