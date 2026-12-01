import type {
  AccessCheckResult,
  AccessCheckStep,
} from "../../contracts/security";
import type {
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
} from "../../index";
import type {
  SecurityDefinitions,
  SecurityFacts,
  SecurityRules,
} from "../data";
import { bootstrapAction } from "../permissions";
import {
  effectiveSubjectState,
  findSubject,
  subjectScheduleOf,
  subjectStateOf,
} from "../shared/entities";
import { declaredActions, superuserRoleOf } from "../shared/superuser";
import { addPersonalEntries, addRoleEntries, Ledger, routesOf } from "./ledger";
import { loadEdgeValues, loadPermissionActions, loadRoleGrants } from "./read";
import { resolveSubjectRoles } from "./roles";
import type { ResolvedSubjectRoles } from "./roles";
import { evaluateAccessRulesForAction, loadAccessRules } from "./rules";
import type { LoadedAccessRule } from "./rules";
import { decideAction } from "./verdict";

export type ExplainAccessCheckParams = Readonly<{
  definitions: SecurityDefinitions;
  actor: string;
  action: string;
  catalogue?: PermissionCatalogue;
  factsOverride?: SecurityFacts;
  at?: string | Date;
  proposals?: ReadonlyMap<string, SecurityRules>;
  permanentOnly?: boolean;
}>;

export type PreparedSubject = Readonly<{
  resolved: ResolvedSubjectRoles;
  ledger: Ledger;
  rules: readonly LoadedAccessRule[];
}>;

function buildLegacyRoutes(
  directRoles: readonly string[],
  resolved: ResolvedSubjectRoles,
) {
  const optedOutSet = new Set(resolved.optedOutRoleIds);
  const directSet = new Set(directRoles);
  const legacyRoutes = routesOf(
    directRoles,
    resolved.directAssignments,
    resolved.includedCohorts.map((cohort) => ({
      ...cohort,
      roleIds: cohort.roleIds.filter((roleId) => !optedOutSet.has(roleId)),
    })),
  );
  const coveredRouteRoles = new Set(legacyRoutes.map((route) => route.roleId));

  for (const activeRole of resolved.activeRoles) {
    if (
      !coveredRouteRoles.has(activeRole.roleId) &&
      !directSet.has(activeRole.roleId)
    ) {
      legacyRoutes.push({
        roleId: activeRole.roleId,
        path: {
          roleId: activeRole.roleId,
          includedBy: activeRole.includedBy,
        },
      });
      coveredRouteRoles.add(activeRole.roleId);
    }
  }

  return legacyRoutes;
}

export async function prepareActiveSubject(
  read: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
  input: Readonly<{
    now: string;
    proposals?: ReadonlyMap<string, SecurityRules>;
    factsOverride?: SecurityFacts;
  }>,
): Promise<PreparedSubject> {
  const resolved = await resolveSubjectRoles(read, definitions, {
    subject,
    at: input.now,
    ...(input.proposals ? { proposals: input.proposals } : {}),
    ...(input.factsOverride ? { factsOverride: input.factsOverride } : {}),
  });
  const directRoles = [...subject.targets(definitions.receives)];
  const holds = [...subject.targets(definitions.holds)];
  const legacyRoutes = buildLegacyRoutes(directRoles, resolved);
  const roles = await loadRoleGrants(
    read,
    definitions,
    new Set(legacyRoutes.map((route) => route.roleId)),
  );
  const grants = await loadEdgeValues(
    read,
    definitions.grant,
    new Map([[subject.id, holds], ...roles.grantIds]),
    new Map([[subject.id, subject], ...roles.roles]),
  );
  const actions = await loadPermissionActions(
    read,
    definitions,
    new Set([...roles.permissionIds, ...holds]),
  );
  const ledger = new Ledger();

  for (const route of legacyRoutes) {
    const granted = roles.grantIds.get(route.roleId);

    if (granted) {
      addRoleEntries(
        ledger,
        route,
        granted,
        grants.get(route.roleId) ?? new Map(),
        actions,
      );
    }
  }

  addPersonalEntries(
    ledger,
    holds,
    grants.get(subject.id) ?? new Map(),
    actions,
  );
  const activeRoleIds = new Set(
    resolved.activeRoles
      .map((role) => role.roleId)
      .filter((id) => id !== resolved.everyoneRoleId),
  );
  const rules = await loadAccessRules(read, definitions, {
    subjectId: subject.id,
    ...(resolved.everyoneRoleId
      ? { everyoneRoleId: resolved.everyoneRoleId }
      : {}),
    matchedCohortIds: new Set(resolved.matchedCohortIds),
    activeRoleIds,
  });
  return { resolved, ledger, rules };
}

export function legacyVerdictsFor(
  ledger: Ledger,
  action: string,
  now: string,
  permanentOnly: boolean,
) {
  const collected = ledger.byAction.get(action);

  if (!collected) {
    return { role: undefined, personal: undefined };
  }

  const roleEntries = collected.entries.filter(
    (entry) => entry.source === "role",
  );
  const personalEntries = collected.entries.filter(
    (entry) => entry.source === "personal",
  );
  const role =
    roleEntries.length || collected.blockedBy === "role"
      ? decideAction(
          roleEntries,
          collected.blockedBy === "role" ? "role" : undefined,
          now,
          permanentOnly,
        )
      : undefined;
  const personal =
    personalEntries.length || collected.blockedBy === "personal"
      ? decideAction(
          personalEntries,
          collected.blockedBy === "personal" ? "personal" : undefined,
          now,
          permanentOnly,
        )
      : undefined;
  return { role, personal };
}

function inactiveAccessCheckResult(
  actor: string,
  action: string,
  state: AccessCheckResult["state"],
  evaluatedAt: string,
): AccessCheckResult {
  const step: AccessCheckStep = {
    tier: "default",
    targetKind: "system",
    effect: "deny",
    matched: true,
    deciding: true,
    reason: `subject is ${state}`,
  };
  return {
    actor,
    action,
    allowed: false,
    state,
    decidedBy: step,
    steps: [step],
    evaluatedAt,
  };
}

function superuserAccessCheckResult(
  params: Readonly<{
    actor: string;
    action: string;
    superuserRole: string;
    catalogue?: PermissionCatalogue;
    evaluatedAt: string;
  }>,
): AccessCheckResult {
  const { actor, action, superuserRole, catalogue, evaluatedAt } = params;
  const allowed =
    action !== bootstrapAction &&
    (catalogue ? declaredActions(catalogue).has(action) : true);
  const step: AccessCheckStep = {
    tier: "superuser",
    targetKind: "system",
    targetId: superuserRole,
    effect: allowed ? "allow" : "deny",
    matched: true,
    deciding: true,
    reason: allowed
      ? "active superuser allows declared action"
      : "action is not a declared non-bootstrap action",
  };
  return {
    actor,
    action,
    allowed,
    state: "active",
    decidedBy: step,
    steps: [step],
    evaluatedAt,
  };
}

/**
 * Explain why one Subject is allowed or denied one Action, returning an `AccessCheckResult`
 * using the exact same evaluator as `explainPermissions`.
 */
export async function explainAccessCheck(
  read: ReadSession,
  params: ExplainAccessCheckParams,
): Promise<AccessCheckResult> {
  const { definitions, actor, action, catalogue, factsOverride, proposals } =
    params;
  const now =
    params.at instanceof Date
      ? params.at.toISOString()
      : (params.at ?? new Date().toISOString());
  const subject = await findSubject(read, definitions, actor);
  const storedState = subject
    ? subjectStateOf(subject, definitions)
    : undefined;
  const schedule = subject ? subjectScheduleOf(subject, definitions) : {};
  const state = effectiveSubjectState(storedState, schedule, now);

  if (!subject || state !== "active") {
    return inactiveAccessCheckResult(actor, action, state, now);
  }

  const superuserRole = await superuserRoleOf(read, definitions, subject, now);

  if (superuserRole) {
    return superuserAccessCheckResult({
      actor,
      action,
      superuserRole,
      ...(catalogue ? { catalogue } : {}),
      evaluatedAt: now,
    });
  }

  const { ledger, rules } = await prepareActiveSubject(
    read,
    definitions,
    subject,
    {
      now,
      ...(proposals ? { proposals } : {}),
      ...(factsOverride ? { factsOverride } : {}),
    },
  );
  const legacy = legacyVerdictsFor(
    ledger,
    action,
    now,
    params.permanentOnly ?? false,
  );
  const evaluated = evaluateAccessRulesForAction({
    action,
    catalogue,
    rules,
    now,
    subjectId: subject.id,
    ...(legacy.role ? { legacyRoleVerdict: legacy.role } : {}),
    ...(legacy.personal ? { legacyPersonalVerdict: legacy.personal } : {}),
  });
  return {
    actor,
    action,
    allowed: evaluated.allowed,
    state: "active",
    ...(evaluated.decidedBy ? { decidedBy: evaluated.decidedBy } : {}),
    steps: [...evaluated.steps],
    evaluatedAt: now,
  };
}
