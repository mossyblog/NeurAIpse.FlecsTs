import { resolveAssignment } from "../../contracts/security-model";
import type { Assignment } from "../../contracts/security-model";
import { ruleOutcome } from "../../rules";
import type { ReadSession, ReadSessionEntity } from "../../index";
import { securitySuperuserRolePath } from "../data";
import type {
  SecurityDefinitions,
  SecurityFacts,
  SecurityRules,
} from "../data";
import {
  findEveryoneRole,
  parseCohortAssignment,
  rolePolicyOf,
} from "../shared/entities";
import { cohortRules, evaluateCohorts, loadCohorts } from "./cohorts";
import type { CohortExplanation, Cohorts, IncludedCohort } from "./cohorts";
import { loadEdgeValues, malformed } from "./read";
import type { EdgeValues } from "./read";

export type RoleProvenance =
  | "manual"
  | "cohort"
  | "rolePolicy"
  | "optIn"
  | "everyone";

export type ResolvedRole = Readonly<{
  roleId: string;
  provenance: readonly RoleProvenance[];
  cohortIds: readonly string[];
  includedBy: readonly string[];
}>;

export type EligibleOptInRole = Readonly<{
  roleId: string;
  approvalRequired: boolean;
  cohortIds: readonly string[];
}>;

export type ResolveSubjectRolesParams = Readonly<{
  subject: ReadSessionEntity;
  factsOverride?: SecurityFacts;
  at?: string;
  proposals?: ReadonlyMap<string, SecurityRules>;
  cohorts?: Cohorts;
}>;

export type ResolvedSubjectRoles = Readonly<{
  cohorts: readonly CohortExplanation[];
  includedCohorts: readonly IncludedCohort[];
  matchedCohortIds: readonly string[];
  activeRoles: readonly ResolvedRole[];
  eligibleOptInRoles: readonly EligibleOptInRole[];
  pendingOptInRoleIds: readonly string[];
  optedOutRoleIds: readonly string[];
  directAssignments: EdgeValues<Assignment>;
  everyoneRoleId?: string;
}>;

type RoleAccumulator = {
  provenance: Set<RoleProvenance>;
  cohortIds: Set<string>;
  includedBy: Set<string>;
};

type EligibleEntry = {
  approvalRequired: boolean;
  cohortIds: Set<string>;
};

function addRoleGrant(
  active: Map<string, RoleAccumulator>,
  roleId: string,
  provenance: RoleProvenance,
  cohort?: IncludedCohort,
): void {
  let acc = active.get(roleId);

  if (!acc) {
    acc = {
      provenance: new Set(),
      cohortIds: new Set(),
      includedBy: new Set(),
    };
    active.set(roleId, acc);
  }

  acc.provenance.add(provenance);

  if (cohort) {
    acc.cohortIds.add(cohort.cohortId);

    for (const key of cohort.includedBy) {
      acc.includedBy.add(key);
    }
  }
}

function matchesAnyRule(facts: SecurityFacts, stored: SecurityRules): boolean {
  return cohortRules(stored).some(
    (rule) => ruleOutcome(facts, rule) === "matches",
  );
}

function matchesOrUnresolved(
  facts: SecurityFacts,
  stored: SecurityRules,
): boolean {
  return cohortRules(stored).some((rule) => {
    const outcome = ruleOutcome(facts, rule);
    return outcome === "matches" || outcome === "unresolved";
  });
}

function collectDirectEdges(
  directRoles: readonly string[],
  assignments: EdgeValues<Assignment>,
  now: string,
) {
  const active = new Map<string, RoleAccumulator>();
  const optedOut = new Set<string>();
  const pendingOptIn = new Set<string>();
  const approvedOptIn = new Set<string>();

  for (const roleId of directRoles) {
    const stored = assignments.get(roleId);

    if (stored === malformed) {
      continue;
    }

    const assignment = resolveAssignment(stored);
    const unexpired =
      assignment.expiresAt === undefined || assignment.expiresAt > now;

    if (!assignment.enabled || !unexpired) {
      continue;
    }

    if (assignment.choice === "optOut") {
      optedOut.add(roleId);
      continue;
    }

    if (assignment.choice === "optIn") {
      if (assignment.approval === "pending") {
        pendingOptIn.add(roleId);
      } else if (
        assignment.approval === "approved" ||
        assignment.approval === "notRequired" ||
        assignment.approval === undefined
      ) {
        approvedOptIn.add(roleId);
      }

      continue;
    }

    if (assignment.kind === "manual") {
      addRoleGrant(active, roleId, "manual");
    }
  }

  return { active, optedOut, pendingOptIn, approvedOptIn };
}

function applyCohortAssignments(
  included: readonly IncludedCohort[],
  cohortAssignments: ReadonlyMap<string, EdgeValues<unknown>>,
  state: Readonly<{
    systemRoleIds: ReadonlySet<string>;
    active: Map<string, RoleAccumulator>;
    eligible: Map<string, EligibleEntry>;
    optedOut: ReadonlySet<string>;
    approvedOptIn: ReadonlySet<string>;
  }>,
): void {
  const { systemRoleIds, active, eligible, optedOut, approvedOptIn } = state;

  for (const cohort of included) {
    const edgeValues = cohortAssignments.get(cohort.cohortId);

    for (const roleId of cohort.roleIds) {
      if (systemRoleIds.has(roleId)) {
        continue;
      }

      const raw = edgeValues?.get(roleId);

      if (raw === malformed) {
        continue;
      }

      const parsed = parseCohortAssignment(raw);

      if (!parsed) {
        continue;
      }

      if (parsed.kind === "member") {
        if (!optedOut.has(roleId)) {
          addRoleGrant(active, roleId, "cohort", cohort);
        }

        continue;
      }

      const entry = eligible.get(roleId) ?? {
        approvalRequired: false,
        cohortIds: new Set<string>(),
      };
      entry.approvalRequired =
        entry.approvalRequired || parsed.approval === "required";
      entry.cohortIds.add(cohort.cohortId);
      eligible.set(roleId, entry);

      if (parsed.defaultOptedIn && !optedOut.has(roleId)) {
        addRoleGrant(active, roleId, "cohort", cohort);
      } else if (approvedOptIn.has(roleId) && !optedOut.has(roleId)) {
        addRoleGrant(active, roleId, "optIn", cohort);
      }
    }
  }
}

async function applyRolePolicies(
  read: ReadSession,
  definitions: SecurityDefinitions,
  input: Readonly<{
    facts: SecurityFacts;
    systemRoleIds: ReadonlySet<string>;
    active: Map<string, RoleAccumulator>;
    eligible: Map<string, EligibleEntry>;
    optedOut: ReadonlySet<string>;
    approvedOptIn: ReadonlySet<string>;
  }>,
): Promise<void> {
  const { facts, systemRoleIds, active, eligible, optedOut, approvedOptIn } =
    input;
  const candidateIds: string[] = [];
  await read.query([definitions.role, definitions.rolePolicy]).each((row) => {
    if (!systemRoleIds.has(row.entity.id)) {
      candidateIds.push(row.entity.id);
    }
  });

  if (!candidateIds.length) {
    return;
  }

  const loadedRoles = await read.loadMany(candidateIds);

  for (const roleId of candidateIds) {
    const role = loadedRoles.get(roleId);

    if (
      !role ||
      role.isArchived ||
      role.has(definitions.system) ||
      systemRoleIds.has(role.id)
    ) {
      continue;
    }

    const policy = rolePolicyOf(role, definitions);

    if (!policy) {
      continue;
    }

    if (policy.exclude?.length && matchesOrUnresolved(facts, policy.exclude)) {
      eligible.delete(role.id);
      continue;
    }

    if (
      policy.include?.length &&
      policy.autoJoin !== false &&
      matchesAnyRule(facts, policy.include) &&
      !optedOut.has(role.id)
    ) {
      addRoleGrant(active, role.id, "rolePolicy");
    }

    if (policy.optIn?.length && matchesAnyRule(facts, policy.optIn)) {
      const entry = eligible.get(role.id) ?? {
        approvalRequired: false,
        cohortIds: new Set<string>(),
      };
      entry.approvalRequired =
        entry.approvalRequired || policy.approvalRequired === true;
      eligible.set(role.id, entry);

      if (approvedOptIn.has(role.id) && !optedOut.has(role.id)) {
        addRoleGrant(active, role.id, "optIn");
      }
    }
  }
}

function finalizeResolvedRoles(
  input: Readonly<{
    explained: readonly CohortExplanation[];
    included: readonly IncludedCohort[];
    active: ReadonlyMap<string, RoleAccumulator>;
    eligible: ReadonlyMap<string, EligibleEntry>;
    pendingOptIn: ReadonlySet<string>;
    optedOut: ReadonlySet<string>;
    directAssignments: EdgeValues<Assignment>;
    everyoneRoleId?: string;
  }>,
): ResolvedSubjectRoles {
  return {
    cohorts: input.explained,
    includedCohorts: input.included,
    matchedCohortIds: input.included.map((cohort) => cohort.cohortId),
    activeRoles: [...input.active.entries()].map(([roleId, acc]) => ({
      roleId,
      provenance: [...acc.provenance],
      cohortIds: [...acc.cohortIds],
      includedBy: [...acc.includedBy],
    })),
    eligibleOptInRoles: [...input.eligible.entries()].map(
      ([roleId, entry]) => ({
        roleId,
        approvalRequired: entry.approvalRequired,
        cohortIds: [...entry.cohortIds],
      }),
    ),
    pendingOptInRoleIds: [...input.pendingOptIn],
    optedOutRoleIds: [...input.optedOut],
    directAssignments: input.directAssignments,
    ...(input.everyoneRoleId ? { everyoneRoleId: input.everyoneRoleId } : {}),
  };
}

/**
 * Resolve every role membership, opt-in eligibility, and provenance for a Subject at `at`,
 * combining manual `Receives` edges, matched Cohort `Assigns` (`CohortAssignment`), non-system
 * `RolePolicy`, `optIn`/`optOut` choices, and the built-in `Everyone` role.
 */
export async function resolveSubjectRoles(
  read: ReadSession,
  definitions: SecurityDefinitions,
  params: ResolveSubjectRolesParams,
): Promise<ResolvedSubjectRoles> {
  const now = params.at ?? new Date().toISOString();
  const facts =
    params.factsOverride ?? params.subject.get(definitions.facts) ?? {};
  const cohorts = params.cohorts ?? (await loadCohorts(read, definitions));
  const { explained, included } = evaluateCohorts(
    facts,
    cohorts,
    params.proposals,
  );
  const superuserRole = await read.lookup(securitySuperuserRolePath);
  const everyoneRole = await findEveryoneRole(read, definitions);
  const systemRoleIds = new Set<string>(
    [superuserRole?.id, everyoneRole?.id].filter(
      (id): id is string => id !== undefined,
    ),
  );
  const directRoles = [...params.subject.targets(definitions.receives)];
  const assignmentsBySource = await loadEdgeValues(
    read,
    definitions.assignment,
    new Map([[params.subject.id, directRoles]]),
    new Map([[params.subject.id, params.subject]]),
  );
  const directAssignments =
    assignmentsBySource.get(params.subject.id) ?? new Map();
  const { active, optedOut, pendingOptIn, approvedOptIn } = collectDirectEdges(
    directRoles,
    directAssignments,
    now,
  );
  const cohortEntities = await read.loadMany(
    included.map((cohort) => cohort.cohortId),
  );
  const cohortEdges = new Map(
    included.map((cohort) => [cohort.cohortId, cohort.roleIds]),
  );
  const cohortAssignments = await loadEdgeValues(
    read,
    definitions.cohortAssignment,
    cohortEdges,
    cohortEntities,
  );
  const eligible = new Map<string, EligibleEntry>();
  applyCohortAssignments(included, cohortAssignments, {
    systemRoleIds,
    active,
    eligible,
    optedOut,
    approvedOptIn,
  });
  await applyRolePolicies(read, definitions, {
    facts,
    systemRoleIds,
    active,
    eligible,
    optedOut,
    approvedOptIn,
  });

  if (everyoneRole) {
    addRoleGrant(active, everyoneRole.id, "everyone");
  }

  return finalizeResolvedRoles({
    explained,
    included,
    active,
    eligible,
    pendingOptIn,
    optedOut,
    directAssignments,
    ...(everyoneRole ? { everyoneRoleId: everyoneRole.id } : {}),
  });
}
