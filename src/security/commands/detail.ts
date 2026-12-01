import { actorIdSchema, entityIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import type {
  SecurityCohortDetail,
  SecurityRoleDetail,
  SecuritySubjectDetail,
} from "../../contracts/security-discovery";
import {
  resolveAssignment,
  resolveCohortAssignment,
  resolveGrant,
} from "../../contracts/security-model";
import type { SecurityAccessRuleItem } from "../../contracts/security-rules";
import { ruleOutcome } from "../../rules";
import { AccessError, pair } from "../../index";
import type { ReadSession, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import { cohortRules } from "../policy/cohorts";
import {
  loadEdgeValues,
  loadPermissionActions,
  malformed,
} from "../policy/read";
import { loadAccessRules, sortAccessRules } from "../policy/rules";
import type { LoadedAccessRule } from "../policy/rules";
import { actionsOn, hasSecurityAccess } from "../shared/authority";
import {
  effectiveSubjectState,
  findEveryoneRole,
  findSubject,
  parseCohortAssignment,
  requireLive,
  rolePolicyOf,
  sameActor,
  subjectScheduleOf,
  subjectStateOf,
} from "../shared/entities";
import type { SecurityContext } from "../shared/types";

async function toRuleItems(
  session: ReadSession,
  definitions: SecurityDefinitions,
  rules: readonly LoadedAccessRule[],
  actor?: string,
): Promise<SecurityAccessRuleItem[]> {
  if (!rules.length) {
    return [];
  }

  const ordered = sortAccessRules(rules);
  const loaded = await session.loadMany(
    ordered.map((rule) => rule.id),
    { include: [definitions.version] },
  );
  return ordered.map((rule) => {
    const version = loaded.get(rule.id)?.get(definitions.version) ?? 0;
    return {
      id: rule.id,
      version,
      targetKind: rule.targetKind,
      ...(rule.targetKind === "role" || rule.targetKind === "cohort"
        ? { targetId: rule.targetId }
        : {}),
      ...(rule.targetKind === "subject" && actor !== undefined
        ? { actor }
        : {}),
      spec: rule.spec,
    };
  });
}

async function requireVisible(
  session: ReadSession,
  definitions: SecurityDefinitions,
  actorId: string,
  entityId: string,
): Promise<void> {
  if (
    !(await hasSecurityAccess(
      session,
      definitions,
      actorId,
      entityId,
      securityPreview,
    ))
  ) {
    throw new AccessError("not_found");
  }
}

async function loadRoleGrantItems(
  session: ReadSession,
  definitions: SecurityDefinitions,
  role: ReadSessionEntity,
): Promise<SecurityRoleDetail["grants"]> {
  const permissionIds = [...role.targets(definitions.grants)];

  if (!permissionIds.length) {
    return [];
  }

  const actions = await loadPermissionActions(
    session,
    definitions,
    new Set(permissionIds),
  );
  const grantValues =
    (
      await loadEdgeValues(
        session,
        definitions.grant,
        new Map([[role.id, permissionIds]]),
        new Map([[role.id, role]]),
      )
    ).get(role.id) ?? new Map();
  const grants: SecurityRoleDetail["grants"] = [];

  for (const permissionId of permissionIds) {
    const action = actions.get(permissionId);
    const stored = grantValues.get(permissionId);

    if (action === undefined || stored === malformed) {
      continue;
    }

    const grant = resolveGrant(stored);
    grants.push({
      action,
      effect: grant.effect,
      enabled: grant.enabled,
      ...(grant.expiresAt === undefined ? {} : { expiresAt: grant.expiresAt }),
    });
  }

  return grants.sort((left, right) =>
    left.action < right.action ? -1 : left.action > right.action ? 1 : 0,
  );
}

/** Detailed read model of one Role, including its grants, membership policy, ordered rules and member count. */
export async function tryReadRoleDetail(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  rawRoleId: string,
): Promise<SecurityRoleDetail> {
  const roleId = entityIdSchema.parse(rawRoleId);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const role = await requireLive(
        session,
        roleId,
        definitions.role,
        "not_found",
      );
      await requireVisible(session, definitions, context.actorId, role.id);
      const everyone = await findEveryoneRole(session, definitions);
      const isEveryone = everyone?.id === role.id;
      const grants = await loadRoleGrantItems(session, definitions, role);
      const loadedRules = await loadAccessRules(session, definitions, {
        subjectId: "",
        ...(isEveryone ? { everyoneRoleId: role.id } : {}),
        matchedCohortIds: new Set(),
        activeRoleIds: isEveryone ? new Set() : new Set([role.id]),
      });
      const rules = await toRuleItems(session, definitions, loadedRules);
      const memberCount = isEveryone
        ? await session.query([definitions.subject]).count()
        : await session
            .query([definitions.subject, pair(definitions.receives, role.id)])
            .count();
      const name = role.get(definitions.label);
      const policy = rolePolicyOf(role, definitions);
      return {
        id: role.id,
        ...(name === undefined ? {} : { name }),
        system: role.has(definitions.system),
        version: role.get(definitions.version) ?? 0,
        grants,
        ...(policy === undefined ? {} : { policy }),
        rules,
        memberCount,
      };
    },
  );
}

async function countCohortMembers(
  session: ReadSession,
  definitions: SecurityDefinitions,
  cohort: ReadSessionEntity,
): Promise<number> {
  const stored = cohort.get(definitions.policy) ?? [];
  const rules = cohortRules(stored);

  if (!rules.length) {
    return 0;
  }

  let count = 0;
  await session.query([definitions.subject]).each(async ({ entity }) => {
    const facts = (await entity.get(definitions.facts)) ?? {};

    if (rules.some((rule) => ruleOutcome(facts, rule) === "matches")) {
      count += 1;
    }
  });
  return count;
}

/** Detailed read model of one Cohort, including its rules, role assignments, ordered access rules and member count. */
export async function tryReadCohortDetail(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  rawCohortId: string,
): Promise<SecurityCohortDetail> {
  const cohortId = entityIdSchema.parse(rawCohortId);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const cohort = await requireLive(
        session,
        cohortId,
        definitions.cohort,
        "not_found",
      );
      await requireVisible(session, definitions, context.actorId, cohort.id);

      const roleIds = [...cohort.targets(definitions.assigns)];
      const assignmentValues =
        (
          await loadEdgeValues(
            session,
            definitions.cohortAssignment,
            new Map([[cohort.id, roleIds]]),
            new Map([[cohort.id, cohort]]),
          )
        ).get(cohort.id) ?? new Map();
      const roleAssignments: NonNullable<
        SecurityCohortDetail["roleAssignments"]
      > = [];

      for (const roleId of roleIds) {
        const raw = assignmentValues.get(roleId);

        if (raw === malformed) {
          continue;
        }

        const assignment =
          parseCohortAssignment(raw) ?? resolveCohortAssignment(undefined);
        roleAssignments.push({ roleId, assignment });
      }

      const loadedRules = await loadAccessRules(session, definitions, {
        subjectId: "",
        matchedCohortIds: new Set([cohort.id]),
        activeRoleIds: new Set(),
      });
      const accessRules = await toRuleItems(session, definitions, loadedRules);
      const memberCount = await countCohortMembers(
        session,
        definitions,
        cohort,
      );
      const name = cohort.get(definitions.label);
      return {
        id: cohort.id,
        ...(name === undefined ? {} : { name }),
        version: cohort.get(definitions.version) ?? 0,
        rules: cohort.get(definitions.policy) ?? [],
        roleIds,
        roleAssignments,
        accessRules,
        memberCount,
      };
    },
  );
}

async function loadSubjectRoleItems(
  session: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<SecuritySubjectDetail["roles"]> {
  const roleIds = [...subject.targets(definitions.receives)];

  if (!roleIds.length) {
    return [];
  }

  const loadedRoles = await session.loadMany(roleIds, {
    include: [definitions.label],
  });
  const assignmentValues =
    (
      await loadEdgeValues(
        session,
        definitions.assignment,
        new Map([[subject.id, roleIds]]),
        new Map([[subject.id, subject]]),
      )
    ).get(subject.id) ?? new Map();
  const roles: SecuritySubjectDetail["roles"] = [];

  for (const roleId of roleIds) {
    const stored = assignmentValues.get(roleId);

    if (stored === malformed) {
      continue;
    }

    const roleName = loadedRoles.get(roleId)?.get(definitions.label);
    roles.push({
      roleId,
      ...(roleName === undefined ? {} : { roleName }),
      assignment: resolveAssignment(stored),
    });
  }

  return roles;
}

async function loadSubjectHoldItems(
  session: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<SecuritySubjectDetail["holds"]> {
  const holdIds = [...subject.targets(definitions.holds)];

  if (!holdIds.length) {
    return [];
  }

  const actions = await loadPermissionActions(
    session,
    definitions,
    new Set(holdIds),
  );
  const grantValues =
    (
      await loadEdgeValues(
        session,
        definitions.grant,
        new Map([[subject.id, holdIds]]),
        new Map([[subject.id, subject]]),
      )
    ).get(subject.id) ?? new Map();
  const holds: SecuritySubjectDetail["holds"] = [];

  for (const permissionId of holdIds) {
    const action = actions.get(permissionId);
    const stored = grantValues.get(permissionId);

    if (action === undefined || stored === malformed) {
      continue;
    }

    holds.push({ action, grant: resolveGrant(stored) });
  }

  return holds.sort((left, right) =>
    left.action < right.action ? -1 : left.action > right.action ? 1 : 0,
  );
}

/** Detailed read model of one Subject, including effective state, schedule, facts, roles, holds, delegations and rules. */
export async function tryReadSubjectDetail(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  rawActor: string,
): Promise<SecuritySubjectDetail> {
  const actor = actorIdSchema.parse(rawActor);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const subject = await findSubject(session, definitions, actor);

      if (!subject) {
        throw new AccessError("not_found");
      }

      if (!sameActor(context.actorId, actor)) {
        await requireVisible(session, definitions, context.actorId, subject.id);
      }

      const now = new Date().toISOString();
      const rawSchedule = subjectScheduleOf(subject, definitions);
      const state = effectiveSubjectState(
        subjectStateOf(subject, definitions),
        rawSchedule,
        now,
      );
      const hasSchedule =
        rawSchedule !== "malformed" &&
        (rawSchedule.startsAt !== undefined ||
          rawSchedule.offboardAt !== undefined ||
          rawSchedule.offboardReason !== undefined);
      const roles = await loadSubjectRoleItems(session, definitions, subject);
      const holds = await loadSubjectHoldItems(session, definitions, subject);
      const delegatedActions = await actionsOn(
        session,
        subject,
        definitions,
        definitions.delegates,
      );
      const loadedRules = await loadAccessRules(session, definitions, {
        subjectId: subject.id,
        matchedCohortIds: new Set(),
        activeRoleIds: new Set(),
      });
      const rules = await toRuleItems(
        session,
        definitions,
        loadedRules.filter((rule) => rule.targetKind === "subject"),
        actor,
      );
      const name = subject.get(definitions.label);
      return {
        actor,
        ...(name === undefined ? {} : { name }),
        state,
        version: subject.get(definitions.version) ?? 0,
        facts: subject.get(definitions.facts) ?? {},
        ...(hasSchedule ? { schedule: rawSchedule } : {}),
        roles,
        holds,
        delegatedActions,
        rules,
      };
    },
  );
}
