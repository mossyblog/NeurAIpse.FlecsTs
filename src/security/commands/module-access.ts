import type { VerifiedTenantContext } from "../../contracts/context";
import type { AccessCheckResult } from "../../contracts/security";
import { matchingCatalogueActions } from "../../contracts/security-catalogue";
import { securityAccessCheckPlan } from "../../contracts/security-discovery";
import type {
  SecurityAccessCheckPlan,
  SecurityModuleAccess,
} from "../../contracts/security-discovery";
import type { SecurityRoleItem } from "../../contracts/security-read";
import type { SecurityAccessRuleItem } from "../../contracts/security-rules";
import { AccessError, pair, Wildcard } from "../../index";
import type {
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
} from "../../index";
import { securityPermissionPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import { explainAccessCheck } from "../policy/explain";
import { loadPermissionActions } from "../policy/read";
import { hasSecurityAccess } from "../shared/authority";
import {
  accessRuleSpecOf,
  canonicalSubjectActor,
  findEveryoneRole,
  findSubject,
  rolePolicyOf,
  sameActor,
} from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

export type ModuleAccessQuery = Readonly<{
  module: string;
  area?: string;
  resource?: string;
}>;

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Interactive `Why` access check for one Subject and Action, delegating directly to `explainAccessCheck`. */
export async function tryCheckAccess(
  { definitions, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  rawPlan: SecurityAccessCheckPlan,
): Promise<AccessCheckResult> {
  const plan = securityAccessCheckPlan.parse(rawPlan);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const subject = await findSubject(session, definitions, plan.actor);
      const selfCheck = sameActor(context.actorId, plan.actor);

      if (
        subject &&
        !selfCheck &&
        !(await hasSecurityAccess(
          session,
          definitions,
          context.actorId,
          subject.id,
          securityPreview,
        ))
      ) {
        throw new AccessError("not_found");
      }

      return explainAccessCheck(session, {
        definitions,
        actor: plan.actor,
        action: plan.action,
        catalogue,
        ...(plan.at === undefined ? {} : { at: plan.at }),
      });
    },
  );
}

async function loadModulePermissions(
  session: ReadSession,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  query: ModuleAccessQuery,
): Promise<SecurityModuleAccess["permissions"]> {
  const permissions: SecurityModuleAccess["permissions"] = [];

  for (const entry of catalogue.entries) {
    if (entry.module !== query.module) {
      continue;
    }

    if (query.area !== undefined && entry.area !== query.area) {
      continue;
    }

    if (query.resource !== undefined && entry.resource !== query.resource) {
      continue;
    }

    const entity = await session.lookup(securityPermissionPath(entry.action));
    permissions.push({
      action: entry.action,
      label: entry.label,
      ...(entry.description === undefined
        ? {}
        : { description: entry.description }),
      slice: entry.slice,
      ...(entry.feature === undefined ? {} : { feature: entry.feature }),
      ...(entry.area === undefined ? {} : { area: entry.area }),
      ...(entry.module === undefined ? {} : { module: entry.module }),
      ...(entry.resource === undefined ? {} : { resource: entry.resource }),
      ...(entry.verb === undefined ? {} : { verb: entry.verb }),
      inTenant:
        !!entity &&
        !entity.isArchived &&
        entity.has(definitions.permission) &&
        entity.get(definitions.action) === entry.action,
    });
  }

  return permissions;
}

function mapRuleTarget(
  target: ReadSessionEntity,
  definitions: SecurityDefinitions,
  everyoneRoleId: string | undefined,
):
  | {
      targetKind: SecurityAccessRuleItem["targetKind"];
      targetId?: string;
      actor?: string;
    }
  | undefined {
  if (everyoneRoleId !== undefined && target.id === everyoneRoleId) {
    return { targetKind: "everyone" };
  }

  if (target.has(definitions.role)) {
    return { targetKind: "role", targetId: target.id };
  }

  if (target.has(definitions.cohort)) {
    return { targetKind: "cohort", targetId: target.id };
  }

  if (target.has(definitions.subject)) {
    const actor = canonicalSubjectActor(target.name);
    return actor === undefined ? undefined : { targetKind: "subject", actor };
  }

  return undefined;
}

async function collectModuleRuleCandidates(
  session: ReadSession,
  definitions: SecurityDefinitions,
): Promise<{ ruleId: string; targetId: string }[]> {
  const candidates: { ruleId: string; targetId: string }[] = [];
  await session
    .query([definitions.accessRule, definitions.accessRuleSpec])
    .optional(pair(definitions.appliesTo, Wildcard))
    .each((row) => {
      const target = row.target(definitions.appliesTo);

      if (target) {
        candidates.push({ ruleId: row.entity.id, targetId: target.id });
      }
    });
  return candidates;
}

async function loadModuleRules(
  session: ReadSession,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  moduleActions: ReadonlySet<string>,
  maySee: (id: string) => Promise<boolean>,
): Promise<{ rules: SecurityAccessRuleItem[]; roleIds: Set<string> }> {
  const matchedRoleIds = new Set<string>();
  const candidates = await collectModuleRuleCandidates(session, definitions);

  if (!candidates.length) {
    return { rules: [], roleIds: matchedRoleIds };
  }

  const everyoneRoleId = (await findEveryoneRole(session, definitions))?.id;
  const allIds = new Set(
    candidates.flatMap((candidate) => [candidate.ruleId, candidate.targetId]),
  );
  const loaded = await session.loadMany([...allIds], {
    include: [definitions.accessRuleSpec, definitions.version],
  });
  const rows: { rule: SecurityAccessRuleItem; sortKey: string }[] = [];

  for (const candidate of candidates) {
    const entity = loaded.get(candidate.ruleId);
    const target = loaded.get(candidate.targetId);

    if (
      !entity ||
      entity.isArchived ||
      !target ||
      target.isArchived ||
      !(await maySee(target.id))
    ) {
      continue;
    }

    const spec = accessRuleSpecOf(entity, definitions);

    if (
      !spec ||
      !matchingCatalogueActions(catalogue, [spec.scope], spec.verbs).some(
        (action) => moduleActions.has(action),
      )
    ) {
      continue;
    }

    const mapped = mapRuleTarget(target, definitions, everyoneRoleId);

    if (!mapped) {
      continue;
    }

    if (mapped.targetKind === "role" && mapped.targetId) {
      matchedRoleIds.add(mapped.targetId);
    }

    rows.push({
      sortKey: entity.name ?? entity.id,
      rule: {
        id: entity.id,
        version: entity.get(definitions.version) ?? 0,
        targetKind: mapped.targetKind,
        ...(mapped.targetId === undefined ? {} : { targetId: mapped.targetId }),
        ...(mapped.actor === undefined ? {} : { actor: mapped.actor }),
        spec,
      },
    });
  }

  rows.sort((left, right) =>
    left.rule.spec.priority !== right.rule.spec.priority
      ? left.rule.spec.priority - right.rule.spec.priority
      : compareUtf16(left.sortKey, right.sortKey),
  );
  return { rules: rows.map((row) => row.rule), roleIds: matchedRoleIds };
}

async function loadModuleRoles(
  session: ReadSession,
  definitions: SecurityDefinitions,
  moduleActions: ReadonlySet<string>,
  ruleRoleIds: ReadonlySet<string>,
  maySee: (id: string) => Promise<boolean>,
): Promise<SecurityRoleItem[]> {
  const roleIds: string[] = [];
  await session.query([definitions.role]).each(({ entity }) => {
    roleIds.push(entity.id);
  });

  if (!roleIds.length) {
    return [];
  }

  const loadedRoles = await session.loadMany(roleIds, {
    include: [
      definitions.label,
      definitions.version,
      definitions.rolePolicy,
      definitions.grants,
    ],
  });
  const permissionIds = new Set<string>();

  for (const role of loadedRoles.values()) {
    for (const permissionId of role.targets(definitions.grants)) {
      permissionIds.add(permissionId);
    }
  }

  const actions = await loadPermissionActions(
    session,
    definitions,
    permissionIds,
  );
  const roles: SecurityRoleItem[] = [];

  for (const roleId of roleIds) {
    const role = loadedRoles.get(roleId);

    if (!role || role.isArchived || !(await maySee(role.id))) {
      continue;
    }

    const grantsModuleAction = role
      .targets(definitions.grants)
      .some((permissionId) => {
        const action = actions.get(permissionId);
        return action !== undefined && moduleActions.has(action);
      });

    if (!grantsModuleAction && !ruleRoleIds.has(role.id)) {
      continue;
    }

    const name = role.get(definitions.label);
    const policy = rolePolicyOf(role, definitions);
    roles.push({
      id: role.id,
      ...(name === undefined ? {} : { name }),
      system: role.has(definitions.system),
      version: role.get(definitions.version) ?? 0,
      ...(policy === undefined ? {} : { policy }),
    });
  }

  return roles;
}

/** Access overview for one catalogue module: matching permissions, roles and ordered access rules. */
export async function tryReadModuleAccess(
  { definitions, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  query: ModuleAccessQuery,
): Promise<SecurityModuleAccess> {
  const moduleName = query.module.trim();

  if (!moduleName) {
    throw new AccessError("validation_failed", "module is required");
  }

  const normalized: ModuleAccessQuery = {
    module: moduleName,
    ...(query.area === undefined ? {} : { area: query.area }),
    ...(query.resource === undefined ? {} : { resource: query.resource }),
  };
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const permissions = await loadModulePermissions(
        session,
        definitions,
        catalogue,
        normalized,
      );
      const moduleActions = new Set(permissions.map((item) => item.action));
      const superuser = await isSuperuser(
        session,
        definitions,
        context.actorId,
      );
      const maySee = async (id: string) =>
        superuser || (await session.hasResourceAccess(id, securityPreview));
      const { rules, roleIds } = await loadModuleRules(
        session,
        definitions,
        catalogue,
        moduleActions,
        maySee,
      );
      const roles = await loadModuleRoles(
        session,
        definitions,
        moduleActions,
        roleIds,
        maySee,
      );
      return {
        ...(normalized.area === undefined ? {} : { area: normalized.area }),
        module: normalized.module,
        permissions,
        roles,
        rules,
      };
    },
  );
}
