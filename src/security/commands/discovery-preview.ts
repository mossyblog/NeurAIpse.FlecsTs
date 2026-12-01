import type { VerifiedTenantContext } from "../../contracts/context";
import type { SecurityExplanation as SecurityDecisionWire } from "../../contracts/security";
import { securityHypotheticalPreviewPlan } from "../../contracts/security-discovery";
import type { SecurityHypotheticalPreviewPlan } from "../../contracts/security-discovery";
import type { PermissionCatalogue, ReadSession } from "../../index";
import type { SecurityDefinitions } from "../data";
import {
  bootstrapAction,
  securityFeature,
  securityPreview,
} from "../permissions";
import { evaluateCohorts, loadCohorts } from "../policy/cohorts";
import type { IncludedCohort, Path } from "../policy/cohorts";
import { legacyVerdictsFor } from "../policy/explain";
import { addRoleEntries, decision, Ledger, settle } from "../policy/ledger";
import type { SecurityDecision } from "../policy/ledger";
import {
  loadEdgeValues,
  loadPermissionActions,
  loadRoleGrants,
  malformed,
} from "../policy/read";
import {
  actionsCoveredByRules,
  evaluateAccessRulesForAction,
  loadAccessRules,
} from "../policy/rules";
import type { LoadedAccessRule } from "../policy/rules";
import { effectOf } from "../policy/verdict";
import type { ActionEffect } from "../policy/verdict";
import { wireDecision } from "../routes/wire";
import { findEveryoneRole, parseCohortAssignment } from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

async function makeVisibility(
  session: ReadSession,
  defs: SecurityDefinitions,
  actorId: string,
) {
  const exempt = await isSuperuser(session, defs, actorId);
  return async (id: string) =>
    exempt || (await session.hasResourceAccess(id, securityPreview));
}

async function hypotheticalRoutes(
  session: ReadSession,
  defs: SecurityDefinitions,
  included: readonly IncludedCohort[],
  directRoleIds: readonly string[],
  everyoneId: string | undefined,
) {
  const roleIds = new Set<string>(directRoleIds);
  const routes: { roleId: string; path: Path }[] = directRoleIds.map(
    (roleId) => ({ roleId, path: { roleId, includedBy: [] } }),
  );
  const cMap = await session.loadMany(included.map((c) => c.cohortId));
  const edges = await loadEdgeValues(
    session,
    defs.cohortAssignment,
    new Map(included.map((c) => [c.cohortId, c.roleIds])),
    cMap,
  );

  for (const c of included) {
    for (const rId of c.roleIds) {
      const raw = edges.get(c.cohortId)?.get(rId);
      const p = raw === malformed ? undefined : parseCohortAssignment(raw);

      if (p && (p.kind === "member" || p.defaultOptedIn)) {
        roleIds.add(rId);
        routes.push({
          roleId: rId,
          path: { roleId: rId, cohortId: c.cohortId, includedBy: c.includedBy },
        });
      }
    }
  }

  if (everyoneId) {
    roleIds.add(everyoneId);
    routes.push({
      roleId: everyoneId,
      path: { roleId: everyoneId, includedBy: [] },
    });
  }

  return { roleIds, routes };
}

function mergeRules(
  base: SecurityDecision,
  ledger: Ledger,
  rules: readonly LoadedAccessRule[],
  catalogue: PermissionCatalogue,
  now: string,
): SecurityDecision {
  if (!rules.length) {
    return base;
  }

  const perms = new Map<string, readonly Path[]>(base.permissions);
  const effects = new Map<string, ActionEffect>(base.effects ?? []);

  for (const action of new Set([
    ...ledger.byAction.keys(),
    ...actionsCoveredByRules(rules, catalogue, now),
  ])) {
    if (action === bootstrapAction) {
      continue;
    }

    const legacy = legacyVerdictsFor(ledger, action, now, false);
    const ev = evaluateAccessRulesForAction({
      action,
      catalogue,
      rules,
      now,
      subjectId: "",
      ...(legacy.role ? { legacyRoleVerdict: legacy.role } : {}),
    });

    if (!ev.matchedRule) {
      continue;
    }

    if (ev.allowed) {
      perms.set(action, perms.get(action) ?? []);
    } else {
      perms.delete(action);
    }

    const eff = effectOf({
      allowed: ev.allowed,
      decided: ev.decided,
      source: ev.source,
      ...(ev.expiresAt ? { expiresAt: ev.expiresAt } : {}),
      paths: [],
    });

    if (eff) {
      effects.set(action, eff);
    } else {
      effects.delete(action);
    }
  }

  return decision("active", base.cohorts, perms, effects, base.errors);
}

/** Evaluate hypothetical facts and optional direct roles without mutating storage. */
export async function tryPreviewHypothetical(
  { definitions: defs, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityHypotheticalPreviewPlan,
): Promise<SecurityDecisionWire> {
  const plan = securityHypotheticalPreviewPlan.parse(input);
  const now = plan.at ?? new Date().toISOString();
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const may = await makeVisibility(session, defs, context.actorId);
      const { explained, included } = evaluateCohorts(
        plan.facts,
        await loadCohorts(session, defs),
        undefined,
      );
      const vis = [];

      for (const c of explained) {
        if (await may(c.cohortId)) {
          vis.push(c);
        }
      }

      const everyone = await findEveryoneRole(session, defs);
      const { roleIds, routes } = await hypotheticalRoutes(
        session,
        defs,
        included,
        plan.roleIds ?? [],
        everyone?.id,
      );
      const roles = await loadRoleGrants(session, defs, roleIds);
      const grants = await loadEdgeValues(
        session,
        defs.grant,
        roles.grantIds,
        roles.roles,
      );
      const actions = await loadPermissionActions(
        session,
        defs,
        roles.permissionIds,
      );
      const ledger = new Ledger();

      for (const r of routes) {
        const granted = roles.grantIds.get(r.roleId);

        if (granted) {
          addRoleEntries(
            ledger,
            r,
            granted,
            grants.get(r.roleId) ?? new Map(),
            actions,
          );
        }
      }

      const base = settle("active", vis, ledger, {
        catalogue,
        now: new Date(now),
      });
      const rules = await loadAccessRules(session, defs, {
        subjectId: "",
        ...(everyone ? { everyoneRoleId: everyone.id } : {}),
        matchedCohortIds: new Set(included.map((c) => c.cohortId)),
        activeRoleIds: new Set(
          [...roleIds].filter((id) => id !== everyone?.id),
        ),
      });
      return wireDecision(mergeRules(base, ledger, rules, catalogue, now));
    },
  );
}
