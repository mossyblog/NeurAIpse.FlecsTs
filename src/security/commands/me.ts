import type { VerifiedTenantContext } from "../../contracts/context";
import type { PermissionCatalogueEntry } from "../../contracts/security-catalogue";
import type {
  SecurityMe,
  SecurityMeCatalogueItem,
  SecurityMeDeniedItem,
  SecurityMeRole,
} from "../../contracts/security-me";
import { InvariantError } from "../../index";
import type { ReadSession, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction } from "../permissions";
import { explainPermissions, resolveSubjectRoles } from "../policy/resolve";
import type { RoleProvenance, SecurityDecision } from "../policy/resolve";
import { findSubject, isMalformed } from "../shared/entities";
import { superuserRoleOf } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function safeLabelOf(
  entity: ReadSessionEntity,
  definitions: SecurityDefinitions,
): string | undefined {
  try {
    return entity.get(definitions.label);
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

function toCatalogueItem(
  entry: PermissionCatalogueEntry,
  granted: boolean,
  featureEnabled: boolean,
  allowed: boolean,
): SecurityMeCatalogueItem {
  return {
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
    granted,
    featureEnabled,
    allowed,
  };
}

async function loadFeatures(
  entries: readonly PermissionCatalogueEntry[],
  featureEnabled: (name: string) => Promise<boolean>,
): Promise<{ featureNames: string[]; features: Record<string, boolean> }> {
  const featureNames = [
    ...new Set(
      entries.flatMap((entry) => (entry.feature ? [entry.feature] : [])),
    ),
  ].sort(compareUtf16);
  const features: Record<string, boolean> = {};

  for (const flag of featureNames) {
    features[flag] = await featureEnabled(flag);
  }

  return { featureNames, features };
}

async function loadActiveRoles(
  session: ReadSession,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
  at: string,
  superuserRoleId: string | undefined,
): Promise<SecurityMeRole[]> {
  const resolved = await resolveSubjectRoles(session, definitions, {
    subject,
    at,
  });
  const provenanceByRole = new Map<string, readonly RoleProvenance[]>(
    resolved.activeRoles.map((role) => [role.roleId, role.provenance]),
  );

  if (superuserRoleId !== undefined && !provenanceByRole.has(superuserRoleId)) {
    provenanceByRole.set(superuserRoleId, ["manual"]);
  }

  const roleIds = [...provenanceByRole.keys()];

  if (!roleIds.length) {
    return [];
  }

  const loaded = await session.loadMany(roleIds, {
    include: [definitions.label, definitions.system],
  });
  const roles: SecurityMeRole[] = [];

  for (const [roleId, provenance] of provenanceByRole) {
    const entity = loaded.get(roleId);

    if (!entity || entity.isArchived || !entity.has(definitions.role)) {
      continue;
    }

    const name = safeLabelOf(entity, definitions);
    roles.push({
      id: roleId,
      ...(name === undefined ? {} : { name }),
      system: entity.has(definitions.system),
      provenance: [...provenance],
    });
  }

  return roles.sort((left, right) =>
    left.system !== right.system
      ? left.system
        ? -1
        : 1
      : compareUtf16(left.name ?? left.id, right.name ?? right.id) ||
        compareUtf16(left.id, right.id),
  );
}

function collectDenied(decision: SecurityDecision): SecurityMeDeniedItem[] {
  const denied: SecurityMeDeniedItem[] = [];

  for (const [action, effect] of decision.effects ?? []) {
    if (
      action === bootstrapAction ||
      effect.effect !== "deny" ||
      decision.permissions.has(action)
    ) {
      continue;
    }

    denied.push({
      action,
      source: effect.source,
      ...(effect.expiresAt === undefined
        ? {}
        : { expiresAt: effect.expiresAt }),
    });
  }

  return denied.sort((left, right) => compareUtf16(left.action, right.action));
}

async function inspectManagedSelf(params: {
  ctx: SecurityContext;
  context: VerifiedTenantContext;
  session: ReadSession;
  subject: ReadSessionEntity;
  entries: readonly PermissionCatalogueEntry[];
  features: Record<string, boolean>;
  nowDate: Date;
  now: string;
}): Promise<SecurityMe> {
  const { ctx, context, session, subject, entries, features, nowDate, now } =
    params;
  const decision = await explainPermissions(
    session,
    ctx.definitions,
    context.actorId,
    undefined,
    { catalogue: ctx.catalogue, now: nowDate },
  );
  const superuserRoleId =
    decision.state === "active"
      ? await superuserRoleOf(session, ctx.definitions, subject, now)
      : undefined;
  const superuser = superuserRoleId !== undefined;
  const roles =
    decision.state === "active"
      ? await loadActiveRoles(
          session,
          ctx.definitions,
          subject,
          now,
          superuserRoleId,
        )
      : [];
  const denied = collectDenied(decision);
  const catalogue = entries.map((entry) => {
    const granted = decision.permissions.has(entry.action);
    const featureEnabled = entry.feature
      ? features[entry.feature] === true
      : true;
    return toCatalogueItem(
      entry,
      granted,
      featureEnabled,
      granted && featureEnabled,
    );
  });
  const permissions = catalogue
    .filter((item) => item.allowed)
    .map((item) => item.action);
  const name = safeLabelOf(subject, ctx.definitions);

  return {
    actor: context.actorId,
    tenantId: context.tenantId,
    ...(name === undefined ? {} : { name }),
    state: decision.state,
    managed: true,
    superuser,
    roles,
    permissions,
    denied,
    features,
    catalogue,
    evaluatedAt: now,
  };
}

async function inspectDirectSelf(params: {
  context: VerifiedTenantContext;
  session: ReadSession;
  entries: readonly PermissionCatalogueEntry[];
  featureNames: readonly string[];
  features: Record<string, boolean>;
  now: string;
}): Promise<SecurityMe> {
  const { context, session, entries, featureNames, features, now } = params;
  const enabledFlag = featureNames.find((flag) => features[flag] === true);
  const catalogue: SecurityMeCatalogueItem[] = [];

  for (const entry of entries) {
    const featureEnabled = entry.feature
      ? features[entry.feature] === true
      : true;
    const probeFlag = featureEnabled
      ? (entry.feature ?? enabledFlag)
      : enabledFlag;
    const granted =
      probeFlag !== undefined
        ? await session.hasOperationAccess(entry.action, probeFlag)
        : false;
    catalogue.push(
      toCatalogueItem(
        entry,
        granted,
        featureEnabled,
        granted && featureEnabled,
      ),
    );
  }

  const permissions = catalogue
    .filter((item) => item.allowed)
    .map((item) => item.action);

  return {
    actor: context.actorId,
    tenantId: context.tenantId,
    state: "active",
    managed: false,
    superuser: false,
    roles: [],
    permissions,
    denied: [],
    features,
    catalogue,
    evaluatedAt: now,
  };
}

/**
 * Inspect the authenticated caller's own resolved roles, effective permissions, explicit denies,
 * tenant feature flags, and full non-bootstrap catalogue view.
 */
export async function tryInspectSelf(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
): Promise<SecurityMe> {
  if (!ctx.memberRead) {
    throw new InvariantError("member self-read requires security slice");
  }

  return ctx.memberRead(context, async (session, featureEnabled) => {
    const nowDate = new Date();
    const now = nowDate.toISOString();
    const { featureNames, features } = await loadFeatures(
      ctx.catalogue.entries,
      featureEnabled,
    );
    const entries = ctx.catalogue.entries.filter(
      (entry) => entry.action !== bootstrapAction,
    );
    const subject = await findSubject(
      session,
      ctx.definitions,
      context.actorId,
    );

    if (subject) {
      return inspectManagedSelf({
        ctx,
        context,
        session,
        subject,
        entries,
        features,
        nowDate,
        now,
      });
    }

    return inspectDirectSelf({
      context,
      session,
      entries,
      featureNames,
      features,
      now,
    });
  });
}
