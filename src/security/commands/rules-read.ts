import type { z } from "zod";
import type { VerifiedTenantContext } from "../../contracts/context";
import type { grantEffectSchema } from "../../contracts/security-model";
import type {
  SecurityAccessRuleItem,
  SecurityAccessRuleList,
  SecurityAccessRuleTargetKind,
} from "../../contracts/security-rules";
import type { ReadSession, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import {
  accessRuleSpecOf,
  canonicalSubjectActor,
  findEveryoneRole,
  sameActor,
} from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

type GrantEffect = z.infer<typeof grantEffectSchema>;

export type SecurityAccessRuleQuery = Readonly<{
  limit?: number;
  cursor?: string;
  targetKind?: SecurityAccessRuleTargetKind;
  targetId?: string;
  actor?: string;
  effect?: GrantEffect;
  area?: string;
  module?: string;
}>;

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function classifyTarget(
  target: ReadSessionEntity,
  defs: SecurityDefinitions,
  everyoneRoleId: string | undefined,
):
  | Pick<SecurityAccessRuleItem, "targetKind" | "targetId" | "actor">
  | undefined {
  if (target.isArchived) {
    return undefined;
  }

  if (everyoneRoleId && target.id === everyoneRoleId) {
    return { targetKind: "everyone" };
  }

  if (target.has(defs.role)) {
    return { targetKind: "role", targetId: target.id };
  }

  if (target.has(defs.cohort)) {
    return { targetKind: "cohort", targetId: target.id };
  }

  if (target.has(defs.subject)) {
    const actor = canonicalSubjectActor(target.name);
    return actor ? { targetKind: "subject", actor } : undefined;
  }

  return undefined;
}

function matchesQuery(
  item: SecurityAccessRuleItem,
  q: SecurityAccessRuleQuery,
): boolean {
  const { scope } = item.spec;
  return (
    (!q.targetKind || item.targetKind === q.targetKind) &&
    (!q.targetId || item.targetId === q.targetId) &&
    (!q.actor || (!!item.actor && sameActor(item.actor, q.actor))) &&
    (!q.effect || item.spec.effect === q.effect) &&
    (!q.area ||
      (scope.kind !== "all" &&
        scope.kind !== "action" &&
        scope.area === q.area)) &&
    (!q.module ||
      ((scope.kind === "module" || scope.kind === "resource") &&
        scope.module === q.module))
  );
}

async function collectAccessRules(
  session: ReadSession,
  defs: SecurityDefinitions,
  actorId: string,
  query: SecurityAccessRuleQuery,
): Promise<SecurityAccessRuleItem[]> {
  const superuser = await isSuperuser(session, defs, actorId);
  const everyone = await findEveryoneRole(session, defs);
  const ruleIds: string[] = [];
  await session.query([defs.accessRule]).each((row) => {
    ruleIds.push(row.entity.id);
  });

  if (!ruleIds.length) {
    return [];
  }

  const rules = await session.loadMany(ruleIds);
  const targetIds = new Set<string>(
    [...rules.values()].flatMap((r) => [...r.targets(defs.appliesTo)]),
  );
  const targets = targetIds.size
    ? await session.loadMany([...targetIds])
    : new Map<string, ReadSessionEntity>();
  const items: SecurityAccessRuleItem[] = [];

  for (const id of ruleIds) {
    const rule = rules.get(id);

    if (!rule || rule.isArchived || !rule.has(defs.accessRule)) {
      continue;
    }

    if (
      !superuser &&
      !(await session.hasResourceAccess(rule.id, securityPreview))
    ) {
      continue;
    }

    const spec = accessRuleSpecOf(rule, defs);
    const tid = rule.targets(defs.appliesTo)[0];
    const target = tid ? targets.get(tid) : undefined;
    const classified = target
      ? classifyTarget(target, defs, everyone?.id)
      : undefined;

    if (!spec || !classified) {
      continue;
    }

    const item: SecurityAccessRuleItem = {
      id: rule.id,
      version: rule.get(defs.version) ?? 0,
      ...classified,
      spec,
    };

    if (matchesQuery(item, query)) {
      items.push(item);
    }
  }

  return items.sort(
    (a, b) => a.spec.priority - b.spec.priority || cmp(a.id, b.id),
  );
}

/** Query live ordered `AccessRule` entities, sorted by `(priority, id)` and paginated. */
export async function tryQueryAccessRules(
  security: SecurityContext,
  context: VerifiedTenantContext,
  query: SecurityAccessRuleQuery = {},
): Promise<SecurityAccessRuleList> {
  const limit = Math.min(Math.max(1, query.limit ?? 50), 100);
  return security.read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const items = await collectAccessRules(
        session,
        security.definitions,
        context.actorId,
        query,
      );
      const start = query.cursor
        ? items.findIndex((i) => i.id === query.cursor) + 1
        : 0;
      const slice = items.slice(start, start + limit);
      const last = slice[slice.length - 1];
      const nextCursor =
        start + limit < items.length && last ? last.id : undefined;
      return nextCursor ? { rules: slice, nextCursor } : { rules: slice };
    },
  );
}
