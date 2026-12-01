import type { VerifiedTenantContext } from "../../contracts/context";
import { securitySearchQuery } from "../../contracts/security-discovery";
import type {
  SecurityAttentionSummary,
  SecuritySearchQuery,
  SecuritySearchResult,
} from "../../contracts/security-discovery";
import {
  resolveAssignment,
  resolveGrant,
} from "../../contracts/security-model";
import { defaultSubjectPage } from "../../contracts/security-subjects";
import type { ReadSession, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import { loadEdgeValues, malformed } from "../policy/read";
import {
  accessRuleSpecOf,
  canonicalSubjectActor,
  subjectScheduleOf,
  subjectStateOf,
} from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

export { tryPreviewHypothetical } from "./discovery-preview";

type AttentionItem = SecurityAttentionSummary["items"][number];
type SearchHit = SecuritySearchResult["items"][number];
type Window = Readonly<{ now: string; cutoff: string }>;

const expiringMs = 14 * 24 * 60 * 60 * 1000;
const cmp = (l: string, r: string) => (l < r ? -1 : l > r ? 1 : 0);
const soon = (exp: string | undefined, w: Window) =>
  exp !== undefined && exp > w.now && exp <= w.cutoff;
const has = (q: string, ...xs: (string | undefined)[]) =>
  xs.some((x) => x !== undefined && x.toLowerCase().includes(q));

function cursorAt(c: string | undefined): number {
  const n = c ? Number.parseInt(c, 10) : 0;
  return Number.isSafeInteger(n) && n >= 0 ? n : 0;
}

function mk(
  kind: AttentionItem["kind"],
  severity: AttentionItem["severity"],
  summary: string,
  entityId: string,
  opts?: { subjectActor?: string; dueAt?: string },
): AttentionItem {
  return { kind, severity, summary, entityId, ...opts };
}

async function makeVisibility(
  session: ReadSession,
  defs: SecurityDefinitions,
  actorId: string,
) {
  const exempt = await isSuperuser(session, defs, actorId);
  return async (id: string) =>
    exempt || (await session.hasResourceAccess(id, securityPreview));
}

function scanSubjectState(
  defs: SecurityDefinitions,
  s: ReadSessionEntity,
  w: Window,
  out: AttentionItem[],
) {
  const actor = canonicalSubjectActor(s.name);
  const tag = actor ?? s.id;
  const who = actor ? { subjectActor: actor } : {};
  const state = subjectStateOf(s, defs);
  const sched = subjectScheduleOf(s, defs);

  if (state === undefined || sched === "malformed") {
    out.push(
      mk(
        "malformedRecord",
        "critical",
        "Malformed subject state or schedule",
        s.id,
        who,
      ),
    );
    return;
  }

  if (sched.offboardAt && sched.offboardAt > w.now) {
    out.push(
      mk(
        "scheduledOffboard",
        "warning",
        `Scheduled offboard for ${tag}`,
        s.id,
        { ...who, dueAt: sched.offboardAt },
      ),
    );
  }

  if (state === "invited") {
    out.push(
      mk("invitedSubject", "info", `Pending invite for ${tag}`, s.id, {
        ...who,
        ...(sched.startsAt ? { dueAt: sched.startsAt } : {}),
      }),
    );
  }
}

async function scanSubjectRoles(
  session: ReadSession,
  defs: SecurityDefinitions,
  s: ReadSessionEntity,
  w: Window,
  out: AttentionItem[],
) {
  const actor = canonicalSubjectActor(s.name);
  const tag = actor ?? s.id;
  const who = actor ? { subjectActor: actor } : {};
  const roles = [...s.targets(defs.receives)];
  const aMap = (
    await loadEdgeValues(
      session,
      defs.assignment,
      new Map([[s.id, roles]]),
      new Map([[s.id, s]]),
    )
  ).get(s.id);

  for (const rId of roles) {
    const raw = aMap?.get(rId);

    if (raw === malformed) {
      out.push(
        mk(
          "malformedRecord",
          "critical",
          "Malformed role assignment",
          s.id,
          who,
        ),
      );
      continue;
    }

    const a = resolveAssignment(raw);

    if (a.choice === "optIn" && a.approval === "pending") {
      out.push(
        mk("pendingApproval", "warning", `Pending opt-in for ${tag}`, rId, who),
      );
    }

    if (a.enabled && soon(a.expiresAt, w)) {
      out.push(
        mk("expiringAccess", "warning", `Role expiring soon for ${tag}`, rId, {
          ...who,
          ...(a.expiresAt ? { dueAt: a.expiresAt } : {}),
        }),
      );
    }
  }
}

async function scanSubjectHolds(
  session: ReadSession,
  defs: SecurityDefinitions,
  s: ReadSessionEntity,
  w: Window,
  out: AttentionItem[],
) {
  const holds = [...s.targets(defs.holds)];

  if (!holds.length) {
    return;
  }

  const actor = canonicalSubjectActor(s.name);
  const tag = actor ?? s.id;
  const who = actor ? { subjectActor: actor } : {};
  const gMap = (
    await loadEdgeValues(
      session,
      defs.grant,
      new Map([[s.id, holds]]),
      new Map([[s.id, s]]),
    )
  ).get(s.id);

  for (const pId of holds) {
    const raw = gMap?.get(pId);

    if (raw === malformed) {
      out.push(
        mk("malformedRecord", "critical", "Malformed direct hold", s.id, who),
      );
      continue;
    }

    const g = resolveGrant(raw);

    if (g.enabled && soon(g.expiresAt, w)) {
      out.push(
        mk("expiringAccess", "warning", `Hold expiring soon for ${tag}`, s.id, {
          ...who,
          ...(g.expiresAt ? { dueAt: g.expiresAt } : {}),
        }),
      );
    }
  }
}

/** Scan live visible security state and return actionable attention items and counts. */
export async function tryQueryAttention(
  { definitions: defs, read }: SecurityContext,
  context: VerifiedTenantContext,
): Promise<SecurityAttentionSummary> {
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const may = await makeVisibility(session, defs, context.actorId);
      const now = new Date();
      const w: Window = {
        now: now.toISOString(),
        cutoff: new Date(now.getTime() + expiringMs).toISOString(),
      };
      const items: AttentionItem[] = [];
      const sIds: string[] = [];
      await session
        .query([defs.subject])
        .each(({ entity }) => sIds.push(entity.id));
      const subjects = await session.loadMany(sIds, {
        include: [defs.state, defs.subjectSchedule, defs.receives, defs.holds],
      });

      for (const s of subjects.values()) {
        if (!s.isArchived && (await may(s.id))) {
          scanSubjectState(defs, s, w, items);
          await scanSubjectRoles(session, defs, s, w, items);
          await scanSubjectHolds(session, defs, s, w, items);
        }
      }

      const rIds: string[] = [];
      await session
        .query([defs.accessRule])
        .each(({ entity }) => rIds.push(entity.id));
      const rules = await session.loadMany(rIds, {
        include: [defs.accessRuleSpec],
      });

      for (const r of rules.values()) {
        if (r.isArchived || !(await may(r.id))) {
          continue;
        }

        const spec = accessRuleSpecOf(r, defs);

        if (!spec) {
          items.push(
            mk("malformedRecord", "critical", "Malformed access rule", r.id),
          );
        } else if (soon(spec.expiresAt, w)) {
          items.push(
            mk(
              "expiringAccess",
              "warning",
              `Rule ${r.name ?? r.id} expiring soon`,
              r.id,
              spec.expiresAt ? { dueAt: spec.expiresAt } : {},
            ),
          );
        }
      }

      const counts = {
        pendingApproval: 0,
        expiringAccess: 0,
        scheduledOffboard: 0,
        malformedRecord: 0,
        invitedSubject: 0,
      };

      for (const item of items) {
        counts[item.kind] += 1;
      }

      return { items, counts };
    },
  );
}

async function collectHits(
  session: ReadSession,
  defs: SecurityDefinitions,
  may: (id: string) => Promise<boolean>,
  kind: "subject" | "role" | "cohort" | "rule",
  q: string,
): Promise<SearchHit[]> {
  const tags = {
    subject: defs.subject,
    role: defs.role,
    cohort: defs.cohort,
    rule: defs.accessRule,
  } as const;
  const ids: string[] = [];
  await session.query([tags[kind]]).each(({ entity }) => ids.push(entity.id));
  const loaded = await session.loadMany(ids, {
    include: kind === "rule" ? [defs.label, defs.accessRuleSpec] : [defs.label],
  });
  const hits: SearchHit[] = [];

  for (const e of loaded.values()) {
    if (e.isArchived || !(await may(e.id))) {
      continue;
    }

    const label = e.get(defs.label);
    const id =
      kind === "subject" ? (canonicalSubjectActor(e.name) ?? e.id) : e.id;
    const spec = kind === "rule" ? accessRuleSpecOf(e, defs) : undefined;

    if (
      has(
        q,
        id,
        e.name ?? undefined,
        label,
        spec?.note,
        spec ? JSON.stringify(spec.scope) : undefined,
      )
    ) {
      const detail = spec?.note ?? (label && id !== label ? id : undefined);
      hits.push({
        kind,
        id,
        label: label ?? e.name ?? id,
        ...(detail ? { detail } : {}),
      });
    }
  }

  return hits;
}

/** Search across visible security subjects, roles, cohorts, catalogue permissions, and access rules. */
export async function trySearchSecurity(
  { definitions: defs, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  input: SecuritySearchQuery,
): Promise<SecuritySearchResult> {
  const query = securitySearchQuery.parse(input);
  const q = query.q.toLowerCase();
  const limit = query.limit ?? defaultSubjectPage;
  const offset = cursorAt(query.cursor);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const may = await makeVisibility(session, defs, context.actorId);
      const hits: SearchHit[] = [];
      const want = (k: SearchHit["kind"]) =>
        query.kind === undefined || query.kind === k;

      for (const kind of ["subject", "role", "cohort", "rule"] as const) {
        if (want(kind)) {
          hits.push(...(await collectHits(session, defs, may, kind, q)));
        }
      }

      if (want("permission")) {
        for (const e of catalogue.entries) {
          if (
            has(
              q,
              e.action,
              e.label,
              e.description,
              e.module,
              e.area,
              e.resource,
            )
          ) {
            hits.push({
              kind: "permission",
              id: e.action,
              label: e.label,
              ...(e.description ? { detail: e.description } : {}),
            });
          }
        }
      }

      hits.sort(
        (l, r) =>
          cmp(l.kind, r.kind) || cmp(l.label, r.label) || cmp(l.id, r.id),
      );
      const page = hits.slice(offset, offset + limit);
      return {
        items: page,
        ...(offset + page.length < hits.length
          ? { nextCursor: String(offset + page.length) }
          : {}),
      };
    },
  );
}
