import type { VerifiedTenantContext } from "../../contracts/context";
import { securityAuditQuery } from "../../contracts/security-discovery";
import type {
  SecurityAuditList,
  SecurityAuditQuery,
} from "../../contracts/security-discovery";
import { defaultSubjectPage } from "../../contracts/security-subjects";
import { AccessError } from "../../index";
import type { EntityHistoryEntry, ReadSession } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

type AuditEntry = SecurityAuditList["entries"][number];

const perEntityHistoryLimit = 100;

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function parseOffsetCursor(cursor: string | undefined): number {
  if (!cursor) {
    return 0;
  }

  const parsed = Number.parseInt(cursor, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
}

function summarizeHistoryEntry(entry: EntityHistoryEntry): string | undefined {
  if (!entry.ops.length) {
    return undefined;
  }

  const ops = entry.ops.map((item) => item.op).join(", ");
  return ops.length > 400 ? ops.slice(0, 400) : ops;
}

async function collectTargetIds(
  session: ReadSession,
  definitions: SecurityDefinitions,
  may: (id: string) => Promise<boolean>,
  entityId: string | undefined,
): Promise<string[]> {
  if (entityId !== undefined) {
    return (await may(entityId)) ? [entityId] : [];
  }

  const ids = new Set<string>();
  const tags = [
    definitions.subject,
    definitions.role,
    definitions.cohort,
    definitions.accessRule,
  ];

  for (const tag of tags) {
    await session.query([tag]).each(({ entity }) => {
      ids.add(entity.id);
    });
  }

  const visible: string[] = [];

  for (const id of ids) {
    if (await may(id)) {
      visible.push(id);
    }
  }

  return visible;
}

function matchesAuditFilter(
  entry: EntityHistoryEntry,
  filter: Readonly<{
    actor?: string;
    since?: string;
    until?: string;
  }>,
): boolean {
  if (
    filter.actor !== undefined &&
    entry.actorId.toLowerCase() !== filter.actor.toLowerCase()
  ) {
    return false;
  }

  if (filter.since !== undefined && entry.createdAt < filter.since) {
    return false;
  }

  if (filter.until !== undefined && entry.createdAt > filter.until) {
    return false;
  }

  return true;
}

/** Query newest-first audit history across visible security entities. */
export async function tryQueryAudit(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  input?: SecurityAuditQuery,
): Promise<SecurityAuditList> {
  const query = securityAuditQuery.parse(input ?? {});
  const limit = query.limit ?? defaultSubjectPage;
  const offset = parseOffsetCursor(query.cursor);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const exempt = await isSuperuser(session, definitions, context.actorId);
      const may = async (id: string) =>
        exempt || (await session.hasResourceAccess(id, securityPreview));
      const targetIds = await collectTargetIds(
        session,
        definitions,
        may,
        query.entityId,
      );
      const entries: AuditEntry[] = [];

      for (const id of targetIds) {
        let history: EntityHistoryEntry[];

        try {
          history = await session.history(id, { limit: perEntityHistoryLimit });
        } catch (error) {
          if (error instanceof AccessError) {
            continue;
          }

          throw error;
        }

        for (const entry of history) {
          if (
            !matchesAuditFilter(entry, {
              ...(query.actor ? { actor: query.actor } : {}),
              ...(query.since ? { since: query.since } : {}),
              ...(query.until ? { until: query.until } : {}),
            })
          ) {
            continue;
          }

          const summary = summarizeHistoryEntry(entry);
          entries.push({
            sequence: entry.sequence,
            entityId: entry.entityId,
            actor: entry.actorId,
            operation: entry.command ?? entry.ops[0]?.op ?? "update",
            occurredAt: entry.createdAt,
            ...(summary ? { summary } : {}),
          });
        }
      }

      entries.sort(
        (left, right) =>
          compareUtf16(right.occurredAt, left.occurredAt) ||
          right.sequence - left.sequence ||
          compareUtf16(left.entityId, right.entityId),
      );
      const page = entries.slice(offset, offset + limit);
      const nextOffset = offset + page.length;
      return {
        entries: page,
        ...(nextOffset < entries.length
          ? { nextCursor: String(nextOffset) }
          : {}),
      };
    },
  );
}
