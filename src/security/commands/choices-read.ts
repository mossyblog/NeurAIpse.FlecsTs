import type { z } from "zod";
import type { VerifiedTenantContext } from "../../contracts/context";
import type {
  SecurityChoiceItem,
  SecurityChoiceList,
} from "../../contracts/security-choices";
import { assignmentSchema } from "../../contracts/security-model";
import type {
  approvalStateSchema,
  Assignment,
  membershipChoiceSchema,
} from "../../contracts/security-model";
import type { ReadSession, ReadSessionEntity } from "../../index";
import { securityFeature, securityPreview } from "../permissions";
import {
  canonicalSubjectActor,
  findSubject,
  isMalformed,
} from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";

type ApprovalState = z.infer<typeof approvalStateSchema>;
type MembershipChoice = z.infer<typeof membershipChoiceSchema>;

export type SecurityChoiceQuery = Readonly<{
  limit?: number;
  cursor?: string;
  actor?: string;
  roleId?: string;
  approval?: ApprovalState;
  choice?: MembershipChoice;
}>;

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

async function parseChoiceAssignment(
  subject: ReadSessionEntity,
  defs: SecurityContext["definitions"],
  roleId: string,
): Promise<Assignment | undefined> {
  try {
    const raw = await subject.fetch(defs.assignment, roleId);
    const parsed = raw ? assignmentSchema.safeParse(raw) : undefined;
    return parsed?.success && parsed.data.kind === "choice"
      ? parsed.data
      : undefined;
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

async function loadQuerySubjects(
  session: ReadSession,
  defs: SecurityContext["definitions"],
  actor: string | undefined,
): Promise<ReadSessionEntity[]> {
  if (actor) {
    const subject = await findSubject(session, defs, actor);
    return subject ? [subject] : [];
  }

  const ids: string[] = [];
  await session.query([defs.subject]).each((row) => {
    ids.push(row.entity.id);
  });
  const loaded = await session.loadMany(ids);
  return ids
    .map((id) => loaded.get(id))
    .filter((s): s is ReadSessionEntity => !!s && !s.isArchived);
}

async function collectChoices(
  session: ReadSession,
  defs: SecurityContext["definitions"],
  actorId: string,
  query: SecurityChoiceQuery,
): Promise<SecurityChoiceItem[]> {
  const superuser = await isSuperuser(session, defs, actorId);
  const subjects = await loadQuerySubjects(session, defs, query.actor);
  const roleIds = new Set<string>(
    subjects.flatMap((s) => [...s.targets(defs.receives)]),
  );
  const roles = roleIds.size
    ? await session.loadMany([...roleIds])
    : new Map<string, ReadSessionEntity>();
  const items: SecurityChoiceItem[] = [];

  for (const subject of subjects) {
    if (
      !superuser &&
      !(await session.hasResourceAccess(subject.id, securityPreview))
    ) {
      continue;
    }

    const actor = canonicalSubjectActor(subject.name);

    if (!actor) {
      continue;
    }

    for (const roleId of subject.targets(defs.receives)) {
      const a = await parseChoiceAssignment(subject, defs, roleId);

      if (!a?.choice || a.choice === "none") {
        continue;
      }

      const role = roles.get(roleId);
      const name = role && !role.isArchived ? role.get(defs.label) : undefined;
      const item: SecurityChoiceItem = {
        actor,
        roleId,
        ...(typeof name === "string" && name ? { roleName: name } : {}),
        choice: a.choice,
        approval: a.approval ?? "notRequired",
        ...(a.requestedAt === undefined ? {} : { requestedAt: a.requestedAt }),
        ...(a.decidedAt === undefined ? {} : { decidedAt: a.decidedAt }),
        ...(a.expiresAt === undefined ? {} : { expiresAt: a.expiresAt }),
      };

      if (
        (!query.roleId || item.roleId === query.roleId) &&
        (!query.approval || item.approval === query.approval) &&
        (!query.choice || item.choice === query.choice)
      ) {
        items.push(item);
      }
    }
  }

  return items.sort((a, b) => cmp(a.actor, b.actor) || cmp(a.roleId, b.roleId));
}

/** Query opt-in and opt-out membership choices across visible Subjects, paginated. */
export async function tryQueryChoices(
  security: SecurityContext,
  context: VerifiedTenantContext,
  query: SecurityChoiceQuery = {},
): Promise<SecurityChoiceList> {
  const limit = Math.min(Math.max(1, query.limit ?? 50), 100);
  return security.read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const items = await collectChoices(
        session,
        security.definitions,
        context.actorId,
        query,
      );
      const keyOf = (i: SecurityChoiceItem) => `${i.actor}:${i.roleId}`;
      const start = query.cursor
        ? items.findIndex((i) => keyOf(i) === query.cursor) + 1
        : 0;
      const slice = items.slice(start, start + limit);
      const last = slice[slice.length - 1];
      const nextCursor =
        start + limit < items.length && last ? keyOf(last) : undefined;
      return nextCursor ? { choices: slice, nextCursor } : { choices: slice };
    },
  );
}
