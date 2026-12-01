import { actorIdSchema } from "../../contracts/context";
import type { VerifiedTenantContext } from "../../contracts/context";
import { securityPreviewPlan } from "../../contracts/security";
import type { SecurityPreviewPlan } from "../../contracts/security";
import { actionSchema } from "../../contracts/security-catalogue";
import { securityListPage } from "../../contracts/security-read";
import type {
  SecurityCohortItem,
  SecurityCohortList,
  SecurityHolderItem,
  SecurityHolderList,
  SecurityListPage,
  SecurityRoleItem,
  SecurityRoleList,
} from "../../contracts/security-read";
import {
  defaultSubjectPage,
  securitySubjectPage,
} from "../../contracts/security-subjects";
import type {
  SecuritySubjectItem,
  SecuritySubjectList,
  SecuritySubjectPage,
} from "../../contracts/security-subjects";
import { AccessError } from "../../index";
import type {
  Component,
  ReadSession,
  ReadSessionEntity,
  Relationship,
  Tag,
} from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import { explainPermissions } from "../policy/resolve";
import type { SecurityDecision } from "../policy/resolve";
import { wirePermission } from "../routes/wire";
import {
  canonicalSubjectActor,
  findSubject,
  rolePolicyOf,
  subjectStateOf,
} from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import type { SecurityContext } from "../shared/types";
import { collectPage, pagesOf } from "./listing";
import type { Collected, Listing } from "./listing";

/**
 * What the caller may see of the tenant's entities: a Superuser everything, anyone else the entities it holds a
 * `security.preview` grant on (the rule of the Subject list and of explain). Decided once per request.
 */
async function visibility(
  session: ReadSession,
  definitions: SecurityDefinitions,
  actor: string,
): Promise<(id: string) => Promise<boolean>> {
  const exempt = await isSuperuser(session, definitions, actor);
  return async (id) =>
    exempt || (await session.hasResourceAccess(id, securityPreview));
}

/** The page the caller asked for, with the defaults filled in. */
function requested(input: SecurityListPage | undefined) {
  const page = securityListPage.parse(input ?? {});
  return {
    limit: page.limit ?? defaultSubjectPage,
    ...(page.cursor === undefined ? {} : { cursor: page.cursor }),
  };
}

/** Shared paged listing helper for security entities (roles and cohorts) visible to the caller. */
async function querySecurityEntities<TItem>(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  spec: Readonly<{
    tag: Tag;
    include: readonly (Component | Relationship)[];
    input?: SecurityListPage;
    mapItem: (entity: ReadSessionEntity) => TItem;
  }>,
): Promise<Collected<TItem>> {
  const page = requested(spec.input);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const may = await visibility(session, definitions, context.actorId);
      const listing: Listing<TItem> = {
        fetch: pagesOf(session, spec.tag),
        load: (ids) => session.loadMany(ids, { include: spec.include }),
        visible: (entity) => may(entity.id),
        item: async (entity) => spec.mapItem(entity),
      };
      return collectPage(listing, page);
    },
  );
}

/** One page of the tenant's roles the caller may inspect, the System roles among them. */
export async function queryRoles(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input?: SecurityListPage,
): Promise<SecurityRoleList> {
  const { definitions } = ctx;
  const { items, nextCursor } = await querySecurityEntities<SecurityRoleItem>(
    ctx,
    context,
    {
      tag: definitions.role,
      include: [definitions.label, definitions.version, definitions.rolePolicy],
      ...(input === undefined ? {} : { input }),
      mapItem: (role) => {
        const name = role.get(definitions.label);
        const policy = rolePolicyOf(role, definitions);
        return {
          id: role.id,
          ...(name === undefined ? {} : { name }),
          system: role.has(definitions.system),
          version: role.get(definitions.version) ?? 0,
          ...(policy === undefined ? {} : { policy }),
        };
      },
    },
  );
  return { roles: items, ...(nextCursor ? { nextCursor } : {}) };
}

/** One page of the tenant's cohorts the caller may inspect; the rules stay out (they are read by `explain` and `preview`). */
export async function queryCohorts(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input?: SecurityListPage,
): Promise<SecurityCohortList> {
  const { definitions } = ctx;
  const { items, nextCursor } = await querySecurityEntities<SecurityCohortItem>(
    ctx,
    context,
    {
      tag: definitions.cohort,
      include: [definitions.label, definitions.version, definitions.assigns],
      ...(input === undefined ? {} : { input }),
      mapItem: (cohort) => {
        const name = cohort.get(definitions.label);
        return {
          id: cohort.id,
          ...(name === undefined ? {} : { name }),
          version: cohort.get(definitions.version) ?? 0,
          roleIds: [...cohort.targets(definitions.assigns)],
        };
      },
    },
  );
  return { cohorts: items, ...(nextCursor ? { nextCursor } : {}) };
}

/**
 * One page of the Subjects that may do `action` now, as the resolver decides it (D-55): each visible Subject of the
 * page is explained by `explainPermissions`, exactly as the explain route does, and listed when the action is among its
 * allowed ones. The page examines at most `limit` visible Subjects, so it can list fewer than `limit` holders, even
 * none, while `nextCursor` says more Subjects follow. A suspended, archived or unresolved Subject holds nothing.
 */
export async function queryHolders(
  { definitions, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  rawAction: string,
  input?: SecurityListPage,
): Promise<SecurityHolderList> {
  const action = actionSchema.parse(rawAction);
  const page = requested(input);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      if (!catalogue.has(action)) {
        throw new AccessError("not_found");
      }

      const may = await visibility(session, definitions, context.actorId);
      const listing: Listing<SecurityHolderItem> = {
        fetch: pagesOf(session, definitions.subject),
        load: (ids) => session.loadMany(ids, { include: [definitions.label] }),
        visible: async (subject) =>
          canonicalSubjectActor(subject.name) !== undefined &&
          (await may(subject.id)),
        item: async (subject) => {
          const actor = canonicalSubjectActor(subject.name);

          // The resolver finds a Subject by its path; only the entity at that path can hold anything.
          if (
            actor === undefined ||
            (await findSubject(session, definitions, actor))?.id !== subject.id
          ) {
            return undefined;
          }

          const decision = await explainPermissions(
            session,
            definitions,
            actor,
            undefined,
            { catalogue },
          );
          const paths = decision.permissions.get(action);

          if (paths === undefined) {
            return undefined;
          }

          const name = subject.get(definitions.label);
          return {
            actor,
            ...(name === undefined ? {} : { name }),
            ...wirePermission(paths, decision.effects?.get(action)),
          };
        },
      };
      const { items, nextCursor } = await collectPage(listing, page);
      return { holders: items, ...(nextCursor ? { nextCursor } : {}) };
    },
  );
}

/**
 * One page of the tenant's live Subjects the caller may inspect (`security.preview`: a Superuser sees all, anyone else
 * the Subjects it holds a grant on). An offboarded Subject is archived and absent. A Subject with no `State` is
 * `unresolved`, one with no `Label` has no name, and one whose entity name is not an actor id is not listed. A
 * Subject the caller may not inspect leaves no trace in the page, not even a short one (D7, D-55).
 */
export async function querySubjects(
  { definitions, read }: SecurityContext,
  context: VerifiedTenantContext,
  input: SecuritySubjectPage,
): Promise<SecuritySubjectList> {
  const query = securitySubjectPage.parse(input);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const may = await visibility(session, definitions, context.actorId);
      const listing: Listing<SecuritySubjectItem> = {
        fetch: pagesOf(session, definitions.subject),
        load: (ids) =>
          session.loadMany(ids, {
            include: [
              definitions.state,
              definitions.label,
              definitions.version,
              definitions.receives,
            ],
          }),
        visible: async (subject) => {
          const actor = canonicalSubjectActor(subject.name);
          return (
            actor !== undefined &&
            (await findSubject(session, definitions, actor))?.id ===
              subject.id &&
            (await may(subject.id))
          );
        },
        item: async (subject) => {
          const actor = canonicalSubjectActor(subject.name);

          if (actor === undefined) {
            return undefined;
          }

          const name = subject.get(definitions.label);
          return {
            actor,
            ...(name === undefined ? {} : { name }),
            state: subjectStateOf(subject, definitions) ?? "unresolved",
            version: subject.get(definitions.version) ?? 0,
            roleIds: [...subject.targets(definitions.receives)],
          };
        },
      };
      const { items, nextCursor } = await collectPage(listing, {
        limit: query.limit ?? defaultSubjectPage,
        ...(query.cursor === undefined ? {} : { cursor: query.cursor }),
      });
      return { subjects: items, ...(nextCursor ? { nextCursor } : {}) };
    },
  );
}

/** Redact cohorts and cohort-derived permission paths that the caller may not inspect. */
async function redactDecisionCohorts(
  session: ReadSession,
  definitions: SecurityDefinitions,
  decision: SecurityDecision,
): Promise<SecurityDecision> {
  const visibleCohorts = new Set<string>();
  await session
    .query([definitions.cohort])
    .granted(securityPreview)
    .each(({ entity }) => {
      visibleCohorts.add(entity.id);
    });
  const cohorts = decision.cohorts.filter((cohort) =>
    visibleCohorts.has(cohort.cohortId),
  );
  const permissions = new Map(
    [...decision.permissions].map(([action, paths]) => [
      action,
      paths.filter(
        (path) =>
          path.cohortId === undefined || visibleCohorts.has(path.cohortId),
      ),
    ]),
  );
  return { ...decision, cohorts, permissions };
}

/** Explain or preview an actor's resolved permissions, redacting cohorts outside the caller's inspect scope. */
export async function explain(
  { definitions, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
  rawActor: string,
  proposed?: SecurityPreviewPlan,
): Promise<SecurityDecision> {
  const actor = actorIdSchema.parse(rawActor);
  const change = proposed && securityPreviewPlan.parse(proposed);
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const subject = await findSubject(session, definitions, actor);

      if (!subject) {
        throw new AccessError("not_found");
      }

      const superuser = await isSuperuser(
        session,
        definitions,
        context.actorId,
      );
      const mayInspect = async (id: string) =>
        superuser || (await session.hasResourceAccess(id, securityPreview));

      if (!(await mayInspect(subject.id))) {
        throw new AccessError("not_found");
      }

      if (change && !(await mayInspect(change.cohortId))) {
        throw new AccessError("not_found");
      }

      const decision = await explainPermissions(
        session,
        definitions,
        actor,
        change ? new Map([[change.cohortId, change.rules]]) : undefined,
        { catalogue },
      );

      if (superuser || !decision.cohorts.length) {
        return decision;
      }

      return redactDecisionCohorts(session, definitions, decision);
    },
  );
}
