import { actionSchema } from "../../contracts/security-catalogue";
import type { VerifiedTenantContext } from "../../contracts/context";
import type { SecurityCatalogueList } from "../../contracts/security-read";
import { AccessError } from "../../index";
import type { PermissionCatalogue, Session, SessionEntity } from "../../index";
import { securityPermissionPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { securityFeature, securityPreview } from "../permissions";
import type { SecurityContext } from "../shared/types";

/** The path holds something that is not this permission (or a different action's): the entity is not found as one. */
function needs(ok: boolean, entity: SessionEntity): SessionEntity {
  if (!ok) {
    throw new AccessError("not_found");
  }

  return entity;
}

/**
 * The tenant's `Permission` entity for a declared action, created on first use (docs/specs/security-module.md 5.3).
 * It refuses, before touching storage, an action no slice declared (`validation_failed`) and one the caller may not
 * hand out (`forbidden`). An existing entity is reused as it is, and a new one is created by path so concurrent callers
 * converge on one entity.
 * @param session - The command's session.
 * @param definitions - The security definitions.
 * @param catalogue - The sealed catalogue (`SliceContext.catalogue`).
 * @param ceiling - The actions the caller may hand out.
 * @param action - The action to materialise.
 * @returns The permission entity.
 * @throws AccessError `validation_failed`, `forbidden`, or `not_found`.
 */
export async function ensurePermission(
  session: Session,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  ceiling: ReadonlySet<string>,
  action: string,
): Promise<SessionEntity> {
  const parsed = actionSchema.safeParse(action);
  const entry = parsed.success ? catalogue.get(parsed.data) : undefined;

  if (!entry) {
    throw new AccessError("validation_failed", "undeclared permission");
  }

  if (!ceiling.has(entry.action)) {
    throw new AccessError("forbidden");
  }

  const path = securityPermissionPath(entry.action);
  const isThis = (entity: SessionEntity) =>
    !entity.isArchived &&
    entity.has(definitions.permission) &&
    entity.get(definitions.action) === entry.action;
  const found = await session.lookup(path);

  if (found) {
    return needs(isThis(found), found);
  }

  const entity = await session.create({ path });

  if (isThis(entity)) {
    return entity;
  }

  needs(
    !entity.has(definitions.permission) && !entity.get(definitions.action),
    entity,
  );

  entity.set(definitions.action, entry.action);
  entity.add(definitions.permission);
  entity.set(definitions.label, entry.label);
  return entity;
}

/** Every declared action with the slice that declared it, and whether this tenant already holds its `Permission` entity. */
export async function queryCatalogue(
  { definitions, read, catalogue }: SecurityContext,
  context: VerifiedTenantContext,
): Promise<SecurityCatalogueList> {
  return read(
    context,
    { permission: securityPreview, feature: securityFeature },
    async (session) => {
      const permissions: SecurityCatalogueList["permissions"] = [];

      for (const entry of catalogue.entries) {
        const entity = await session.lookup(
          securityPermissionPath(entry.action),
        );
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

      return { permissions };
    },
  );
}
