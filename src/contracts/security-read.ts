import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { roleMembershipPolicySchema, securityDecisionSchema } from "./security";
import { actionSchema, permissionVerbSchema } from "./security-catalogue";
import { cohortAssignmentSchema, labelSchema } from "./security-model";
import {
  securitySubjectListQuery,
  securitySubjectPage,
} from "./security-subjects";

/**
 * Contracts of the read models (docs/specs/security-module.md 5.7, U9): querying roles, cohorts,
 * the permission catalogue, and "who can do this?" for one action. Every query pages the way the
 * Subject query does (`limit` 1 to 100, an opaque `cursor`), and a row the caller may not see is
 * simply absent (D7).
 */

const version = z.number().int().nonnegative();

/** One page request, as a body-less call passes it: the same rules as the Subject query's. */
export const securityListPage = securitySubjectPage;
/** The same request as it arrives in a query string: `limit` is digits. */
export const securityListQuery = securitySubjectListQuery;

const description = z.string().trim().min(1).max(1000);

/** One role of the tenant. `system` roles (the Superuser) are listed but immutable through every route. */
export const securityRoleItemSchema = z
  .object({
    id: entityIdSchema,
    name: labelSchema.optional(),
    description: description.optional(),
    system: z.boolean(),
    version,
    policy: roleMembershipPolicySchema.optional(),
  })
  .strict();

export const securityRoleListSchema = z
  .object({
    roles: z.array(securityRoleItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

/** One cohort of the tenant: its identity, name, revision and the roles it assigns (never its rules). */
export const securityCohortItemSchema = z
  .object({
    id: entityIdSchema,
    name: labelSchema.optional(),
    description: description.optional(),
    version,
    roleIds: z.array(entityIdSchema),
    roleAssignments: z
      .array(
        z
          .object({
            roleId: entityIdSchema,
            assignment: cohortAssignmentSchema,
          })
          .strict(),
      )
      .optional(),
  })
  .strict();

export const securityCohortListSchema = z
  .object({
    cohorts: z.array(securityCohortItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

/**
 * One Subject that holds an action now, with the same `effect`, `source`, `expiresAt` and `paths` the explain route
 * gives for that action (the permission item of `securityDecisionSchema` is its single definition).
 */
export const securityHolderItemSchema =
  securityDecisionSchema.shape.permissions.element
    .omit({ action: true })
    .extend({ actor: actorIdSchema, name: labelSchema.optional() });

export const securityHolderListSchema = z
  .object({
    holders: z.array(securityHolderItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

/** One declared action: what the slices declared, and whether this tenant already holds its `Permission` entity. */
export const securityCatalogueItemSchema = z
  .object({
    action: actionSchema,
    label: z.string().min(1),
    description: z.string().min(1).optional(),
    slice: z.string().min(1),
    feature: z.string().min(1).optional(),
    area: z.string().min(1).optional(),
    module: z.string().min(1).optional(),
    resource: z.string().min(1).optional(),
    verb: permissionVerbSchema.optional(),
    inTenant: z.boolean(),
  })
  .strict();

export const securityCatalogueListSchema = z
  .object({ permissions: z.array(securityCatalogueItemSchema) })
  .strict();

const actionParams = z.object({ action: actionSchema }).strict();

export const securityHolderRoutes = Object.freeze({
  query: defineRoute({
    name: "security.holders.query",
    method: "GET",
    path: "/api/security/permissions/:action/holders",
    params: actionParams,
    query: securityListQuery,
    successStatus: 200,
    response: securityHolderListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export const securityCatalogueRoutes = Object.freeze({
  query: defineRoute({
    name: "security.catalogue.query",
    method: "GET",
    path: "/api/security/catalogue",
    successStatus: 200,
    response: securityCatalogueListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityRoleItem = z.output<typeof securityRoleItemSchema>;
export type SecurityRoleList = z.output<typeof securityRoleListSchema>;
export type SecurityCohortItem = z.output<typeof securityCohortItemSchema>;
export type SecurityCohortList = z.output<typeof securityCohortListSchema>;
export type SecurityHolderItem = z.output<typeof securityHolderItemSchema>;
export type SecurityHolderList = z.output<typeof securityHolderListSchema>;
export type SecurityCatalogueList = z.output<
  typeof securityCatalogueListSchema
>;
export type SecurityListPage = z.input<typeof securityListPage>;
export type SecurityListQuery = z.input<typeof securityListQuery>;
