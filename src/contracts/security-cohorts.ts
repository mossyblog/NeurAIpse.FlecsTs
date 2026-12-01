import { z } from "zod";
import { entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { securityReceiptSchema, securityRulesSchema } from "./security";
import { cohortAssignmentSchema, labelSchema } from "./security-model";
import { securityCohortListSchema, securityListQuery } from "./security-read";

/**
 * Contracts of cohort lifecycle (docs/specs/security-module.md 5.7): register a cohort and save
 * its rules and assigned roles.
 */

const version = z.number().int().nonnegative();
const distinct = <T extends z.ZodType<string>>(item: T) =>
  z.array(item).refine((items) => items.length === new Set(items).size);

const description = z.string().trim().min(1).max(1000);

/** Per-role opt-in / approval settings carried on a Cohort's `Assigns` edge. */
export const securityCohortRoleAssignmentSchema = z
  .object({
    roleId: entityIdSchema,
    assignment: cohortAssignmentSchema,
  })
  .strict();

/** The body of `POST /api/security/cohorts`: the display name; its rules and roles go through `securityCohortRoutes.save`. */
export const securityCohortRegistrationPlan = z
  .object({
    name: labelSchema,
    description: description.optional(),
  })
  .strict();

export const securityCohortPlan = z
  .object({
    cohortId: entityIdSchema,
    version,
    /** The display name (the `Label`); omitted leaves it as it is. */
    name: labelSchema.optional(),
    description: description.optional(),
    roleIds: distinct(entityIdSchema),
    roleAssignments: z
      .array(securityCohortRoleAssignmentSchema)
      .refine(
        (items) =>
          items.length === new Set(items.map((item) => item.roleId)).size,
      )
      .optional(),
    rules: securityRulesSchema,
  })
  .strict();

const cohortParams = z.object({ cohortId: entityIdSchema }).strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityCohortRoutes = Object.freeze({
  register: defineRoute({
    name: "security.cohorts.register",
    method: "POST",
    path: "/api/security/cohorts",
    idempotent: true,
    body: securityCohortRegistrationPlan,
    successStatus: 201,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  save: defineRoute({
    name: "security.cohorts.save",
    method: "PUT",
    path: "/api/security/cohorts/:cohortId",
    idempotent: true,
    params: cohortParams,
    body: securityCohortPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  query: defineRoute({
    name: "security.cohorts.query",
    method: "GET",
    path: "/api/security/cohorts",
    query: securityListQuery,
    successStatus: 200,
    response: securityCohortListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityCohortRegistrationPlan = z.input<
  typeof securityCohortRegistrationPlan
>;
export type SecurityCohortPlan = z.input<typeof securityCohortPlan>;
