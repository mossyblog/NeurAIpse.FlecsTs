import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { securityReceiptSchema } from "./security";
import { actionSchema } from "./security-catalogue";
import { grantEffectSchema, instantSchema } from "./security-model";
import { maxRoleGrants } from "./security-roles";

/**
 * Contracts of access assignment (docs/specs/security-module.md 5.7): give a Subject a role (`Receives` edge with an
 * `Assignment` value), a direct hold (`Holds` edge with a `Grant` value) or a ceiling (`Delegates` edges), and take
 * them away. Every plan carries the revision of the Subject it changes (I7), and every route answers the Subject's id.
 */

const version = z.number().int().nonnegative();

/**
 * The body of `PUT /api/security/subjects/:actor/roles/:roleId`. Without `revise` the call registers the assignment and a
 * second one for the same Subject and role is `assignment_exists`; with `revise: true` it changes the existing one and a
 * missing one is `not_found` (D-45). The assignment is always manual; `expiresAt` is the canonical instant only (D-22)
 * and is refused for the Superuser role.
 */
export const securityAssignmentPlan = z
  .object({
    version,
    enabled: z.boolean(),
    expiresAt: instantSchema.optional(),
    revise: z.boolean().optional(),
  })
  .strict();

/** The body of the two removals: the revision of the Subject the caller saw. */
export const securityRemovalPlan = z.object({ version }).strict();

/** The body of `PUT /api/security/subjects/:actor/permissions/:action`: a direct allow or deny, with `revise` as for assignments. */
export const securityHoldPlan = z
  .object({
    version,
    effect: grantEffectSchema,
    enabled: z.boolean(),
    expiresAt: instantSchema.optional(),
    revise: z.boolean().optional(),
  })
  .strict();

/** The body of `PUT /api/security/subjects/:actor/delegation`: the complete ceiling, the actions the Subject may hand out. */
export const securityDelegationPlan = z
  .object({
    version,
    actions: z
      .array(actionSchema)
      .max(maxRoleGrants)
      .refine((actions) => actions.length === new Set(actions).size),
  })
  .strict();

const subjectParams = z.object({ actor: actorIdSchema }).strict();
const assignmentParams = z
  .object({ actor: actorIdSchema, roleId: entityIdSchema })
  .strict();
const holdParams = z
  .object({ actor: actorIdSchema, action: actionSchema })
  .strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityAssignmentRoutes = Object.freeze({
  save: defineRoute({
    name: "security.assignments.save",
    method: "PUT",
    path: "/api/security/subjects/:actor/roles/:roleId",
    idempotent: true,
    params: assignmentParams,
    body: securityAssignmentPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, last_superuser: 409, assignment_exists: 409 },
    permission: "security.users.assign",
  }),
  remove: defineRoute({
    name: "security.assignments.remove",
    method: "DELETE",
    path: "/api/security/subjects/:actor/roles/:roleId",
    idempotent: true,
    params: assignmentParams,
    body: securityRemovalPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, last_superuser: 409 },
    permission: "security.users.assign",
  }),
});

export const securityHoldRoutes = Object.freeze({
  save: defineRoute({
    name: "security.holds.save",
    method: "PUT",
    path: "/api/security/subjects/:actor/permissions/:action",
    idempotent: true,
    params: holdParams,
    body: securityHoldPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, assignment_exists: 409 },
    permission: "security.users.assign",
  }),
  remove: defineRoute({
    name: "security.holds.remove",
    method: "DELETE",
    path: "/api/security/subjects/:actor/permissions/:action",
    idempotent: true,
    params: holdParams,
    body: securityRemovalPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.users.assign",
  }),
});

export const securityDelegationRoutes = Object.freeze({
  save: defineRoute({
    name: "security.delegations.save",
    method: "PUT",
    path: "/api/security/subjects/:actor/delegation",
    idempotent: true,
    params: subjectParams,
    body: securityDelegationPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.delegation.save",
  }),
});

export type SecurityAssignmentPlan = z.input<typeof securityAssignmentPlan>;
export type SecurityRemovalPlan = z.input<typeof securityRemovalPlan>;
export type SecurityHoldPlan = z.input<typeof securityHoldPlan>;
export type SecurityDelegationPlan = z.input<typeof securityDelegationPlan>;
