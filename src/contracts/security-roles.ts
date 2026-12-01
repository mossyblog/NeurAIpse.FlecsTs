import { z } from "zod";
import { entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { roleMembershipPolicySchema, securityReceiptSchema } from "./security";
import { actionSchema } from "./security-catalogue";
import {
  grantEffectSchema,
  instantSchema,
  labelSchema,
} from "./security-model";
import { securityListQuery, securityRoleListSchema } from "./security-read";

/**
 * Contracts of role lifecycle (docs/specs/security-module.md 5.7). A new role has a name and no grants;
 * its grants and a later rename go through `PUT /api/security/roles/:roleId`.
 */

const version = z.number().int().nonnegative();
const distinct = <T extends z.ZodType<string>>(item: T) =>
  z.array(item).refine((items) => items.length === new Set(items).size);

/** The most grants one role or one ceiling may hold: bounds the edges and pair values one command writes. */
export const maxRoleGrants = 256;

/**
 * One grant of a role with its `Grant` pair value (spec 5.2): an allow or deny of one action, optionally disabled or
 * expiring. The expiry is the canonical instant `YYYY-MM-DDTHH:mm:ss.sssZ` only; anything else is rejected, not normalised (D-22).
 */
export const securityRoleGrant = z
  .object({
    action: actionSchema,
    effect: grantEffectSchema,
    enabled: z.boolean(),
    expiresAt: instantSchema.optional(),
  })
  .strict();

const description = z.string().trim().min(1).max(1000);

/** The body of `POST /api/security/roles`: the display name and optional description or membership policy. */
export const securityRoleRegistrationPlan = z
  .object({
    name: labelSchema,
    description: description.optional(),
    policy: roleMembershipPolicySchema.optional(),
  })
  .strict();

/**
 * Save a role: its display name and its grants. `actions` are plain allows (the default grant); `grants` carry an explicit
 * effect, enabled flag and expiry. When either is given the two together are the role's complete set of grants; when
 * neither is, the grants are left as they are, so a rename needs no list. `name` omitted leaves the Label alone.
 */
export const securityRolePlan = z
  .object({
    roleId: entityIdSchema,
    version,
    name: labelSchema.optional(),
    description: description.optional(),
    policy: roleMembershipPolicySchema.optional(),
    actions: distinct(actionSchema).optional(),
    grants: z.array(securityRoleGrant).optional(),
  })
  .strict()
  .refine((plan) => {
    const actions = [
      ...(plan.actions ?? []),
      ...(plan.grants ?? []).map((grant) => grant.action),
    ];

    return (
      actions.length <= maxRoleGrants &&
      new Set(actions).size === actions.length
    );
  });

const roleParams = z.object({ roleId: entityIdSchema }).strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityRoleRoutes = Object.freeze({
  register: defineRoute({
    name: "security.roles.register",
    method: "POST",
    path: "/api/security/roles",
    idempotent: true,
    body: securityRoleRegistrationPlan,
    successStatus: 201,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  save: defineRoute({
    name: "security.roles.save",
    method: "PUT",
    path: "/api/security/roles/:roleId",
    idempotent: true,
    params: roleParams,
    body: securityRolePlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  query: defineRoute({
    name: "security.roles.query",
    method: "GET",
    path: "/api/security/roles",
    query: securityListQuery,
    successStatus: 200,
    response: securityRoleListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityRoleRegistrationPlan = z.input<
  typeof securityRoleRegistrationPlan
>;
export type SecurityRolePlan = z.input<typeof securityRolePlan>;
