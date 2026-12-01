import { z } from "zod";
import { actorIdSchema, entityIdSchema, tenantIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { actionSchema, permissionVerbSchema } from "./security-catalogue";
import { instantSchema, labelSchema } from "./security-model";

/** How an active role membership was conferred on the Subject. */
export const securityMeProvenanceSchema = z.enum([
  "manual",
  "cohort",
  "rolePolicy",
  "optIn",
  "everyone",
]);

/** Active role summary returned for the authenticated caller. */
export const securityMeRoleSchema = z
  .object({
    id: entityIdSchema,
    name: labelSchema.optional(),
    system: z.boolean(),
    provenance: z.array(securityMeProvenanceSchema),
  })
  .strict();

/** Catalogue action with resolved grant, feature-flag, and combined allowance state. */
export const securityMeCatalogueItemSchema = z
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
    granted: z.boolean(),
    featureEnabled: z.boolean(),
    allowed: z.boolean(),
  })
  .strict();

/** Explicitly denied action trace from a personal or role rule/hold. */
export const securityMeDeniedItemSchema = z
  .object({
    action: actionSchema,
    source: z.enum(["personal", "role"]),
    expiresAt: instantSchema.optional(),
  })
  .strict();

/** Authenticated caller's own resolved access, roles, feature flags, and catalogue view. */
export const securityMeSchema = z
  .object({
    actor: actorIdSchema,
    tenantId: tenantIdSchema,
    name: labelSchema.optional(),
    state: z.enum(["active", "invited", "suspended", "unresolved"]),
    managed: z.boolean(),
    superuser: z.boolean(),
    roles: z.array(securityMeRoleSchema),
    permissions: z.array(actionSchema),
    denied: z.array(securityMeDeniedItemSchema),
    features: z.record(z.string().min(1), z.boolean()),
    catalogue: z.array(securityMeCatalogueItemSchema),
    evaluatedAt: instantSchema,
  })
  .strict();

/** Route contract for `GET /api/security/me`; omits `permission` so any active tenant member can self-inspect. */
export const securityMeRoutes = Object.freeze({
  self: defineRoute({
    name: "security.self.inspect",
    method: "GET",
    path: "/api/security/me",
    successStatus: 200,
    response: securityMeSchema,
    errors: commonErrors,
  }),
});

export type SecurityMe = z.output<typeof securityMeSchema>;
export type SecurityMeRole = z.output<typeof securityMeRoleSchema>;
export type SecurityMeCatalogueItem = z.output<
  typeof securityMeCatalogueItemSchema
>;
export type SecurityMeDeniedItem = z.output<typeof securityMeDeniedItemSchema>;
