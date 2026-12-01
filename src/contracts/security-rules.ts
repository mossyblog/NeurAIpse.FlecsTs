import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { securityReceiptSchema } from "./security";
import { accessRuleSpecSchema } from "./security-model";
import { securityListQuery } from "./security-read";

/**
 * Contracts for ordered `AccessRule` entities: register, save, remove, reorder and query rules
 * targeting a Role, Cohort, Subject or Everyone.
 */

export const maxReorderRules = 200;

const version = z.number().int().nonnegative();
const priority = z.number().int().min(0).max(100000);

export const securityAccessRuleTargetKindSchema = z.enum([
  "role",
  "cohort",
  "subject",
  "everyone",
]);

/** Register a new ordered access rule targeting a role, cohort, subject or everyone. */
export const securityAccessRuleRegistrationPlan = z
  .object({
    targetKind: securityAccessRuleTargetKindSchema,
    targetId: entityIdSchema.optional(),
    actor: actorIdSchema.optional(),
    spec: accessRuleSpecSchema,
  })
  .strict()
  .superRefine((value, context) => {
    const issue = (message: string, path: string) =>
      context.addIssue({ code: "custom", message, path: [path] });

    if (value.targetKind === "role" || value.targetKind === "cohort") {
      if (value.targetId === undefined) {
        issue("a role or cohort rule needs a targetId", "targetId");
      }

      if (value.actor !== undefined) {
        issue("a role or cohort rule must not specify an actor", "actor");
      }

      return;
    }

    if (value.targetKind === "subject") {
      if (value.actor === undefined) {
        issue("a subject rule needs an actor", "actor");
      }

      if (value.targetId !== undefined) {
        issue("a subject rule must not specify a targetId", "targetId");
      }

      return;
    }

    if (value.targetId !== undefined) {
      issue("an everyone rule must not specify a targetId", "targetId");
    }

    if (value.actor !== undefined) {
      issue("an everyone rule must not specify an actor", "actor");
    }
  });

/** Save updated specification of an existing ordered access rule. */
export const securityAccessRuleSavePlan = z
  .object({
    ruleId: entityIdSchema,
    version,
    spec: accessRuleSpecSchema,
  })
  .strict();

/** Remove an ordered access rule at the expected revision. */
export const securityAccessRuleRemovePlan = z.object({ version }).strict();

/** One item in a batch priority reorder of ordered access rules. */
export const securityAccessRuleReorderItemSchema = z
  .object({
    ruleId: entityIdSchema,
    version,
    priority,
  })
  .strict();

/** Reorder multiple ordered access rules in one atomic command. */
export const securityAccessRuleReorderPlan = z
  .object({
    items: z
      .array(securityAccessRuleReorderItemSchema)
      .min(1)
      .max(maxReorderRules)
      .refine(
        (items) =>
          items.length === new Set(items.map((item) => item.ruleId)).size,
      ),
  })
  .strict();

/** Receipt returned by a batch rule reorder. */
export const securityAccessRuleReorderReceiptSchema = z
  .object({ ids: z.array(entityIdSchema) })
  .strict();

/** One ordered access rule as queried. */
export const securityAccessRuleItemSchema = z
  .object({
    id: entityIdSchema,
    version,
    targetKind: securityAccessRuleTargetKindSchema,
    targetId: entityIdSchema.optional(),
    actor: actorIdSchema.optional(),
    spec: accessRuleSpecSchema,
  })
  .strict();

export const securityAccessRuleListSchema = z
  .object({
    rules: z.array(securityAccessRuleItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

const ruleParams = z.object({ ruleId: entityIdSchema }).strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityRuleRoutes = Object.freeze({
  register: defineRoute({
    name: "security.rules.register",
    method: "POST",
    path: "/api/security/rules",
    idempotent: true,
    body: securityAccessRuleRegistrationPlan,
    successStatus: 201,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  reorder: defineRoute({
    name: "security.rules.reorder",
    method: "POST",
    path: "/api/security/rules/reorder",
    idempotent: true,
    body: securityAccessRuleReorderPlan,
    successStatus: 200,
    response: securityAccessRuleReorderReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  save: defineRoute({
    name: "security.rules.save",
    method: "PUT",
    path: "/api/security/rules/:ruleId",
    idempotent: true,
    params: ruleParams,
    body: securityAccessRuleSavePlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  remove: defineRoute({
    name: "security.rules.remove",
    method: "DELETE",
    path: "/api/security/rules/:ruleId",
    idempotent: true,
    params: ruleParams,
    body: securityAccessRuleRemovePlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.configure",
  }),
  query: defineRoute({
    name: "security.rules.query",
    method: "GET",
    path: "/api/security/rules",
    query: securityListQuery,
    successStatus: 200,
    response: securityAccessRuleListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityAccessRuleTargetKind = z.infer<
  typeof securityAccessRuleTargetKindSchema
>;
export type SecurityAccessRuleRegistrationPlan = z.input<
  typeof securityAccessRuleRegistrationPlan
>;
export type SecurityAccessRuleSavePlan = z.input<
  typeof securityAccessRuleSavePlan
>;
export type SecurityAccessRuleRemovePlan = z.input<
  typeof securityAccessRuleRemovePlan
>;
export type SecurityAccessRuleReorderPlan = z.input<
  typeof securityAccessRuleReorderPlan
>;
export type SecurityAccessRuleItem = z.output<
  typeof securityAccessRuleItemSchema
>;
export type SecurityAccessRuleList = z.output<
  typeof securityAccessRuleListSchema
>;
