import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { accessRuleScopeSchema, actionSchema } from "./security-catalogue";
import { normalizeInstant, type OperandKind } from "../rules";
import {
  grantEffectSchema,
  instantSchema,
  labelSchema,
} from "./security-model";

/** The type each fact field holds; ordering operators exist only for `number` and `instant` fields. */
export const securityFactKinds = {
  department: "text",
  employment: "text",
  assignment: "text",
  level: "number",
  contractor: "boolean",
  startedAt: "instant",
  email: "text",
  jobTitle: "text",
  team: "text",
  site: "text",
} as const satisfies Record<string, OperandKind>;
export const securityFactFieldSchema = z.enum([
  "department",
  "employment",
  "assignment",
  "level",
  "contractor",
  "startedAt",
  "email",
  "jobTitle",
  "team",
  "site",
]);

/** Largest rule set and criteria list a cohort may store (bounds the work of one evaluation and the policy JSONB). */
export const maxCohortRules = 64;
export const maxRuleCriteria = 16;
const text = z.string().min(1).max(200);
/** Finite and exactly representable, so JSON round trips and every comparison agree. */
const number = z
  .number()
  .refine((value) => Math.abs(value) <= Number.MAX_SAFE_INTEGER);
/** A real calendar instant in UTC, `YYYY-MM-DDTHH:mm:ss[.ffffff]Z`. */
const instant = z
  .string()
  .refine((value) => normalizeInstant(value) !== undefined);
export const securityFactsSchema = z
  .object({
    department: text.optional(),
    employment: text.optional(),
    assignment: text.optional(),
    level: number.optional(),
    contractor: z.boolean().optional(),
    startedAt: instant.optional(),
    email: text.optional(),
    jobTitle: text.optional(),
    team: text.optional(),
    site: text.optional(),
  })
  .strict();
const equality = z.enum(["equals", "differs"]);
const ordering = z.enum([
  "equals",
  "differs",
  "less",
  "lessOrEqual",
  "greater",
  "greaterOrEqual",
]);
/** One criterion per fact field: its operand type fixes the value type and the operators allowed. */
const criterionFor = <
  Field extends SecurityFactField,
  Operators extends z.ZodType<string>,
  Value extends z.ZodType,
>(
  field: Field,
  operator: Operators,
  value: Value,
) => z.object({ field: z.literal(field), operator, value }).strict();
const criterion = z.discriminatedUnion("field", [
  criterionFor("department", equality, text),
  criterionFor("employment", equality, text),
  criterionFor("assignment", equality, text),
  criterionFor("level", ordering, number),
  criterionFor("contractor", equality, z.boolean()),
  criterionFor("startedAt", ordering, instant),
  criterionFor("email", equality, text),
  criterionFor("jobTitle", equality, text),
  criterionFor("team", equality, text),
  criterionFor("site", equality, text),
]);
export const securityRulesSchema = z
  .array(
    z
      .object({
        key: z.string().regex(/^[A-Za-z][A-Za-z0-9-]*$/),
        when: z.enum(["all", "any"]),
        criteria: z
          .tuple([criterion])
          .rest(criterion)
          .refine((criteria) => criteria.length <= maxRuleCriteria),
        then: z.enum(["include", "exclude"]),
      })
      .strict(),
  )
  .max(maxCohortRules)
  .refine(
    (rules) => new Set(rules.map((rule) => rule.key)).size === rules.length,
  );
export type SecurityFactField = z.infer<typeof securityFactFieldSchema>;
export type SecurityFacts = z.infer<typeof securityFactsSchema>;
export type SecurityRules = z.infer<typeof securityRulesSchema>;

/** Rule-driven membership policy attached to a Role entity (`RolePolicy` component). */
export const roleMembershipPolicySchema = z
  .object({
    include: securityRulesSchema.optional(),
    exclude: securityRulesSchema.optional(),
    optIn: securityRulesSchema.optional(),
    approvalRequired: z.boolean().optional(),
    autoJoin: z.boolean().optional(),
  })
  .strict();

export type RoleMembershipPolicy = z.output<typeof roleMembershipPolicySchema>;

export const accessCheckTierSchema = z.enum([
  "superuser",
  "personalRule",
  "personalHold",
  "roleRule",
  "roleGrant",
  "cohortRule",
  "everyoneRule",
  "default",
]);

export const accessCheckTargetKindSchema = z.enum([
  "subject",
  "role",
  "cohort",
  "everyone",
  "system",
]);

/** One evaluated step in an ordered-rule `Why` trace. */
export const accessCheckStepSchema = z
  .object({
    tier: accessCheckTierSchema,
    ruleId: entityIdSchema.optional(),
    ruleKey: z.string().min(1).max(200).optional(),
    rulePath: z.string().min(1).max(400).optional(),
    targetKind: accessCheckTargetKindSchema,
    targetId: entityIdSchema.optional(),
    targetPath: z.string().min(1).max(400).optional(),
    targetName: labelSchema.optional(),
    effect: grantEffectSchema,
    scope: accessRuleScopeSchema.optional(),
    matched: z.boolean(),
    deciding: z.boolean().optional(),
    reason: z.string().min(1).max(500),
    priority: z.number().int().min(0).max(100000).optional(),
    expiresAt: instantSchema.optional(),
    note: labelSchema.optional(),
  })
  .strict();

/** Full ordered-rule explanation for whether one Subject may perform one Action. */
export const accessCheckResultSchema = z
  .object({
    actor: actorIdSchema,
    action: actionSchema,
    allowed: z.boolean(),
    state: z.enum(["active", "invited", "suspended", "unresolved"]),
    decidedBy: accessCheckStepSchema.optional(),
    steps: z.array(accessCheckStepSchema),
    evaluatedAt: instantSchema,
  })
  .strict();

export type AccessCheckStep = z.output<typeof accessCheckStepSchema>;
export type AccessCheckResult = z.output<typeof accessCheckResultSchema>;

const version = z.number().int().nonnegative();
export const securitySuspensionPlan = z
  .object({
    actor: actorIdSchema,
    version,
    suspended: z.boolean(),
  })
  .strict();
export const securityPreviewPlan = z
  .object({ cohortId: entityIdSchema, rules: securityRulesSchema })
  .strict();
const decisionEffect = z.enum(["allow", "deny"]);
const decisionSource = z.enum(["personal", "role"]);
export const securityDecisionSchema = z
  .object({
    state: z.enum(["active", "invited", "suspended", "unresolved"]),
    cohorts: z.array(
      z
        .object({
          cohortId: entityIdSchema,
          included: z.boolean(),
          includedBy: z.array(z.string()),
          excludedBy: z.array(z.string()),
          unresolvedBy: z.array(z.string()),
        })
        .strict(),
    ),
    permissions: z.array(
      z
        .object({
          action: actionSchema,
          // Present only when something other than "a role allows it, no expiry" decided the action.
          effect: decisionEffect.optional(),
          source: decisionSource.optional(),
          expiresAt: instantSchema.optional(),
          paths: z.array(
            z
              .object({
                roleId: entityIdSchema,
                cohortId: entityIdSchema.optional(),
                includedBy: z.array(z.string()),
              })
              .strict(),
          ),
        })
        .strict(),
    ),
    /** Actions that a stored deny, a personal decision or an unreadable value refuse; never listed in `permissions`. */
    denied: z
      .array(
        z
          .object({
            action: actionSchema,
            effect: z.literal("deny"),
            source: decisionSource,
            expiresAt: instantSchema.optional(),
          })
          .strict(),
      )
      .optional(),
    /** Stored values that could not be read; the action they concern is denied. */
    errors: z
      .array(
        z
          .object({
            code: z.enum([
              "malformed_assignment",
              "malformed_grant",
              "malformed_hold",
            ]),
            roleId: entityIdSchema.optional(),
            action: actionSchema.optional(),
          })
          .strict(),
      )
      .optional(),
  })
  .strict();
/** The entity a security administration write saved. */
export const securityReceiptSchema = z.object({ id: entityIdSchema }).strict();

export type SecuritySuspensionPlan = z.input<typeof securitySuspensionPlan>;
export type SecurityPreviewPlan = z.input<typeof securityPreviewPlan>;
export type SecurityExplanation = z.output<typeof securityDecisionSchema>;
