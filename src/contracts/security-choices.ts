import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import { securityReceiptSchema } from "./security";
import {
  approvalStateSchema,
  instantSchema,
  labelSchema,
  membershipChoiceSchema,
} from "./security-model";
import { securityListQuery } from "./security-read";

/**
 * Contracts for membership choices (opt-in requests, opt-out declarations, and approval decisions)
 * on role assignments.
 */

const version = z.number().int().nonnegative();

/** Request to opt into an opt-in-eligible role, optionally with an expiry and rationale note. */
export const securityOptInRequestPlan = z
  .object({
    roleId: entityIdSchema,
    version,
    expiresAt: instantSchema.optional(),
    note: labelSchema.optional(),
  })
  .strict();

/** Record an explicit opt-out from a role assignment. */
export const securityOptOutPlan = z
  .object({
    roleId: entityIdSchema,
    version,
    note: labelSchema.optional(),
  })
  .strict();

/** Approve or reject a pending opt-in request for a subject's role assignment. */
export const securityApprovalDecisionPlan = z
  .object({
    decision: z.enum(["approved", "rejected"]),
    version,
    expiresAt: instantSchema.optional(),
    note: labelSchema.optional(),
  })
  .strict();

/** One choice / approval item as queried. */
export const securityChoiceItemSchema = z
  .object({
    actor: actorIdSchema,
    roleId: entityIdSchema,
    roleName: labelSchema.optional(),
    choice: membershipChoiceSchema,
    approval: approvalStateSchema,
    requestedAt: instantSchema.optional(),
    decidedAt: instantSchema.optional(),
    expiresAt: instantSchema.optional(),
  })
  .strict();

export const securityChoiceListSchema = z
  .object({
    choices: z.array(securityChoiceItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

const subjectParams = z.object({ actor: actorIdSchema }).strict();
const decisionParams = z
  .object({ actor: actorIdSchema, roleId: entityIdSchema })
  .strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityChoiceRoutes = Object.freeze({
  requestOptIn: defineRoute({
    name: "security.choices.requestOptIn",
    method: "POST",
    path: "/api/security/subjects/:actor/choices/opt-in",
    idempotent: true,
    params: subjectParams,
    body: securityOptInRequestPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, choice_not_eligible: 409 },
    permission: "security.users.assign",
  }),
  recordOptOut: defineRoute({
    name: "security.choices.recordOptOut",
    method: "POST",
    path: "/api/security/subjects/:actor/choices/opt-out",
    idempotent: true,
    params: subjectParams,
    body: securityOptOutPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.users.assign",
  }),
  decideApproval: defineRoute({
    name: "security.choices.decideApproval",
    method: "POST",
    path: "/api/security/subjects/:actor/choices/:roleId/decision",
    idempotent: true,
    params: decisionParams,
    body: securityApprovalDecisionPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, choice_not_pending: 409 },
    permission: "security.users.assign",
  }),
  query: defineRoute({
    name: "security.choices.query",
    method: "GET",
    path: "/api/security/choices",
    query: securityListQuery,
    successStatus: 200,
    response: securityChoiceListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityOptInRequestPlan = z.input<typeof securityOptInRequestPlan>;
export type SecurityOptOutPlan = z.input<typeof securityOptOutPlan>;
export type SecurityApprovalDecisionPlan = z.input<
  typeof securityApprovalDecisionPlan
>;
export type SecurityChoiceItem = z.output<typeof securityChoiceItemSchema>;
export type SecurityChoiceList = z.output<typeof securityChoiceListSchema>;
