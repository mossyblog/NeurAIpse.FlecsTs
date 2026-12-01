import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import {
  accessCheckResultSchema,
  roleMembershipPolicySchema,
  securityDecisionSchema,
  securityFactsSchema,
  securityReceiptSchema,
  securityRulesSchema,
} from "./security";
import { actionSchema } from "./security-catalogue";
import {
  assignmentSchema,
  cohortAssignmentSchema,
  grantSchema,
  instantSchema,
  labelSchema,
  subjectScheduleSchema,
} from "./security-model";
import {
  securityCatalogueItemSchema,
  securityRoleItemSchema,
} from "./security-read";
import { securityAccessRuleItemSchema } from "./security-rules";
import { securityRoleGrant } from "./security-roles";
import { maxInitialRoles, maxSubjectPage } from "./security-subjects";

/**
 * Contracts for security v3 discovery, inspection, facts management, interactive access checks,
 * attention summaries, search, hypothetical previews and audit log queries.
 */

const version = z.number().int().nonnegative();
const description = z.string().trim().min(1).max(1000);
const pageLimit = z
  .string()
  .regex(/^[1-9]\d{0,2}$/)
  .transform(Number)
  .pipe(z.number().int().min(1).max(maxSubjectPage));

/** Save assignment facts (`Attributes` component) for a Subject. */
export const securityFactsSavePlan = z
  .object({
    version,
    facts: securityFactsSchema,
  })
  .strict();

/** Detailed read model of one Role. */
export const securityRoleDetailSchema = z
  .object({
    id: entityIdSchema,
    name: labelSchema.optional(),
    description: description.optional(),
    system: z.boolean(),
    version,
    grants: z.array(securityRoleGrant),
    policy: roleMembershipPolicySchema.optional(),
    rules: z.array(securityAccessRuleItemSchema),
    memberCount: z.number().int().nonnegative(),
  })
  .strict();

/** Detailed read model of one Cohort. */
export const securityCohortDetailSchema = z
  .object({
    id: entityIdSchema,
    name: labelSchema.optional(),
    description: description.optional(),
    version,
    rules: securityRulesSchema,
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
    accessRules: z.array(securityAccessRuleItemSchema),
    memberCount: z.number().int().nonnegative(),
  })
  .strict();

/** Detailed read model of one Subject. */
export const securitySubjectDetailSchema = z
  .object({
    actor: actorIdSchema,
    name: labelSchema.optional(),
    state: z.enum(["active", "invited", "suspended", "unresolved"]),
    version,
    facts: securityFactsSchema,
    schedule: subjectScheduleSchema.optional(),
    roles: z.array(
      z
        .object({
          roleId: entityIdSchema,
          roleName: labelSchema.optional(),
          assignment: assignmentSchema,
        })
        .strict(),
    ),
    holds: z.array(
      z
        .object({
          action: actionSchema,
          grant: grantSchema,
        })
        .strict(),
    ),
    delegatedActions: z.array(actionSchema),
    rules: z.array(securityAccessRuleItemSchema),
  })
  .strict();

/** Access overview for one catalogue module. */
export const securityModuleAccessSchema = z
  .object({
    area: z.string().min(1).optional(),
    module: z.string().min(1),
    permissions: z.array(securityCatalogueItemSchema),
    roles: z.array(securityRoleItemSchema),
    rules: z.array(securityAccessRuleItemSchema),
  })
  .strict();

/** Interactive `Why` check for one Subject and one Action at an optional instant. */
export const securityAccessCheckPlan = z
  .object({
    actor: actorIdSchema,
    action: actionSchema,
    at: instantSchema.optional(),
  })
  .strict();

export const securityAttentionKindSchema = z.enum([
  "pendingApproval",
  "expiringAccess",
  "scheduledOffboard",
  "malformedRecord",
  "invitedSubject",
]);

export const securityAttentionSeveritySchema = z.enum([
  "info",
  "warning",
  "critical",
]);

export const securityAttentionItemSchema = z
  .object({
    kind: securityAttentionKindSchema,
    severity: securityAttentionSeveritySchema,
    subjectActor: actorIdSchema.optional(),
    entityId: entityIdSchema.optional(),
    summary: z.string().trim().min(1).max(400),
    dueAt: instantSchema.optional(),
  })
  .strict();

export const securityAttentionSummarySchema = z
  .object({
    items: z.array(securityAttentionItemSchema),
    counts: z
      .object({
        pendingApproval: z.number().int().nonnegative(),
        expiringAccess: z.number().int().nonnegative(),
        scheduledOffboard: z.number().int().nonnegative(),
        malformedRecord: z.number().int().nonnegative(),
        invitedSubject: z.number().int().nonnegative(),
      })
      .strict(),
  })
  .strict();

export const securitySearchKindSchema = z.enum([
  "subject",
  "role",
  "cohort",
  "permission",
  "rule",
]);

export const securitySearchQuery = z
  .object({
    q: z.string().trim().min(1).max(200),
    kind: securitySearchKindSchema.optional(),
    limit: pageLimit.optional(),
    cursor: z.string().min(1).max(2048).optional(),
  })
  .strict();

export const securitySearchHitSchema = z
  .object({
    kind: securitySearchKindSchema,
    id: z.string().min(1).max(200),
    label: labelSchema,
    detail: z.string().trim().min(1).max(400).optional(),
  })
  .strict();

export const securitySearchResultSchema = z
  .object({
    items: z.array(securitySearchHitSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

/** Hypothetical person preview: evaluate facts and optional direct roles without writing. */
export const securityHypotheticalPreviewPlan = z
  .object({
    facts: securityFactsSchema,
    roleIds: z
      .array(entityIdSchema)
      .max(maxInitialRoles)
      .refine((ids) => ids.length === new Set(ids).size)
      .optional(),
    at: instantSchema.optional(),
  })
  .strict();

export const securityAuditQuery = z
  .object({
    actor: actorIdSchema.optional(),
    entityId: entityIdSchema.optional(),
    since: instantSchema.optional(),
    until: instantSchema.optional(),
    limit: pageLimit.optional(),
    cursor: z.string().min(1).max(2048).optional(),
  })
  .strict();

export const securityAuditEntrySchema = z
  .object({
    sequence: z.number().int().nonnegative(),
    entityId: entityIdSchema,
    actor: actorIdSchema.optional(),
    operation: z.string().min(1).max(120),
    occurredAt: instantSchema,
    summary: z.string().min(1).max(400).optional(),
  })
  .strict();

export const securityAuditListSchema = z
  .object({
    entries: z.array(securityAuditEntrySchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

const subjectParams = z.object({ actor: actorIdSchema }).strict();
const roleParams = z.object({ roleId: entityIdSchema }).strict();
const cohortParams = z.object({ cohortId: entityIdSchema }).strict();
const moduleNameSchema = z.string().regex(/^[a-z][a-z0-9]{0,119}$/);
const moduleParams = z.object({ module: moduleNameSchema }).strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securityDiscoveryRoutes = Object.freeze({
  factsSave: defineRoute({
    name: "security.facts.save",
    method: "PUT",
    path: "/api/security/subjects/:actor/facts",
    idempotent: true,
    params: subjectParams,
    body: securityFactsSavePlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: writeErrors,
    permission: "security.users.save",
  }),
  roleDetail: defineRoute({
    name: "security.roles.detail",
    method: "GET",
    path: "/api/security/roles/:roleId",
    params: roleParams,
    successStatus: 200,
    response: securityRoleDetailSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  cohortDetail: defineRoute({
    name: "security.cohorts.detail",
    method: "GET",
    path: "/api/security/cohorts/:cohortId",
    params: cohortParams,
    successStatus: 200,
    response: securityCohortDetailSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  subjectDetail: defineRoute({
    name: "security.subjects.detail",
    method: "GET",
    path: "/api/security/subjects/:actor/detail",
    params: subjectParams,
    successStatus: 200,
    response: securitySubjectDetailSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  moduleAccess: defineRoute({
    name: "security.modules.access",
    method: "GET",
    path: "/api/security/modules/:module/access",
    params: moduleParams,
    successStatus: 200,
    response: securityModuleAccessSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  accessCheck: defineRoute({
    name: "security.access.check",
    method: "POST",
    path: "/api/security/access/check",
    body: securityAccessCheckPlan,
    successStatus: 200,
    response: accessCheckResultSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  attention: defineRoute({
    name: "security.attention.summary",
    method: "GET",
    path: "/api/security/attention",
    successStatus: 200,
    response: securityAttentionSummarySchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  search: defineRoute({
    name: "security.directory.search",
    method: "GET",
    path: "/api/security/search",
    query: securitySearchQuery,
    successStatus: 200,
    response: securitySearchResultSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  hypotheticalPreview: defineRoute({
    name: "security.preview.hypothetical",
    method: "POST",
    path: "/api/security/preview/hypothetical",
    body: securityHypotheticalPreviewPlan,
    successStatus: 200,
    response: securityDecisionSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  audit: defineRoute({
    name: "security.audit.query",
    method: "GET",
    path: "/api/security/audit",
    query: securityAuditQuery,
    successStatus: 200,
    response: securityAuditListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
});

export type SecurityFactsSavePlan = z.input<typeof securityFactsSavePlan>;
export type SecurityRoleDetail = z.output<typeof securityRoleDetailSchema>;
export type SecurityCohortDetail = z.output<typeof securityCohortDetailSchema>;
export type SecuritySubjectDetail = z.output<
  typeof securitySubjectDetailSchema
>;
export type SecurityModuleAccess = z.output<typeof securityModuleAccessSchema>;
export type SecurityAccessCheckPlan = z.input<typeof securityAccessCheckPlan>;
export type SecurityAttentionSummary = z.output<
  typeof securityAttentionSummarySchema
>;
export type SecuritySearchQuery = z.input<typeof securitySearchQuery>;
export type SecuritySearchResult = z.output<typeof securitySearchResultSchema>;
export type SecurityHypotheticalPreviewPlan = z.input<
  typeof securityHypotheticalPreviewPlan
>;
export type SecurityAuditQuery = z.input<typeof securityAuditQuery>;
export type SecurityAuditList = z.output<typeof securityAuditListSchema>;
