import { z } from "zod";
import { actorIdSchema, entityIdSchema } from "./context";
import { commonErrors, defineRoute } from "./routes";
import {
  securityDecisionSchema,
  securityPreviewPlan,
  securityReceiptSchema,
  securitySuspensionPlan,
} from "./security";
import {
  instantSchema,
  labelSchema,
  subjectStateSchema,
} from "./security-model";

/**
 * Contracts of the user lifecycle (docs/specs/security-module.md 5.5 and 5.7): save, query, explain,
 * preview, suspend and offboard a Subject, and query the permission catalogue. A user is a Subject
 * plus a tenant membership; the Superuser provisions and offboards both in one transaction.
 */

/** How many roles one subject save may attach, which bounds the edges one command writes. */
export const maxInitialRoles = 16;
/** The most Subjects one query page returns. */
export const maxSubjectPage = 100;
/** The page size when a query does not ask for one. */
export const defaultSubjectPage = 50;

const version = z.number().int().nonnegative();
const distinctIds = z
  .array(entityIdSchema)
  .max(maxInitialRoles)
  .refine((ids) => ids.length === new Set(ids).size);

/** The body of `POST /api/security/subjects`: the actor the identity provider returns and the display name. */
export const securitySubjectPlan = z
  .object({
    actor: actorIdSchema,
    name: labelSchema,
    roleIds: distinctIds.optional(),
    state: subjectStateSchema.optional(),
    startsAt: instantSchema.optional(),
    offboardAt: instantSchema.optional(),
    offboardReason: labelSchema.optional(),
    email: labelSchema.optional(),
    jobTitle: labelSchema.optional(),
    team: labelSchema.optional(),
    site: labelSchema.optional(),
  })
  .strict();

/** The body of `DELETE /api/security/subjects/:actor`: the revision the caller saw. */
export const securityOffboardPlan = z.object({ version }).strict();

/** One user of the tenant, as queried. `state` is `unresolved` for a Subject that has no `State` yet. */
export const securitySubjectItemSchema = z
  .object({
    actor: actorIdSchema,
    name: labelSchema.optional(),
    state: z.enum(["active", "invited", "suspended", "unresolved"]),
    version,
    roleIds: z.array(entityIdSchema),
    startsAt: instantSchema.optional(),
    offboardAt: instantSchema.optional(),
    email: labelSchema.optional(),
    jobTitle: labelSchema.optional(),
    team: labelSchema.optional(),
    site: labelSchema.optional(),
  })
  .strict();

export const securitySubjectListSchema = z
  .object({
    subjects: z.array(securitySubjectItemSchema),
    nextCursor: z.string().min(1).optional(),
  })
  .strict();

/** One page request: how many Subjects and where to resume. */
export const securitySubjectPage = z
  .object({
    limit: z.number().int().min(1).max(maxSubjectPage).optional(),
    cursor: z.string().min(1).max(2048).optional(),
  })
  .strict();

/** The same request as it arrives in a query string: `limit` is digits. */
export const securitySubjectListQuery = z
  .object({
    limit: z
      .string()
      .regex(/^[1-9]\d{0,2}$/)
      .transform(Number)
      .optional(),
    cursor: z.string().min(1).max(2048).optional(),
  })
  .strict()
  .pipe(securitySubjectPage);

const subjectParams = z.object({ actor: actorIdSchema }).strict();
const writeErrors = {
  ...commonErrors,
  idempotency_conflict: 409,
  stale_version: 409,
} as const;

export const securitySubjectRoutes = Object.freeze({
  save: defineRoute({
    name: "security.subjects.save",
    method: "POST",
    path: "/api/security/subjects",
    idempotent: true,
    body: securitySubjectPlan,
    successStatus: 201,
    response: securityReceiptSchema,
    errors: { ...writeErrors, subject_exists: 409 },
    permission: "security.users.save",
  }),
  query: defineRoute({
    name: "security.subjects.query",
    method: "GET",
    path: "/api/security/subjects",
    query: securitySubjectListQuery,
    successStatus: 200,
    response: securitySubjectListSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  explain: defineRoute({
    name: "security.subjects.explain",
    method: "GET",
    path: "/api/security/subjects/:actor",
    params: subjectParams,
    successStatus: 200,
    response: securityDecisionSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  preview: defineRoute({
    name: "security.subjects.preview",
    method: "POST",
    path: "/api/security/subjects/:actor/preview",
    params: subjectParams,
    body: securityPreviewPlan,
    successStatus: 200,
    response: securityDecisionSchema,
    errors: commonErrors,
    permission: "security.preview",
  }),
  suspend: defineRoute({
    name: "security.subjects.suspend",
    method: "PUT",
    path: "/api/security/subjects/:actor/suspension",
    idempotent: true,
    params: subjectParams,
    body: securitySuspensionPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, last_superuser: 409 },
    permission: "security.suspend",
  }),
  offboard: defineRoute({
    name: "security.subjects.offboard",
    method: "DELETE",
    path: "/api/security/subjects/:actor",
    idempotent: true,
    params: subjectParams,
    body: securityOffboardPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...writeErrors, last_superuser: 409 },
    permission: "security.users.delete",
  }),
});

export type SecuritySubjectPlan = z.input<typeof securitySubjectPlan>;
export type SecurityOffboardPlan = z.input<typeof securityOffboardPlan>;
export type SecuritySubjectItem = z.output<typeof securitySubjectItemSchema>;
export type SecuritySubjectList = z.output<typeof securitySubjectListSchema>;
export type SecuritySubjectPage = z.input<typeof securitySubjectPage>;
export type SecuritySubjectListQuery = z.input<typeof securitySubjectListQuery>;
