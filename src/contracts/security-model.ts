import { z } from "zod";
import {
  accessRuleScopeSchema,
  permissionVerbSchema,
} from "./security-catalogue";

/**
 * Data shapes of the security module (docs/specs/security-module.md §5.2): the per-edge values
 * carried by the `Receives` (Subject → Role), `Grants` (Role → Permission) and `Holds`
 * (Subject → Permission) edges, and the display label of a Subject or Role. The values are
 * pair components (the edge target is the pair target), so no entity id appears in a value.
 */

/**
 * An instant stored as the canonical ISO-8601 UTC text `YYYY-MM-DDTHH:mm:ss.sssZ`.
 * Only the canonical form is accepted, so a stored instant is byte-stable and compares as text
 * the way it compares in time; a calendar date that does not exist (`02-30`) is rejected
 * because it does not survive the round trip through `Date`.
 */
export const instantSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
  .refine((value) => {
    const time = Date.parse(value);
    return Number.isFinite(time) && new Date(time).toISOString() === value;
  });

/** Display text of a Subject or Role (a security-owned reviewed component; `Name` belongs to hrms). */
export const labelSchema = z.string().trim().min(1).max(200);

/** Stored lifecycle state of a Subject entity. */
export const subjectStateSchema = z.enum(["active", "invited", "suspended"]);
export type SubjectState = z.infer<typeof subjectStateSchema>;

export const assignmentKindSchema = z.enum(["manual", "choice"]);
export const membershipChoiceSchema = z.enum(["none", "optIn", "optOut"]);
export const approvalStateSchema = z.enum([
  "notRequired",
  "pending",
  "approved",
  "rejected",
]);
export const grantEffectSchema = z.enum(["allow", "deny"]);

/** Per-edge policy for how a Cohort assigns a Role (direct member vs opt-in with optional approval). */
export const cohortAssignmentSchema = z
  .object({
    kind: z.enum(["member", "optIn"]),
    approval: z.enum(["notRequired", "required"]),
    defaultOptedIn: z.boolean(),
  })
  .strict();

export type CohortAssignment = z.output<typeof cohortAssignmentSchema>;

/** Default cohort assignment when no pair value is stored: automatic membership, no approval. */
export const defaultCohortAssignment: CohortAssignment = Object.freeze({
  kind: "member",
  approval: "notRequired",
  defaultOptedIn: false,
});

/** The effective cohort assignment of an `Assigns` edge. */
export function resolveCohortAssignment(
  stored: CohortAssignment | undefined,
): CohortAssignment {
  return stored ?? defaultCohortAssignment;
}

/**
 * Specification of an ordered `AccessRule` entity (target Role, Cohort, Subject or Everyone is
 * linked via the ECS `AppliesTo` relationship rather than stored as an entity id).
 */
export const accessRuleSpecSchema = z
  .object({
    effect: grantEffectSchema,
    priority: z.number().int().min(0).max(100000),
    scope: accessRuleScopeSchema,
    verbs: z.array(permissionVerbSchema).max(8).optional(),
    expiresAt: instantSchema.optional(),
    note: labelSchema.optional(),
  })
  .strict();

export type AccessRuleSpec = z.output<typeof accessRuleSpecSchema>;

/** Scheduled lifecycle transitions for a Subject (planned start and offboarding). */
export const subjectScheduleSchema = z
  .object({
    startsAt: instantSchema.optional(),
    offboardAt: instantSchema.optional(),
    offboardReason: labelSchema.optional(),
  })
  .strict()
  .superRefine((value, context) => {
    if (
      value.startsAt !== undefined &&
      value.offboardAt !== undefined &&
      value.offboardAt <= value.startsAt
    ) {
      context.addIssue({
        code: "custom",
        message: "offboardAt must follow startsAt",
        path: ["offboardAt"],
      });
    }
  });

export type SubjectSchedule = z.output<typeof subjectScheduleSchema>;

/** Default schedule when no `SubjectSchedule` component is stored. */
export const defaultSubjectSchedule: SubjectSchedule = Object.freeze({});

/** The effective lifecycle schedule of a Subject. */
export function resolveSubjectSchedule(
  stored: SubjectSchedule | undefined,
): SubjectSchedule {
  return stored ?? defaultSubjectSchedule;
}

/**
 * The payload of a `Receives` edge: how a Subject holds a Role, mirroring synapse.api's
 * `AssignedRoleData` (`Infra/AssignedRoleData.cs:5-36`). `choice` and `approval` default to `none`
 * and `notRequired`; the opt-in flow itself is a later unit (U11), the shape is fixed now.
 */
export const assignmentSchema = z
  .object({
    kind: assignmentKindSchema,
    enabled: z.boolean(),
    expiresAt: instantSchema.optional(),
    choice: membershipChoiceSchema.optional(),
    approval: approvalStateSchema.optional(),
    requestedAt: instantSchema.optional(),
    decidedAt: instantSchema.optional(),
  })
  .strict()
  .superRefine((value, context) => {
    const choice = value.choice ?? "none";
    const approval = value.approval ?? "notRequired";
    const issue = (message: string, path: string) =>
      context.addIssue({ code: "custom", message, path: [path] });

    if (value.kind === "choice" && choice === "none") {
      issue(
        "a choice assignment needs an explicit membership choice",
        "choice",
      );
    }

    if (choice !== "optIn") {
      if (approval !== "notRequired") {
        issue("only an opt-in can need approval", "approval");
      }

      if (value.requestedAt !== undefined) {
        issue("only an opt-in has a request time", "requestedAt");
      }

      if (value.decidedAt !== undefined) {
        issue("only an opt-in has a decision time", "decidedAt");
      }

      return;
    }

    if (value.requestedAt === undefined) {
      issue("an opt-in needs a request time", "requestedAt");
      return;
    }

    const decided = approval === "approved" || approval === "rejected";

    if (decided && value.decidedAt === undefined) {
      issue("a decided opt-in needs a decision time", "decidedAt");
    }

    if (!decided && value.decidedAt !== undefined) {
      issue("an undecided opt-in has no decision time", "decidedAt");
    }

    if (value.decidedAt !== undefined && value.decidedAt < value.requestedAt) {
      issue("a decision cannot precede its request", "decidedAt");
    }

    if (value.expiresAt !== undefined && value.expiresAt <= value.requestedAt) {
      issue("a request must precede the expiry", "expiresAt");
    }
  });

/** The payload of a `Grants` or `Holds` edge: an allow or deny of one Permission, optionally expiring. */
export const grantSchema = z
  .object({
    effect: grantEffectSchema,
    enabled: z.boolean(),
    expiresAt: instantSchema.optional(),
  })
  .strict();

export type Assignment = z.output<typeof assignmentSchema>;
export type Grant = z.output<typeof grantSchema>;

/** What an edge means when no pair value is stored, so every edge that exists today keeps its meaning. */
export const defaultAssignment: Assignment = Object.freeze({
  kind: "manual",
  enabled: true,
});
export const defaultGrant: Grant = Object.freeze({
  effect: "allow",
  enabled: true,
});

/**
 * The effective assignment of a `Receives` edge.
 * @param stored - The pair value, or `undefined` when none was written.
 * @returns The stored value, or the default for an edge without one.
 */
export function resolveAssignment(stored: Assignment | undefined): Assignment {
  return stored ?? defaultAssignment;
}

/**
 * The effective grant of a `Grants` or `Holds` edge.
 * @param stored - The pair value, or `undefined` when none was written.
 * @returns The stored value, or the default for an edge without one.
 */
export function resolveGrant(stored: Grant | undefined): Grant {
  return stored ?? defaultGrant;
}

/**
 * A Superuser assignment cannot expire and cannot be a choice (D-1, D-23): it must be manual,
 * enabled and permanent, which keeps the last-Superuser count well defined and rules out
 * self-service elevation.
 */
export const superuserAssignmentSchema = assignmentSchema.refine(
  (value) =>
    value.kind === "manual" && value.enabled && value.expiresAt === undefined,
  { message: "a Superuser assignment must be manual, enabled and permanent" },
);

/**
 * Whether the effective assignment of a `Receives` edge to the Superuser role counts as holding it.
 * @param stored - The pair value, or `undefined` when none was written (the default counts).
 * @returns `true` only for a valid, manual, enabled, non-expiring assignment.
 */
export function isSuperuserAssignment(stored: Assignment | undefined): boolean {
  return superuserAssignmentSchema.safeParse(resolveAssignment(stored)).success;
}
