import { ZodError } from "zod";
import { actorIdSchema } from "../../contracts/context";
import { roleMembershipPolicySchema } from "../../contracts/security";
import type { RoleMembershipPolicy } from "../../contracts/security";
import {
  accessRuleSpecSchema,
  assignmentSchema,
  cohortAssignmentSchema,
  isSuperuserAssignment,
  resolveAssignment,
  resolveCohortAssignment,
  resolveSubjectSchedule,
  subjectScheduleSchema,
} from "../../contracts/security-model";
import type {
  AccessRuleSpec,
  Assignment,
  CohortAssignment,
  Grant,
  SubjectSchedule,
  SubjectState,
} from "../../contracts/security-model";
import { AccessError, ValidationError } from "../../index";
import type {
  ReadSession,
  ReadSessionEntity,
  SessionEntity,
  Tag,
} from "../../index";
import {
  securityEveryoneRolePath,
  securityRootContainerPath,
  securitySubjectContainerPath,
  securitySubjectPath,
  securitySuperuserRolePath,
} from "../data";
import type { SecurityDefinitions } from "../data";

/** Exact lowercase UUID pattern matching `jarvis.security_superuser_actors()`. */
const lowercaseUuid =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The canonical lowercase actor UUID a Subject entity's name represents, or `undefined` when it is
 * absent, uppercase, or not a valid actor UUID.
 */
export function canonicalSubjectActor(name: string | null): string | undefined {
  if (name === null || !lowercaseUuid.test(name)) {
    return undefined;
  }

  return actorIdSchema.safeParse(name).success ? name : undefined;
}

export const sameActor = (left: string, right: string) =>
  left.toLowerCase() === right.toLowerCase();

/** A stored value that fails its schema reads as unreadable; any other failure must surface. */
export function isMalformed(error: unknown): boolean {
  return error instanceof ZodError || error instanceof ValidationError;
}

/** Read a Subject's `State`, treating a malformed stored value as absent so damaged rows fail closed. */
export function subjectStateOf(
  subject: ReadSessionEntity,
  definitions: SecurityDefinitions,
): SubjectState | undefined {
  try {
    return subject.get(definitions.state);
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

/** Read a Subject's `SubjectSchedule`; returns `"malformed"` when a stored value fails validation. */
export function subjectScheduleOf(
  subject: ReadSessionEntity,
  definitions: SecurityDefinitions,
): SubjectSchedule | "malformed" {
  try {
    const raw = subject.get(definitions.subjectSchedule);

    if (raw === undefined) {
      return resolveSubjectSchedule(undefined);
    }

    const parsed = subjectScheduleSchema.safeParse(raw);
    return parsed.success ? parsed.data : "malformed";
  } catch (error) {
    if (isMalformed(error)) {
      return "malformed";
    }

    throw error;
  }
}

/**
 * Effective lifecycle state of a Subject at instant `at`, combining stored `State` and `SubjectSchedule`.
 * - `suspended` or `offboardAt <= at` -> `"suspended"`
 * - `startsAt > at` -> `"invited"`
 * - `invited` with no `startsAt` -> `"invited"`
 * - `invited` with `startsAt <= at` and not offboarded -> `"active"`
 */
export function effectiveSubjectState(
  stored: SubjectState | undefined,
  schedule: SubjectSchedule | "malformed",
  at: string,
): SubjectState | "unresolved" {
  if (!stored || schedule === "malformed") {
    return "unresolved";
  }

  if (stored === "suspended") {
    return "suspended";
  }

  if (schedule.offboardAt !== undefined && schedule.offboardAt <= at) {
    return "suspended";
  }

  if (schedule.startsAt !== undefined && schedule.startsAt > at) {
    return "invited";
  }

  if (stored === "invited") {
    return schedule.startsAt !== undefined ? "active" : "invited";
  }

  return "active";
}

/** Read a Role's `RolePolicy`, returning `undefined` when absent or malformed. */
export function rolePolicyOf(
  role: ReadSessionEntity,
  definitions: SecurityDefinitions,
): RoleMembershipPolicy | undefined {
  try {
    const raw = role.get(definitions.rolePolicy);

    if (raw === undefined) {
      return undefined;
    }

    const parsed = roleMembershipPolicySchema.safeParse(raw);
    return parsed.success ? parsed.data : undefined;
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

/** Read an `AccessRule`'s `AccessRuleSpec`, returning `undefined` when absent or malformed. */
export function accessRuleSpecOf(
  rule: ReadSessionEntity,
  definitions: SecurityDefinitions,
): AccessRuleSpec | undefined {
  try {
    const raw = rule.get(definitions.accessRuleSpec);

    if (raw === undefined) {
      return undefined;
    }

    const parsed = accessRuleSpecSchema.safeParse(raw);
    return parsed.success ? parsed.data : undefined;
  } catch (error) {
    if (isMalformed(error)) {
      return undefined;
    }

    throw error;
  }
}

/** Resolve a stored `CohortAssignment` pair value, returning `undefined` if malformed. */
export function parseCohortAssignment(
  stored: unknown,
): CohortAssignment | undefined {
  if (stored === undefined) {
    return resolveCohortAssignment(undefined);
  }

  const parsed = cohortAssignmentSchema.safeParse(stored);
  return parsed.success ? parsed.data : undefined;
}

/** The live built-in `Everyone` role (`Security::Role::everyone`), or `undefined` when absent/archived. */
export async function findEveryoneRole(
  read: ReadSession,
  definitions: SecurityDefinitions,
): Promise<ReadSessionEntity | undefined> {
  const role = await read.lookup(securityEveryoneRolePath);
  return role &&
    !role.isArchived &&
    role.has(definitions.role) &&
    role.has(definitions.system)
    ? role
    : undefined;
}

/**
 * The live subject entity of an actor, or `undefined` when it is missing, not a subject or archived.
 * Generic in the handle so a command's `Session` gets back a writable handle and a read its read-only one.
 */
export async function findSubject<E extends ReadSessionEntity>(
  read: { lookup(path: string): Promise<E | undefined> },
  definitions: SecurityDefinitions,
  actor: string,
): Promise<E | undefined> {
  const security = await read.lookup(securityRootContainerPath);

  if (!security || security.isArchived) {
    return undefined;
  }

  const subjects = await read.lookup(securitySubjectContainerPath);

  if (!subjects || subjects.isArchived) {
    return undefined;
  }

  const subject = await read.lookup(securitySubjectPath(actor));
  return subject && subject.has(definitions.subject) && !subject.isArchived
    ? subject
    : undefined;
}

/** A live, non-archived entity carrying `tag`, or `undefined` when missing, untagged or archived. */
export async function findLive(
  read: ReadSession,
  id: string,
  tag: Tag,
): Promise<ReadSessionEntity | undefined> {
  const entity = await read.tryLoad(id);
  return entity?.has(tag) && !entity.isArchived ? entity : undefined;
}

/** Load a live entity carrying `tag`, or throw `AccessError(code)` when missing, untagged or archived. */
export async function requireLive<E extends ReadSessionEntity>(
  read: { tryLoad(id: string): Promise<E | undefined> },
  id: string,
  tag: Tag,
  code: "not_found" | "forbidden" = "not_found",
): Promise<E> {
  const entity = await read.tryLoad(id);

  if (!entity?.has(tag) || entity.isArchived) {
    throw new AccessError(code);
  }

  return entity;
}

/** Shared check that an `Assignment` is plain manual with no opt-in/approval/timestamp fields. */
function hasPlainManualFields(
  value: Assignment,
  allowDefaultNames: boolean,
): boolean {
  return (
    value.kind === "manual" &&
    (allowDefaultNames
      ? (value.choice ?? "none") === "none" &&
        (value.approval ?? "notRequired") === "notRequired"
      : value.choice === undefined && value.approval === undefined) &&
    value.requestedAt === undefined &&
    value.decidedAt === undefined
  );
}

/** An `Assignment` with no choice, approval, request or expiry that is enabled: what an edge with no stored value means. */
export function isDefaultAssignment(value: Assignment): boolean {
  return (
    value.enabled &&
    value.expiresAt === undefined &&
    hasPlainManualFields(value, false)
  );
}

/**
 * Whether the stored `Assignment` of a `Receives` edge to the Superuser role makes its holder a Superuser,
 * matching `jarvis.security_superuser_actors()`.
 */
export function isSuperuserGrant(stored: Assignment | undefined): boolean {
  return (
    isSuperuserAssignment(stored) &&
    hasPlainManualFields(resolveAssignment(stored), true)
  );
}

/** Whether a written `Assignment` pair value is plain manual (and without expiry for a System role). */
export function isAssignableAssignmentValue(
  value: unknown,
  system: boolean,
): boolean {
  const parsed = assignmentSchema.safeParse(value);
  return (
    parsed.success &&
    hasPlainManualFields(parsed.data, false) &&
    (!system || parsed.data.expiresAt === undefined)
  );
}

/** A `Grant` that allows, is enabled and does not expire: what an edge with no stored value means. */
export function isDefaultGrant(value: Grant): boolean {
  return (
    value.effect === "allow" && value.enabled && value.expiresAt === undefined
  );
}

/** Whether the role is the system role whose holders are the Superusers. */
export async function isSuperuserRole(
  read: ReadSession,
  role: { id: string },
): Promise<boolean> {
  return (await read.lookup(securitySuperuserRolePath))?.id === role.id;
}

/**
 * Refuse to give access to a Subject that is not active: "reactivate first" (I5). A suspended Subject keeps its edges
 * and can have them taken away, but nothing new is given to it.
 */
export function requireGrantable(
  subject: SessionEntity,
  definitions: SecurityDefinitions,
): void {
  if (subject.get(definitions.state) !== "active") {
    throw new AccessError("forbidden");
  }
}

/** Check the revision the caller saw and advance it (I7): a stale one changes nothing. */
export function advanceVersion(
  entity: SessionEntity,
  definitions: SecurityDefinitions,
  expected: number,
): void {
  if ((entity.get(definitions.version) ?? 0) !== expected) {
    throw new AccessError("stale_version", "conflict");
  }

  entity.set(definitions.version, expected + 1);
}
