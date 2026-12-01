import { assignmentSchema } from "../../contracts/security-model";
import type { ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { resolveSubjectRoles } from "../policy/roles";
import { findSubject, isMalformed } from "../shared/entities";
import type {
  Linking,
  SecurityGuardInput,
  Setting,
  Unpairing,
} from "../shared/types";

export type AccessMutation = Linking | Setting | Unpairing;

/** Classify a Subject access mutation as a role assignment, direct hold, or delegation ceiling. */
export function accessKindOf(
  definitions: SecurityDefinitions,
  mutation: AccessMutation,
): "role" | "hold" | "ceiling" | undefined {
  if (mutation.type === "addEdge" || mutation.type === "removeEdge") {
    return mutation.relationship === definitions.receives
      ? "role"
      : mutation.relationship === definitions.holds
        ? "hold"
        : mutation.relationship === definitions.delegates
          ? "ceiling"
          : undefined;
  }

  if (mutation.type === "setComponent" || mutation.type === "removePair") {
    return mutation.component === definitions.assignment
      ? "role"
      : mutation.component === definitions.grant
        ? "hold"
        : undefined;
  }

  return undefined;
}

/** Whether a written `Assignment` value is an approval/rejection decision on a pending opt-in. */
export async function isOptInDecision(
  subject: ReadSessionEntity,
  definitions: SecurityDefinitions,
  roleId: string,
  value: unknown,
): Promise<boolean> {
  const parsed = assignmentSchema.safeParse(value);
  const d = parsed.success ? parsed.data : undefined;

  if (
    !d ||
    d.kind !== "choice" ||
    d.choice !== "optIn" ||
    (d.approval !== "approved" && d.approval !== "rejected") ||
    d.decidedAt === undefined
  ) {
    return false;
  }

  try {
    const cur = await subject.fetch(definitions.assignment, roleId);
    return (
      cur?.kind === "choice" &&
      cur.choice === "optIn" &&
      cur.approval === "pending"
    );
  } catch (error) {
    if (isMalformed(error)) {
      return false;
    }

    throw error;
  }
}

async function allowsSelfChoiceValue(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  own: ReadSessionEntity,
  role: ReadSessionEntity,
  rawValue: unknown,
): Promise<boolean> {
  const parsed = assignmentSchema.safeParse(rawValue);
  const d = parsed.success ? parsed.data : undefined;

  if (!d || d.kind !== "choice" || !d.enabled) {
    return false;
  }

  if (d.choice === "optOut") {
    return true;
  }

  if (d.choice !== "optIn") {
    return false;
  }

  const resolved = await resolveSubjectRoles(input.read, definitions, {
    subject: own,
  });
  const eligible = resolved.eligibleOptInRoles.find(
    (e) => e.roleId === role.id,
  );

  if (!eligible) {
    return false;
  }

  return eligible.approvalRequired
    ? d.approval === "pending"
    : d.approval === undefined || d.approval === "notRequired";
}

/** Whether an active Subject may write its own opt-in or opt-out choice for an eligible non-system Role. */
export async function allowsSelfChoiceWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: AccessMutation,
): Promise<boolean> {
  if (accessKindOf(definitions, mutation) !== "role" || !mutation.target) {
    return false;
  }

  const own = await findSubject(input.read, definitions, input.actor);
  const role =
    own?.id === mutation.entity
      ? await input.read.load(mutation.target)
      : undefined;

  if (
    !own ||
    !role ||
    own.get(definitions.state) !== "active" ||
    !role.has(definitions.role) ||
    role.isArchived ||
    role.has(definitions.system)
  ) {
    return false;
  }

  if (mutation.type === "setComponent") {
    return allowsSelfChoiceValue(input, definitions, own, role, mutation.value);
  }

  if (mutation.type !== "addEdge") {
    return false;
  }

  try {
    const stored = await own.fetch(definitions.assignment, role.id);

    if (stored === undefined) {
      return false;
    }

    return allowsSelfChoiceValue(input, definitions, own, role, stored);
  } catch (error) {
    if (isMalformed(error)) {
      return false;
    }

    throw error;
  }
}
