import { cohortAssignmentSchema } from "../../contracts/security-model";
import type { Mutation } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityConfigure } from "../permissions";
import {
  actionsOn,
  authorityOf,
  hasSecurityAccess,
  withinCeiling,
} from "../shared/authority";
import type {
  Linking,
  SecurityGuardInput,
  Setting,
  Unpairing,
} from "../shared/types";
import { allowsNamedDataWrite, mayConfigure } from "./role-cohort";

type CohortAssignmentWrite = Linking | Setting | Unpairing;

/** Whether a Cohort `Policy` write stays within what the administrator may delegate and configure. */
async function allowsCohortPolicy(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  entityId: string,
): Promise<boolean> {
  const cohort = await input.read.load(entityId);

  if (cohort.isArchived || !cohort.has(definitions.cohort)) {
    return false;
  }

  const authority = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );

  if (
    !authority ||
    !(await hasSecurityAccess(
      input.read,
      definitions,
      input.actor,
      cohort.id,
      securityConfigure,
    ))
  ) {
    return false;
  }

  for (const roleId of cohort.targets(definitions.assigns)) {
    const role = await input.read.load(roleId);

    if (role.isArchived) {
      continue;
    }

    if (
      !withinCeiling(
        authority,
        await actionsOn(input.read, role, definitions, definitions.grants),
      )
    ) {
      return false;
    }
  }

  return true;
}

/** Whether a Cohort `Assigns` edge or `CohortAssignment` pair write stays within what the administrator may delegate and configure. */
async function allowsCohortAssigns(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: CohortAssignmentWrite,
): Promise<boolean> {
  const targetId = mutation.target;

  if (targetId === undefined) {
    return false;
  }

  if (
    mutation.type === "setComponent" &&
    !cohortAssignmentSchema.safeParse(mutation.value).success
  ) {
    return false;
  }

  const source = await input.read.load(mutation.entity);
  const target = await input.read.load(targetId);

  // A System role is never reached through a cohort: its holders are the Superusers, made one by one (I3, I6).
  if (
    source.isArchived ||
    target.isArchived ||
    !source.has(definitions.cohort) ||
    !target.has(definitions.role) ||
    target.has(definitions.system) ||
    !(await hasSecurityAccess(
      input.read,
      definitions,
      input.actor,
      source.id,
      securityConfigure,
    ))
  ) {
    return false;
  }

  const authority = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );

  if (!authority) {
    return false;
  }

  return withinCeiling(
    authority,
    await actionsOn(input.read, target, definitions, definitions.grants),
  );
}

function isCohortAssignmentMutation(
  definitions: SecurityDefinitions,
  mutation: Mutation,
): mutation is CohortAssignmentWrite {
  return (
    ((mutation.type === "addEdge" || mutation.type === "removeEdge") &&
      mutation.relationship === definitions.assigns) ||
    ((mutation.type === "setComponent" || mutation.type === "removePair") &&
      mutation.component === definitions.cohortAssignment &&
      mutation.target !== undefined)
  );
}

/**
 * The security guard's clause for Cohort entities: unnamed creation, `Cohort` tag, `Label`, `Version`,
 * `Policy`, `Assigns` edges, and `CohortAssignment` pair values.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns Whether the write is allowed on a Cohort.
 */
export async function allowsCohortWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (mutation.type === "create") {
    return (
      input.created(mutation.entity) &&
      (await input.read.load(mutation.entity)).name === null &&
      (await mayConfigure(input, definitions))
    );
  }

  if (
    mutation.type === "setComponent" &&
    mutation.target === undefined &&
    mutation.component === definitions.policy
  ) {
    return allowsCohortPolicy(input, definitions, mutation.entity);
  }

  if (isCohortAssignmentMutation(definitions, mutation)) {
    return allowsCohortAssigns(input, definitions, mutation);
  }

  return allowsNamedDataWrite({
    input,
    definitions,
    mutation,
    tag: definitions.cohort,
  });
}
