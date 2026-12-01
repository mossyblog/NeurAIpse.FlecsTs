import type { Mutation } from "../../index";
import type { SecurityDefinitions } from "../data";
import type { SecurityGuardInput } from "../shared/types";
import { allowsBootstrapWrite } from "./bootstrap";
import { allowsCohortWrite } from "./cohort";
import { decideContainerWrite } from "./containers";
import { refusesSecurityWrite } from "./elevation";
import { allowsPermissionWrite } from "./permission";
import { allowsRoleWrite } from "./role";
import { allowsAccessRuleWrite } from "./rule";
import { allowsSubjectWrite } from "./subject";

/** Result of evaluating a security mutation, including whether visibility caches must be invalidated. */
export type SecurityGuardDecision = Readonly<{
  allowed: boolean;
  invalidateVisibility: boolean;
}>;

/** Dispatch a non-bootstrap, non-container, non-vetoed mutation to its owning entity guard. */
async function allowsEntityWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (!("entity" in mutation)) {
    return false;
  }

  if (mutation.type === "create") {
    return (
      (await allowsPermissionWrite(input, definitions, mutation)) ||
      (await allowsSubjectWrite(input, definitions, mutation)) ||
      (await allowsRoleWrite(input, definitions, mutation)) ||
      (await allowsCohortWrite(input, definitions, mutation)) ||
      (await allowsAccessRuleWrite(input, definitions, mutation))
    );
  }

  if (mutation.type === "addTag") {
    switch (mutation.tag) {
      case definitions.permission:
        return allowsPermissionWrite(input, definitions, mutation);
      case definitions.subject:
        return allowsSubjectWrite(input, definitions, mutation);
      case definitions.role:
      case definitions.system:
        return allowsRoleWrite(input, definitions, mutation);
      case definitions.cohort:
        return allowsCohortWrite(input, definitions, mutation);
      case definitions.accessRule:
        return allowsAccessRuleWrite(input, definitions, mutation);
      default:
        return false;
    }
  }

  const entity = await input.read.load(mutation.entity);

  if (entity.has(definitions.subject)) {
    return allowsSubjectWrite(input, definitions, mutation);
  }

  if (entity.has(definitions.role)) {
    return allowsRoleWrite(input, definitions, mutation);
  }

  if (entity.has(definitions.cohort)) {
    return allowsCohortWrite(input, definitions, mutation);
  }

  if (entity.has(definitions.accessRule)) {
    return allowsAccessRuleWrite(input, definitions, mutation);
  }

  if (entity.has(definitions.permission)) {
    return allowsPermissionWrite(input, definitions, mutation);
  }

  if (
    (mutation.type === "addEdge" && mutation.relationship.name === "ChildOf") ||
    (mutation.type === "setComponent" &&
      mutation.target === undefined &&
      mutation.component === definitions.action)
  ) {
    return (
      (await allowsPermissionWrite(input, definitions, mutation)) ||
      (await allowsSubjectWrite(input, definitions, mutation)) ||
      (await allowsRoleWrite(input, definitions, mutation))
    );
  }

  return false;
}

/**
 * Evaluate a security slice mutation in fixed precedence order:
 * 1. `invalidateVisibility`
 * 2. Bootstrap (`allowsBootstrapWrite`)
 * 3. Containers (`decideContainerWrite`)
 * 4. Elevation & immutability vetoes (`refusesSecurityWrite`)
 * 5. Entity-owned guards (`permission`, `subject`, `role`, `cohort`)
 */
export async function evaluateSecurityWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<SecurityGuardDecision> {
  if (mutation.type === "invalidateVisibility") {
    return { allowed: true, invalidateVisibility: true };
  }

  if (await allowsBootstrapWrite(input, definitions, mutation)) {
    return { allowed: true, invalidateVisibility: true };
  }

  const container = await decideContainerWrite(input, definitions, mutation);

  if (container !== undefined) {
    return {
      allowed: container,
      invalidateVisibility: container && mutation.type === "restore",
    };
  }

  if (await refusesSecurityWrite(input, definitions, mutation)) {
    return { allowed: false, invalidateVisibility: false };
  }

  const allowed = await allowsEntityWrite(input, definitions, mutation);
  return { allowed, invalidateVisibility: allowed };
}

/**
 * Unified security guard predicate for `slice.ts` and tests.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns Whether the write is allowed.
 */
export async function allowsSecurityWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  return (await evaluateSecurityWrite(input, definitions, mutation)).allowed;
}
