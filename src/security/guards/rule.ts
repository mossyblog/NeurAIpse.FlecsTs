import { matchingCatalogueActions } from "../../contracts/security-catalogue";
import { accessRuleSpecSchema } from "../../contracts/security-model";
import type { AccessRuleSpec } from "../../contracts/security-model";
import type { Mutation, ReadSessionEntity } from "../../index";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction, securityConfigure } from "../permissions";
import {
  authorityOf,
  hasSecurityAccess,
  withinCeiling,
} from "../shared/authority";
import {
  accessRuleSpecOf,
  findEveryoneRole,
  isSuperuserRole,
} from "../shared/entities";
import type { Authority, Linking, SecurityGuardInput } from "../shared/types";
import { allowsNamedDataWrite, mayConfigure } from "./role-cohort";

/** Whether every action matched by `spec` stays within `authority`'s ceiling and avoids `bootstrapAction`. */
function specWithinCeiling(
  input: SecurityGuardInput,
  authority: Authority,
  spec: AccessRuleSpec,
): boolean {
  if (spec.scope.kind === "action" && spec.scope.action === bootstrapAction) {
    return false;
  }

  if (authority.superuser) {
    return true;
  }

  const matched = matchingCatalogueActions(
    input.catalogue,
    [spec.scope],
    spec.verbs,
  );
  return withinCeiling(authority, matched);
}

/** Whether an existing rule's stored spec (if any) stays within `authority`'s ceiling. */
function existingSpecWithinCeiling(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  authority: Authority,
  rule: ReadSessionEntity,
): boolean {
  if (authority.superuser) {
    return true;
  }

  const raw = rule.get(definitions.accessRuleSpec);

  if (raw === undefined) {
    return true;
  }

  const existing = accessRuleSpecOf(rule, definitions);
  return (
    existing !== undefined && specWithinCeiling(input, authority, existing)
  );
}

/** Whether `rule` may be configured by the caller (fresh via `mayConfigure`, existing via `securityConfigure`). */
async function mayConfigureRule(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  rule: ReadSessionEntity,
): Promise<boolean> {
  if (input.created(rule.id)) {
    return mayConfigure(input, definitions);
  }

  return hasSecurityAccess(
    input.read,
    definitions,
    input.actor,
    rule.id,
    securityConfigure,
  );
}

/** Whether `target` is a valid live `AppliesTo` target: Role (including Everyone, never Superuser), Cohort, or Subject. */
async function isValidAppliesToTarget(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  target: ReadSessionEntity,
): Promise<boolean> {
  if (target.isArchived) {
    return false;
  }

  if (target.has(definitions.cohort) || target.has(definitions.subject)) {
    return true;
  }

  if (!target.has(definitions.role)) {
    return false;
  }

  if (await isSuperuserRole(input.read, target)) {
    return false;
  }

  if (target.has(definitions.system)) {
    const everyone = await findEveryoneRole(input.read, definitions);
    return everyone?.id === target.id;
  }

  return true;
}

/** Whether writing `AccessRuleSpec` on an `AccessRule` entity is allowed. */
async function allowsRuleSpecWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  entityId: string,
  value: unknown,
): Promise<boolean> {
  const parsed = accessRuleSpecSchema.safeParse(value);

  if (!parsed.success) {
    return false;
  }

  const rule = await input.read.load(entityId);

  if (!rule.has(definitions.accessRule) || rule.isArchived) {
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
    !(await mayConfigureRule(input, definitions, rule)) ||
    !existingSpecWithinCeiling(input, definitions, authority, rule)
  ) {
    return false;
  }

  return specWithinCeiling(input, authority, parsed.data);
}

/** Whether adding or removing an `AppliesTo` edge on an `AccessRule` entity is allowed. */
async function allowsRuleAppliesTo(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Linking,
): Promise<boolean> {
  const rule = await input.read.load(mutation.entity);

  if (!rule.has(definitions.accessRule) || rule.isArchived) {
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
    !(await mayConfigureRule(input, definitions, rule)) ||
    !existingSpecWithinCeiling(input, definitions, authority, rule)
  ) {
    return false;
  }

  const target = await input.read.load(mutation.target);
  return isValidAppliesToTarget(input, definitions, target);
}

/** Whether archive, restore, or rename on an `AccessRule` entity is allowed. */
async function allowsRuleLifecycle(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Extract<Mutation, { type: "archive" | "restore" | "rename" }>,
): Promise<boolean> {
  const rule = await input.read.load(mutation.entity);

  if (!rule.has(definitions.accessRule)) {
    return false;
  }

  if (mutation.type === "restore" ? !rule.isArchived : rule.isArchived) {
    return false;
  }

  const authority = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );

  return (
    !!authority &&
    existingSpecWithinCeiling(input, definitions, authority, rule) &&
    (await hasSecurityAccess(
      input.read,
      definitions,
      input.actor,
      rule.id,
      securityConfigure,
    ))
  );
}

/**
 * The security guard's clause for `AccessRule` entities: unnamed creation, `AccessRule` tag,
 * `AccessRuleSpec`, `AppliesTo` edges, `Label`, `Version`, `archive`, `restore`, and `rename`.
 */
export async function allowsAccessRuleWrite(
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
    mutation.component === definitions.accessRuleSpec
  ) {
    return allowsRuleSpecWrite(
      input,
      definitions,
      mutation.entity,
      mutation.value,
    );
  }

  if (
    (mutation.type === "addEdge" || mutation.type === "removeEdge") &&
    mutation.relationship === definitions.appliesTo
  ) {
    return allowsRuleAppliesTo(input, definitions, mutation);
  }

  if (
    mutation.type === "archive" ||
    mutation.type === "restore" ||
    mutation.type === "rename"
  ) {
    return allowsRuleLifecycle(input, definitions, mutation);
  }

  return allowsNamedDataWrite({
    input,
    definitions,
    mutation,
    tag: definitions.accessRule,
    validateLabel: true,
  });
}
