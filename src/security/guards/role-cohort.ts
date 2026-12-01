import { labelSchema } from "../../contracts/security-model";
import type { Mutation, Tag } from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityConfigure } from "../permissions";
import { explainPermissions } from "../policy/resolve";
import { authorityOf, hasSecurityAccess } from "../shared/authority";
import { isSuperuser } from "../shared/superuser";
import type { SecurityGuardInput } from "../shared/types";

/** Whether the actor may configure roles or cohorts at all: a Superuser, or the policy's `security.configure`. */
export async function mayConfigure(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
): Promise<boolean> {
  if (await isSuperuser(input.read, definitions, input.actor)) {
    return true;
  }

  const decision = await explainPermissions(
    input.read,
    definitions,
    input.actor,
    undefined,
    { catalogue: input.catalogue },
  );
  return decision.permissions.has(securityConfigure);
}

/**
 * Shared guard for a Role or Cohort's own metadata: its tag (`Role`/`Cohort`) on a created entity,
 * its initial `Version` (0) when created or subsequent `Version` bumps when live, and its `Label`.
 */
export async function allowsNamedDataWrite(
  options: Readonly<{
    input: SecurityGuardInput;
    definitions: SecurityDefinitions;
    mutation: Mutation;
    tag: Tag;
    rejectSystem?: boolean;
    validateLabel?: boolean;
  }>,
): Promise<boolean> {
  const { input, definitions, mutation, tag, rejectSystem, validateLabel } =
    options;

  if (mutation.type === "addTag") {
    return (
      mutation.tag === tag &&
      input.created(mutation.entity) &&
      (await mayConfigure(input, definitions))
    );
  }

  if (mutation.type !== "setComponent" || mutation.target !== undefined) {
    return false;
  }

  const entity = await input.read.load(mutation.entity);

  if (!entity.has(tag) || (rejectSystem && entity.has(definitions.system))) {
    return false;
  }

  const fresh = input.created(entity.id);

  if (mutation.component === definitions.version) {
    if (fresh) {
      return mutation.value === 0 && (await mayConfigure(input, definitions));
    }

    return (
      !entity.isArchived &&
      !!(await authorityOf(
        input.read,
        definitions,
        input.catalogue,
        input.actor,
      )) &&
      (await hasSecurityAccess(
        input.read,
        definitions,
        input.actor,
        entity.id,
        securityConfigure,
      ))
    );
  }

  if (mutation.component !== definitions.label) {
    return false;
  }

  if (validateLabel && !labelSchema.safeParse(mutation.value).success) {
    return false;
  }

  return fresh
    ? mayConfigure(input, definitions)
    : !entity.isArchived &&
        (await hasSecurityAccess(
          input.read,
          definitions,
          input.actor,
          entity.id,
          securityConfigure,
        ));
}
