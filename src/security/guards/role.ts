import { roleMembershipPolicySchema } from "../../contracts/security";
import { grantSchema, labelSchema } from "../../contracts/security-model";
import type { Mutation } from "../../index";
import { securityEveryoneRolePath, securityRoleContainerPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { securityConfigure } from "../permissions";
import { authorityOf, hasSecurityAccess } from "../shared/authority";
import type {
  Linking,
  SecurityGuardInput,
  Setting,
  Unpairing,
} from "../shared/types";
import { allowsPermissionTarget } from "./permission";
import { allowsNamedDataWrite, mayConfigure } from "./role-cohort";

const everyoneRoleName = securityEveryoneRolePath.split("::").at(-1);

type GrantWrite = Linking | Setting | Unpairing;

/** Whether a `Grants` edge or `Grant` pair write on a Role stays within the actor's ceiling and permission. */
async function allowsRoleGrant(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: GrantWrite,
): Promise<boolean> {
  const target = mutation.target;

  if (target === undefined) {
    return false;
  }

  const adding =
    mutation.type === "addEdge" || mutation.type === "setComponent";

  if (
    mutation.type === "setComponent" &&
    !grantSchema.safeParse(mutation.value).success
  ) {
    return false;
  }

  const role = await input.read.load(mutation.entity);

  if (
    !role.has(definitions.role) ||
    role.isArchived ||
    role.has(definitions.system)
  ) {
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
      role.id,
      securityConfigure,
    ))
  ) {
    return false;
  }

  const permission = await input.read.load(target);
  return allowsPermissionTarget(
    input,
    definitions,
    authority,
    permission,
    adding,
  );
}

function isRoleGrantMutation(
  definitions: SecurityDefinitions,
  mutation: Mutation,
): mutation is GrantWrite {
  return (
    ((mutation.type === "addEdge" || mutation.type === "removeEdge") &&
      mutation.relationship === definitions.grants) ||
    ((mutation.type === "setComponent" || mutation.type === "removePair") &&
      mutation.component === definitions.grant &&
      mutation.target !== undefined)
  );
}

/** Whether writing or removing `RolePolicy` on a live non-system Role is allowed. */
async function allowsRolePolicyWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Extract<Mutation, { type: "setComponent" | "removeComponent" }>,
): Promise<boolean> {
  if (
    mutation.type === "setComponent" &&
    !roleMembershipPolicySchema.safeParse(mutation.value).success
  ) {
    return false;
  }

  const role = await input.read.load(mutation.entity);

  if (
    !role.has(definitions.role) ||
    role.isArchived ||
    role.has(definitions.system)
  ) {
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
    (await hasSecurityAccess(
      input.read,
      definitions,
      input.actor,
      role.id,
      securityConfigure,
    ))
  );
}

/** Whether a write creates or initializes the built-in `Everyone` system role (`Security::Role::everyone`). */
async function allowsEveryoneSetup(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (!("entity" in mutation) || !input.created(mutation.entity)) {
    return false;
  }

  const entity = await input.read.load(mutation.entity);

  if (entity.name !== everyoneRoleName) {
    return false;
  }

  if (mutation.type === "create") {
    return mayConfigure(input, definitions);
  }

  if (mutation.type === "addEdge" && mutation.relationship.name === "ChildOf") {
    return (
      (await input.read.lookup(securityRoleContainerPath))?.id ===
        mutation.target && (await mayConfigure(input, definitions))
    );
  }

  if (
    mutation.type === "addTag" &&
    (mutation.tag === definitions.role || mutation.tag === definitions.system)
  ) {
    return mayConfigure(input, definitions);
  }

  if (
    mutation.type === "setComponent" &&
    mutation.target === undefined &&
    mutation.component === definitions.label &&
    labelSchema.safeParse(mutation.value).success
  ) {
    return mayConfigure(input, definitions);
  }

  return false;
}

/**
 * The security guard's clause for Role entities: unnamed creation, `Everyone` system role setup,
 * `Role` tag, `Label`, `Version`, `RolePolicy`, `Grants` edges and `Grant` pair values.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns Whether the write is allowed on a Role.
 */
export async function allowsRoleWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (await allowsEveryoneSetup(input, definitions, mutation)) {
    return true;
  }

  if (mutation.type === "create") {
    return (
      input.created(mutation.entity) &&
      (await input.read.load(mutation.entity)).name === null &&
      (await mayConfigure(input, definitions))
    );
  }

  if (
    ((mutation.type === "setComponent" && mutation.target === undefined) ||
      mutation.type === "removeComponent") &&
    mutation.component === definitions.rolePolicy
  ) {
    return allowsRolePolicyWrite(input, definitions, mutation);
  }

  if (isRoleGrantMutation(definitions, mutation)) {
    return allowsRoleGrant(input, definitions, mutation);
  }

  return allowsNamedDataWrite({
    input,
    definitions,
    mutation,
    tag: definitions.role,
    rejectSystem: true,
    validateLabel: true,
  });
}
