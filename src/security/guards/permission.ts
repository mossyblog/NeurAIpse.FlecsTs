import type {
  Mutation,
  PermissionCatalogue,
  ReadSession,
  ReadSessionEntity,
} from "../../index";
import {
  securityPermissionContainerPath,
  securityRootContainerPath,
} from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction } from "../permissions";
import { authorityOf, withinCeiling } from "../shared/authority";
import type { Authority, SecurityGuardInput } from "../shared/types";

const rootName = securityRootContainerPath;
const permissionsName = "Permission";

/** Whether `entity`, which this command created, is the permission entity of `action`: named for it, and for nothing else. */
async function namedFor(
  read: ReadSession,
  entityId: string,
  action: string,
): Promise<boolean> {
  return (await read.load(entityId)).name === action;
}

/** Whether `name` is a declared action inside the caller's ceiling. */
function allowedPermissionName(
  catalogue: PermissionCatalogue,
  ceiling: ReadonlySet<string>,
  name: string | null,
): name is string {
  return name !== null && catalogue.has(name) && ceiling.has(name);
}

/**
 * The `create` and ChildOf writes of a permission's path: strictly validated to the container
 * segments (`Security`, `Permission`) or a declared action inside the caller's non-empty ceiling.
 */
async function allowsPath(
  { read, created, catalogue }: SecurityGuardInput,
  ceiling: ReadonlySet<string>,
  mutation: Mutation,
): Promise<boolean> {
  if (mutation.type === "create") {
    if (!created(mutation.entity)) {
      return false;
    }

    const name = (await read.load(mutation.entity)).name;
    return (
      name === rootName ||
      name === permissionsName ||
      allowedPermissionName(catalogue, ceiling, name)
    );
  }

  if (
    mutation.type !== "addEdge" ||
    mutation.relationship.name !== "ChildOf" ||
    !created(mutation.entity)
  ) {
    return false;
  }

  const name = (await read.load(mutation.entity)).name;

  if (name === permissionsName) {
    return (await read.lookup(rootName))?.id === mutation.target;
  }

  if (allowedPermissionName(catalogue, ceiling, name)) {
    return (
      (await read.lookup(securityPermissionContainerPath))?.id ===
      mutation.target
    );
  }

  return false;
}

async function allowsPermissionData(
  { read, created, catalogue }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  ceiling: ReadonlySet<string>,
  mutation: Extract<Mutation, { type: "setComponent" }>,
): Promise<boolean> {
  if (!created(mutation.entity)) {
    return false;
  }

  if (mutation.component === definitions.action) {
    const action = mutation.value;
    return (
      typeof action === "string" &&
      catalogue.has(action) &&
      ceiling.has(action) &&
      (await namedFor(read, mutation.entity, action))
    );
  }

  if (mutation.component === definitions.label) {
    const entity = await read.load(mutation.entity);
    const action = entity.get(definitions.action);
    return (
      entity.has(definitions.permission) &&
      typeof action === "string" &&
      mutation.value === catalogue.get(action)?.label
    );
  }

  return false;
}

async function allowsPermissionTag(
  { read, created, catalogue }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  ceiling: ReadonlySet<string>,
  entityId: string,
): Promise<boolean> {
  if (!created(entityId)) {
    return false;
  }

  const action = (await read.load(entityId)).get(definitions.action);
  return (
    typeof action === "string" &&
    catalogue.has(action) &&
    ceiling.has(action) &&
    (await namedFor(read, entityId, action))
  );
}

/** The permission-creation writes of `ensurePermission`, and nothing wider. */
async function allowsCreation(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  ceiling: ReadonlySet<string>,
  mutation: Mutation,
): Promise<boolean> {
  if (mutation.type === "setComponent" && mutation.target === undefined) {
    return allowsPermissionData(input, definitions, ceiling, mutation);
  }

  if (mutation.type === "addTag" && mutation.tag === definitions.permission) {
    return allowsPermissionTag(input, definitions, ceiling, mutation.entity);
  }

  return allowsPath(input, ceiling, mutation);
}

/** A live `Permission` entity of an action the authority may hand out; adding also needs the action to be declared. */
export function allowsPermissionTarget(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  authority: Authority,
  permission: ReadSessionEntity,
  adding: boolean,
): boolean {
  const action = permission.get(definitions.action);
  return (
    permission.has(definitions.permission) &&
    !permission.isArchived &&
    typeof action === "string" &&
    (!adding || (action !== bootstrapAction && input.catalogue.has(action))) &&
    withinCeiling(authority, [action])
  );
}

/**
 * The security guard's clause for materialising a `Permission` entity: the `create` and ChildOf writes of its
 * path, then `Action`, the `Permission` tag and `Label` on an entity this command created.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns Whether the write is part of materialising a permission.
 */
export async function allowsPermissionWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (
    mutation.type !== "create" &&
    mutation.type !== "addEdge" &&
    mutation.type !== "addTag" &&
    mutation.type !== "setComponent"
  ) {
    return false;
  }

  // A Superuser's ceiling is every declared action (D-30), so its `ensurePermission` is not refused by this guard.
  const authority = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );
  return authority && authority.ceiling.size > 0
    ? allowsCreation(input, definitions, authority.ceiling, mutation)
    : false;
}
