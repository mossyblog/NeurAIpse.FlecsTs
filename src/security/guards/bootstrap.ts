import { labelSchema } from "../../contracts/security-model";
import type { Mutation, ReadSession } from "../../index";
import {
  securityContainerPaths,
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
  superuserRoleLabel,
} from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction, securityFeature } from "../permissions";
import { hasSuperuser } from "../shared/superuser";
import type {
  Linking,
  SecurityGuardInput,
  Setting,
  Tagging,
} from "../shared/types";

/** The path segments above the entities the seed creates; a created segment is parented under one of them or under another created one. */
const containerPaths = securityContainerPaths;

/** The entities the seed writes, by path: the three it may create and the one Subject it may write, the caller's own. */
type SeedTargets = Readonly<{
  root: string | undefined;
  role: string | undefined;
  subject: string | undefined;
}>;

async function targetsOf(
  read: ReadSession,
  actor: string,
): Promise<SeedTargets> {
  return {
    root: (await read.lookup(securityRootPath))?.id,
    role: (await read.lookup(securitySuperuserRolePath))?.id,
    subject: (await read.lookup(securitySubjectPath(actor)))?.id,
  };
}

/** The parent edge of a path segment the seed created: under a container, or under another segment it created. */
async function allowsParent(
  { read, created }: SecurityGuardInput,
  mutation: Linking,
): Promise<boolean> {
  if (
    mutation.type !== "addEdge" ||
    mutation.relationship.name !== "ChildOf" ||
    !created(mutation.entity)
  ) {
    return false;
  }

  if (created(mutation.target)) {
    return true;
  }

  for (const path of containerPaths) {
    if ((await read.lookup(path))?.id === mutation.target) {
      return true;
    }
  }

  return false;
}

/** A tag the seed puts on an entity it created, at the one path that tag belongs to. */
function allowsTag(
  { created }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  targets: SeedTargets,
  mutation: Tagging,
): boolean {
  if (mutation.type !== "addTag" || !created(mutation.entity)) {
    return false;
  }

  switch (mutation.tag) {
    case definitions.root:
      return mutation.entity === targets.root;
    case definitions.role:
    case definitions.system:
      return mutation.entity === targets.role;
    case definitions.subject:
      return mutation.entity === targets.subject;
    default:
      return false;
  }
}

/** The fields the seed sets: the role's label and version once, and the caller's own Subject's state, label and version. */
function allowsField(
  { created }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  targets: SeedTargets,
  mutation: Setting,
): boolean {
  if (mutation.target !== undefined) {
    return false;
  }

  const { component, value, entity } = mutation;

  if (entity === targets.role) {
    return (
      created(entity) &&
      ((component === definitions.label && value === superuserRoleLabel) ||
        (component === definitions.version && value === 0))
    );
  }

  if (entity !== targets.subject) {
    return false;
  }

  switch (component) {
    case definitions.state:
      return value === "active";
    case definitions.label:
      return labelSchema.safeParse(value).success;
    case definitions.version:
      return (
        typeof value === "number" && Number.isSafeInteger(value) && value >= 0
      );
    default:
      return false;
  }
}

/** The one edge that makes the caller a Superuser: its own Subject receives the system role, with no stored assignment. */
async function allowsReceives(
  { read }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  targets: SeedTargets,
  mutation: Linking,
): Promise<boolean> {
  if (
    mutation.type !== "addEdge" ||
    mutation.relationship !== definitions.receives ||
    mutation.entity !== targets.subject ||
    mutation.target !== targets.role
  ) {
    return false;
  }

  const role = await read.load(mutation.target);
  return role.has(definitions.role) && role.has(definitions.system);
}

/** Whether the mutation has the shape of one write of the seed (before asking whether the seed may run at all). */
async function hasSeedShape(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (mutation.type === "create") {
    return input.created(mutation.entity);
  }

  if (
    mutation.type !== "addEdge" &&
    mutation.type !== "addTag" &&
    mutation.type !== "setComponent" &&
    mutation.type !== "restore"
  ) {
    return false;
  }

  const targets = await targetsOf(input.read, input.actor);

  switch (mutation.type) {
    case "addEdge":
      return (
        (await allowsParent(input, mutation)) ||
        (await allowsReceives(input, definitions, targets, mutation))
      );
    case "addTag":
      return allowsTag(input, definitions, targets, mutation);
    case "setComponent":
      return allowsField(input, definitions, targets, mutation);
    default:
      // The Subject an earlier offboarding archived, restored for the same actor (its access was cleared then).
      return mutation.entity === targets.subject;
  }
}

/**
 * The bootstrap clause of the security guard (spec 5.4, 5.8; D-52): the writes of the seed command, and nothing
 * wider. It grants only while both hold, however the writes were issued: the caller holds the `security.bootstrap`
 * capability, which only the admin-written membership row can confer (`declaredActions` keeps it out of every
 * managed decision), and the tenant has no Superuser.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns Whether the write is part of the seed.
 */
export async function allowsBootstrapWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  return (
    (await hasSeedShape(input, definitions, mutation)) &&
    (await input.read.hasOperationAccess(bootstrapAction, securityFeature)) &&
    !(await hasSuperuser(input.read, definitions))
  );
}
