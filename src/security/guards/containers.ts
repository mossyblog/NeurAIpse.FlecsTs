import type { Mutation } from "../../index";
import { securityContainerPaths } from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction, securityFeature } from "../permissions";
import { hasSuperuser, isSuperuser } from "../shared/superuser";
import type { SecurityGuardInput } from "../shared/types";

/** Whether the entity is the one that holds one of the four container paths, live or archived. */
async function atContainerPath(
  { read }: SecurityGuardInput,
  entity: string,
): Promise<boolean> {
  for (const path of securityContainerPaths) {
    if ((await read.lookup(path))?.id === entity) {
      return true;
    }
  }

  return false;
}

/**
 * Who may mark or revive a container: a live Superuser (the user lifecycle and the legacy tenant tool run as one), or the
 * seed capability while the tenant has no Superuser (the seed and `--recover` run as that). Nobody else, however the
 * write was issued.
 */
async function mayMaintainContainers(
  { read, actor }: SecurityGuardInput,
  definitions: SecurityDefinitions,
): Promise<boolean> {
  return (
    (await isSuperuser(read, definitions, actor)) ||
    ((await read.hasOperationAccess(bootstrapAction, securityFeature)) &&
      !(await hasSuperuser(read, definitions)))
  );
}

/**
 * The container clause of the security guard (D-66): what may be written on an entity at `Security`,
 * `Security::Subject`, `Security::Role` or `Security::Permission`, and nothing wider.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns `true` to grant, `false` to refuse, `undefined` when the write is not on a container and other clauses decide.
 */
export async function decideContainerWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean | undefined> {
  if (!("entity" in mutation) || mutation.type === "create") {
    return undefined;
  }

  const marking =
    mutation.type === "addTag" && mutation.tag === definitions.container;
  const entity = await input.read.load(mutation.entity);

  if (!marking && !entity.has(definitions.container)) {
    return undefined;
  }

  return (
    (marking || mutation.type === "restore") &&
    (await atContainerPath(input, mutation.entity)) &&
    (await mayMaintainContainers(input, definitions))
  );
}
