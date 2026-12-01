import {
  defaultGrant,
  grantSchema,
  resolveGrant,
} from "../../contracts/security-model";
import { securityRulesSchema } from "../../contracts/security";
import type { Mutation } from "../../index";
import type { SecurityDefinitions } from "../data";
import {
  cohortCoversActor,
  mayReactivate,
  none,
  reachOf,
  rolesReceivedBy,
  storedGrant,
  widens,
} from "../shared/elevation";
import { findEveryoneRole, findSubject } from "../shared/entities";
import { isSuperuser } from "../shared/superuser";
import { accessRelationships } from "../shared/types";
import type {
  ElevationInput,
  Linking,
  SecurityGuardInput,
  Setting,
  Unpairing,
} from "../shared/types";
import { allowsSelfChoiceWrite } from "./subject-choices";

type GrantWrite = Setting | Linking | Unpairing;
type CohortWrite = Setting | Linking;

/** The write is on the `Grants` edges of a role or on a `Grant` value of one of them. */
function isGrantWrite(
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

/** The write is on the `Assigns` edges of a cohort or on its `Policy`. */
function isCohortWrite(
  definitions: SecurityDefinitions,
  mutation: Mutation,
): mutation is CohortWrite {
  return (
    ((mutation.type === "addEdge" || mutation.type === "removeEdge") &&
      mutation.relationship === definitions.assigns) ||
    (mutation.type === "setComponent" &&
      mutation.target === undefined &&
      mutation.component === definitions.policy)
  );
}

/** A write that brings a Subject out of suspension (anything but `suspended` over a State that is not `active`) and the actor may not make. */
async function refusesReactivation(
  { read, actor, catalogue }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Setting,
): Promise<boolean> {
  if (mutation.value === "suspended") {
    return false;
  }

  const subject = await read.load(mutation.entity);
  return (
    subject.has(definitions.subject) &&
    subject.get(definitions.state) !== "active" &&
    !(await mayReactivate(read, definitions, catalogue, actor, subject))
  );
}

/** A write to the `Grants` of a role the actor receives that would let through more than the role does now. */
async function refusesRoleWidening(
  { read, actor }: ElevationInput,
  definitions: SecurityDefinitions,
  mutation: GrantWrite,
): Promise<boolean> {
  const role = await read.load(mutation.entity);
  const own = await findSubject(read, definitions, actor);

  if (
    !role.has(definitions.role) ||
    !own ||
    !(await rolesReceivedBy(read, definitions, own)).has(role.id)
  ) {
    return false;
  }

  // A new action is more than the role has, whatever it is set to afterwards.
  if (mutation.type === "addEdge") {
    return true;
  }

  const target = mutation.target;

  if (target === undefined) {
    return false;
  }

  // A value written before its edge adds an action the same way; a removal of what is not there changes nothing.
  if (!role.has(definitions.grants, target)) {
    return mutation.type === "setComponent";
  }

  const stored = await storedGrant(role, definitions, target);

  if (stored === null) {
    return true;
  }

  const before = reachOf(resolveGrant(stored));

  if (mutation.type === "setComponent") {
    const parsed = grantSchema.safeParse(mutation.value);
    // An invalid value is refused by the clauses that grant it, not here.
    return parsed.success && widens(before, reachOf(parsed.data));
  }

  return widens(
    before,
    mutation.type === "removeEdge" ? none : reachOf(defaultGrant),
  );
}

/** A write to the rules or the roles of a cohort that includes the actor, now or under the rules it stores. */
async function refusesCohortEdit(
  { read, actor }: ElevationInput,
  definitions: SecurityDefinitions,
  mutation: CohortWrite,
): Promise<boolean> {
  const cohort = await read.load(mutation.entity);

  if (!cohort.has(definitions.cohort)) {
    return false;
  }

  if (mutation.type !== "setComponent") {
    return cohortCoversActor(read, definitions, actor, cohort);
  }

  const planned = securityRulesSchema.safeParse(mutation.value);
  return (
    !planned.success ||
    (await cohortCoversActor(read, definitions, actor, cohort, planned.data))
  );
}

/** Whether an `AccessRule` write targets a rule that covers the caller (now or via a new `AppliesTo` edge). */
async function refusesAccessRuleEdit(
  { read, actor }: ElevationInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (!("entity" in mutation)) {
    return false;
  }

  const rule = await read.load(mutation.entity);

  if (!rule.has(definitions.accessRule)) {
    return false;
  }

  const own = await findSubject(read, definitions, actor);

  if (!own) {
    return false;
  }

  const targetIds = new Set(rule.targets(definitions.appliesTo));

  if (
    mutation.type === "addEdge" &&
    mutation.relationship === definitions.appliesTo
  ) {
    targetIds.add(mutation.target);
  }

  if (!targetIds.size) {
    return false;
  }

  const received = await rolesReceivedBy(read, definitions, own);
  const everyone = await findEveryoneRole(read, definitions);
  const targets = await read.loadMany([...targetIds]);

  for (const target of targets.values()) {
    if (target.id === own.id || target.id === everyone?.id) {
      return true;
    }

    if (target.has(definitions.role) && received.has(target.id)) {
      return true;
    }

    if (
      target.has(definitions.cohort) &&
      (await cohortCoversActor(read, definitions, actor, target))
    ) {
      return true;
    }
  }

  return false;
}

function isAccessRuleMutation(
  definitions: SecurityDefinitions,
  mutation: Mutation,
): boolean {
  return (
    (mutation.type === "setComponent" &&
      mutation.target === undefined &&
      mutation.component === definitions.accessRuleSpec) ||
    ((mutation.type === "addEdge" || mutation.type === "removeEdge") &&
      mutation.relationship === definitions.appliesTo) ||
    mutation.type === "archive" ||
    mutation.type === "restore"
  );
}

/**
 * The guard's veto for indirect self-elevation (D-65), judged write by write against the store as the command has
 * left it so far: a reactivation the actor may not make, a role the actor receives that would let through more, a
 * cohort that includes the actor being edited, or an access rule covering the actor. A Superuser is exempt.
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns `true` when the write must be refused whatever else would grant it.
 */
export async function refusesElevation(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (
    mutation.type === "setComponent" &&
    mutation.target === undefined &&
    mutation.component === definitions.state
  ) {
    return refusesReactivation(input, definitions, mutation);
  }

  const exempt = () => isSuperuser(input.read, definitions, input.actor);

  if (isGrantWrite(definitions, mutation)) {
    return (
      !(await exempt()) && refusesRoleWidening(input, definitions, mutation)
    );
  }

  if (isCohortWrite(definitions, mutation)) {
    return !(await exempt()) && refusesCohortEdit(input, definitions, mutation);
  }

  if (isAccessRuleMutation(definitions, mutation)) {
    return (
      !(await exempt()) && refusesAccessRuleEdit(input, definitions, mutation)
    );
  }

  return false;
}

/**
 * Whether the mutation changes who the actor itself is: its `State`, its `Receives`, `Holds` or `Delegates` edges,
 * their pair values, or the Subject's existence (I1, D-10). Not even a Superuser may do it, except U11 self-service
 * choices (never self-approval).
 */
async function changesOwnAccess(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
  entity: string,
): Promise<boolean> {
  const own = await findSubject(input.read, definitions, input.actor);

  if (own?.id !== entity) {
    return false;
  }

  if (
    (mutation.type === "addEdge" || mutation.type === "setComponent") &&
    (await allowsSelfChoiceWrite(input, definitions, mutation))
  ) {
    return false;
  }

  switch (mutation.type) {
    case "setComponent":
      return (
        mutation.target !== undefined ||
        mutation.component === definitions.state
      );
    case "removeComponent":
      return mutation.component === definitions.state;
    case "addEdge":
    case "removeEdge":
      return [...accessRelationships(definitions)].includes(
        mutation.relationship,
      );
    case "removePair":
    case "archive":
    case "restore":
    case "destruct":
      return true;
    default:
      return false;
  }
}

/**
 * The refusals that hold before any clause can grant (spec 5.8): a System role or the Root entity is immutable through
 * every route, even for a Superuser, unless this very command created it (the seed's bootstrap, I6); an actor never
 * changes its own access (I1); and no one but a Superuser raises its own access indirectly (D-65).
 * @param input - The guard's view of the command.
 * @param definitions - The security definitions.
 * @param mutation - The write being checked.
 * @returns `true` when the write must be refused whatever else would grant it.
 */
export async function refusesSecurityWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  const id = "entity" in mutation ? mutation.entity : undefined;

  if (id === undefined || mutation.type === "create" || input.created(id)) {
    return false;
  }

  const entity = await input.read.load(id);

  if (entity.has(definitions.system) || entity.has(definitions.root)) {
    return true;
  }

  return (
    (await changesOwnAccess(input, definitions, mutation, id)) ||
    (await refusesElevation(input, definitions, mutation))
  );
}
