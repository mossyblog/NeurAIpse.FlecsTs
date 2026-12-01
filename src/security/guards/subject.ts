import {
  grantSchema,
  labelSchema,
  subjectScheduleSchema,
} from "../../contracts/security-model";
import type { Mutation, ReadSessionEntity } from "../../index";
import { securitySubjectContainerPath, securitySubjectPath } from "../data";
import type { SecurityDefinitions } from "../data";
import { securitySuspend, securityUsersAssign } from "../permissions";
import {
  actionsOn,
  authorityOf,
  hasSecurityAccess,
  withinCeiling,
} from "../shared/authority";
import {
  canonicalSubjectActor,
  findSubject,
  isAssignableAssignmentValue,
  isSuperuserRole,
} from "../shared/entities";
import { holdsSuperuser, isSuperuser, superusersOf } from "../shared/superuser";
import type {
  Authority,
  Linking,
  SecurityGuardInput,
  Setting,
} from "../shared/types";
import { allowsPermissionTarget } from "./permission";
import {
  accessKindOf,
  allowsSelfChoiceWrite,
  isOptInDecision,
} from "./subject-choices";
import type { AccessMutation } from "./subject-choices";

async function onOtherSubject(
  { read, actor }: SecurityGuardInput,
  definitions: SecurityDefinitions,
  id: string,
): Promise<ReadSessionEntity | undefined> {
  const [entity, own] = await Promise.all([
    read.load(id),
    findSubject(read, definitions, actor),
  ]);
  return entity.has(definitions.subject) && own?.id !== id ? entity : undefined;
}

async function isNewSubjectPath(
  { read, created }: SecurityGuardInput,
  entityId: string,
): Promise<boolean> {
  if (!created(entityId)) {
    return false;
  }

  const actor = canonicalSubjectActor((await read.load(entityId)).name);
  return (
    actor !== undefined &&
    (await read.lookup(securitySubjectPath(actor)))?.id === entityId
  );
}

async function isLastActiveSuperuser(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<boolean> {
  if (!(await holdsSuperuser(input.read, definitions, subject))) {
    return false;
  }

  const supers = await superusersOf(input.read, definitions, 2);
  return supers.length <= 1 && supers[0] === subject.id;
}

async function allowsLifecycleRoleEdge(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Linking,
): Promise<boolean> {
  if (
    mutation.type !== "addEdge" ||
    mutation.relationship !== definitions.receives ||
    !(await isSuperuser(input.read, definitions, input.actor))
  ) {
    return false;
  }

  const role = await input.read.load(mutation.target);

  if (
    !role.has(definitions.role) ||
    role.isArchived ||
    (role.has(definitions.system) && !(await isSuperuserRole(input.read, role)))
  ) {
    return false;
  }

  const subject = await onOtherSubject(input, definitions, mutation.entity);
  return !!subject && !subject.isArchived;
}

async function allowsRoleAssignment(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  authority: Authority,
  role: ReadSessionEntity,
  written?: Readonly<{ subject: ReadSessionEntity; value: unknown }>,
): Promise<boolean> {
  if (!role.has(definitions.role) || role.isArchived) {
    return false;
  }

  const system = role.has(definitions.system);
  const valueFits =
    written === undefined ||
    isAssignableAssignmentValue(written.value, system) ||
    (!system &&
      (await isOptInDecision(
        written.subject,
        definitions,
        role.id,
        written.value,
      )));

  if (system) {
    return (
      authority.superuser &&
      (await isSuperuserRole(input.read, role)) &&
      valueFits
    );
  }

  const actions = await actionsOn(
    input.read,
    role,
    definitions,
    definitions.grants,
  );
  return valueFits && withinCeiling(authority, actions);
}

async function allowsSubjectAccessWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: AccessMutation,
): Promise<boolean> {
  const kind = accessKindOf(definitions, mutation);
  const targetId = mutation.target;

  if (!kind || targetId === undefined) {
    return false;
  }

  const authority = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );
  const adding =
    mutation.type === "addEdge" || mutation.type === "setComponent";
  const subject = authority
    ? await onOtherSubject(input, definitions, mutation.entity)
    : undefined;

  if (
    !authority ||
    !subject ||
    subject.isArchived ||
    (adding && subject.get(definitions.state) !== "active")
  ) {
    return false;
  }

  const permitted =
    authority.superuser ||
    (kind !== "ceiling" &&
      (await input.read.hasResourceAccess(subject.id, securityUsersAssign)));

  if (!permitted) {
    return false;
  }

  const target = await input.read.load(targetId);

  if (kind === "role") {
    const written =
      mutation.type === "setComponent"
        ? { subject, value: mutation.value }
        : undefined;
    return allowsRoleAssignment(input, definitions, authority, target, written);
  }

  return (
    (kind !== "hold" ||
      mutation.type !== "setComponent" ||
      grantSchema.safeParse(mutation.value).success) &&
    allowsPermissionTarget(input, definitions, authority, target, adding)
  );
}

async function allowsSuperuserRemoval(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
  entity: string,
): Promise<boolean> {
  if (!(await isSuperuser(input.read, definitions, input.actor))) {
    return false;
  }

  const allowed =
    mutation.type === "removeEdge"
      ? [
          definitions.receives,
          definitions.holds,
          definitions.delegates,
        ].includes(mutation.relationship)
      : mutation.type === "removePair"
        ? mutation.component === definitions.assignment ||
          mutation.component === definitions.grant
        : mutation.type === "removeComponent"
          ? mutation.component === definitions.facts
          : mutation.type === "archive" || mutation.type === "restore";

  return allowed && !!(await onOtherSubject(input, definitions, entity));
}

async function mayManageSubjectLifecycle(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  subject: ReadSessionEntity,
): Promise<boolean> {
  const auth = await authorityOf(
    input.read,
    definitions,
    input.catalogue,
    input.actor,
  );
  return (
    !!auth &&
    (await hasSecurityAccess(
      input.read,
      definitions,
      input.actor,
      subject.id,
      securitySuspend,
    ))
  );
}

async function allowsSubjectComponent(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Setting,
): Promise<boolean> {
  if (mutation.target !== undefined) {
    return (
      (await allowsSelfChoiceWrite(input, definitions, mutation)) ||
      (await allowsSubjectAccessWrite(input, definitions, mutation))
    );
  }

  if (mutation.component === definitions.label) {
    if (
      !labelSchema.safeParse(mutation.value).success ||
      !(await isSuperuser(input.read, definitions, input.actor))
    ) {
      return false;
    }

    const subject = await onOtherSubject(input, definitions, mutation.entity);
    return !!subject && !subject.isArchived;
  }

  const subject = await input.read.load(mutation.entity);

  if (!subject.has(definitions.subject) || subject.isArchived) {
    return false;
  }

  if (mutation.component === definitions.state) {
    return (
      (mutation.value !== "invited" ||
        !(await isLastActiveSuperuser(input, definitions, subject))) &&
      mayManageSubjectLifecycle(input, definitions, subject)
    );
  }

  if (mutation.component === definitions.subjectSchedule) {
    const parsed = subjectScheduleSchema.safeParse(mutation.value);

    if (!parsed.success) {
      return false;
    }

    const immediateOffboard =
      parsed.data.offboardAt !== undefined &&
      parsed.data.offboardAt <= new Date().toISOString();

    return (
      (!immediateOffboard ||
        !(await isLastActiveSuperuser(input, definitions, subject))) &&
      mayManageSubjectLifecycle(input, definitions, subject)
    );
  }

  if (mutation.component === definitions.version) {
    const own = await findSubject(input.read, definitions, input.actor);
    const canAssign =
      own?.id !== subject.id &&
      (await hasSecurityAccess(
        input.read,
        definitions,
        input.actor,
        subject.id,
        securityUsersAssign,
      ));
    return (
      canAssign ||
      (await mayManageSubjectLifecycle(input, definitions, subject))
    );
  }

  return false;
}

/**
 * The security guard's clause for Subject entities: creation at `Security::Subject::<actor>`, `Subject` tag,
 * `ChildOf` under `Security::Subject`, `Label`, `State`, `SubjectSchedule`, `Version`,
 * `Receives`/`Holds`/`Delegates` edges, `Assignment`/`Grant` pair values, `Facts` removal, `archive` and `restore`.
 */
export async function allowsSubjectWrite(
  input: SecurityGuardInput,
  definitions: SecurityDefinitions,
  mutation: Mutation,
): Promise<boolean> {
  if (mutation.type === "create" || mutation.type === "addTag") {
    return (
      (mutation.type === "create" || mutation.tag === definitions.subject) &&
      (await isSuperuser(input.read, definitions, input.actor)) &&
      (await isNewSubjectPath(input, mutation.entity))
    );
  }

  if (mutation.type === "addEdge") {
    if (
      mutation.relationship.name === "ChildOf" &&
      (await isSuperuser(input.read, definitions, input.actor)) &&
      (await isNewSubjectPath(input, mutation.entity)) &&
      (await input.read.lookup(securitySubjectContainerPath))?.id ===
        mutation.target
    ) {
      return true;
    }

    return (
      (await allowsLifecycleRoleEdge(input, definitions, mutation)) ||
      (await allowsSelfChoiceWrite(input, definitions, mutation)) ||
      (await allowsSubjectAccessWrite(input, definitions, mutation))
    );
  }

  if (mutation.type === "setComponent") {
    return allowsSubjectComponent(input, definitions, mutation);
  }

  if (mutation.type === "removeEdge" || mutation.type === "removePair") {
    return (
      (await allowsSuperuserRemoval(
        input,
        definitions,
        mutation,
        mutation.entity,
      )) ||
      (await allowsSelfChoiceWrite(input, definitions, mutation)) ||
      (await allowsSubjectAccessWrite(input, definitions, mutation))
    );
  }

  if (
    mutation.type === "removeComponent" &&
    mutation.component === definitions.subjectSchedule
  ) {
    const subject = await input.read.load(mutation.entity);
    return (
      subject.has(definitions.subject) &&
      !subject.isArchived &&
      (await mayManageSubjectLifecycle(input, definitions, subject))
    );
  }

  if (
    mutation.type === "removeComponent" ||
    mutation.type === "archive" ||
    mutation.type === "restore"
  ) {
    return allowsSuperuserRemoval(
      input,
      definitions,
      mutation,
      mutation.entity,
    );
  }

  return false;
}
