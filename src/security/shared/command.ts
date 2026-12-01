import type { VerifiedTenantContext } from "../../contracts/context";
import { AccessError } from "../../index";
import type {
  Component,
  PermissionCatalogue,
  ReadSession,
  Relationship,
  Session,
  SessionEntity,
} from "../../index";
import type { SecurityDefinitions } from "../data";
import { securityFeature } from "../permissions";
import { authorityOf, hasSecurityAccess, mayAdminister } from "./authority";
import { findSubject } from "./entities";
import { lockSecurity } from "./superuser";
import type { Authority, SecurityContext } from "./types";

/** What `openAccess` is told about the command. */
export type AccessOptions = Readonly<{
  /** The actor issuing the command. */
  actor: string;
  /** The target Subject, already loaded. */
  subject: SessionEntity;
  /** The `security.*` grant a delegated administrator needs on the target Subject. */
  permission: string;
  /** Other entities the command writes or reads the content of, locked with the Subjects. */
  extra?: readonly SessionEntity[];
  /** Lock `Security::Root` too: the command can change who the Superusers are (I4). */
  root?: boolean;
  /** Only a Superuser may run it (I3). */
  superuserOnly?: boolean;
}>;

/**
 * The opening every access command shares: lock caller + target (+ optional Root/extra) and re-verify authority.
 */
export async function openAccess(
  session: Session,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  options: AccessOptions,
): Promise<Authority> {
  const { actor, subject } = options;
  const caller = await findSubject(session, definitions, actor);

  if (!caller || caller.id === subject.id) {
    throw new AccessError("forbidden");
  }

  const entities = [caller, subject, ...(options.extra ?? [])];

  if (options.root) {
    await lockSecurity(session, definitions, entities, true);
  } else if (!(await session.lockEntities(entities))) {
    throw new AccessError("not_found");
  }

  if (!subject.has(definitions.subject) || subject.isArchived) {
    throw new AccessError("not_found");
  }

  if (!caller.has(definitions.subject) || caller.isArchived) {
    throw new AccessError("forbidden");
  }

  const authority = await authorityOf(session, definitions, catalogue, actor);

  if (
    !authority ||
    (options.superuserOnly && !authority.superuser) ||
    !(
      authority.superuser ||
      options.superuserOnly ||
      (await session.hasResourceAccess(subject.id, options.permission))
    )
  ) {
    throw new AccessError("forbidden");
  }

  return authority;
}

/** Run an authorized, idempotent security command with `securityFeature` and return `{ id }`. */
export async function runSecurityCommand<TInput>(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  spec: Readonly<{
    permission: string;
    command: string;
    key: string;
    input: TInput;
    checkInput: (read: ReadSession) => Promise<boolean>;
    checkResult: (read: ReadSession, id: string) => Promise<boolean>;
  }>,
  execute: (session: Session) => Promise<string>,
): Promise<{ id: string }> {
  const id = await ctx.command(
    context,
    { ...spec, feature: securityFeature },
    execute,
  );
  return { id };
}

/** Unified lock-then-recheck helper for security writes that lock caller + target entities. */
export async function openLockedWrite(
  session: Session,
  definitions: SecurityDefinitions,
  catalogue: PermissionCatalogue,
  options: Readonly<{
    actor: string;
    targets: readonly SessionEntity[];
    rootRequired?: boolean;
    superuserOnly?: boolean;
    permission?: string;
    accessEntity?: SessionEntity;
  }>,
): Promise<Readonly<{ caller: SessionEntity; authority: Authority }>> {
  const caller = await findSubject(session, definitions, options.actor);

  if (!caller) {
    throw new AccessError("forbidden");
  }

  await lockSecurity(
    session,
    definitions,
    [caller, ...options.targets],
    options.rootRequired ?? false,
  );

  if (!caller.has(definitions.subject) || caller.isArchived) {
    throw new AccessError("forbidden");
  }

  const authority = await authorityOf(
    session,
    definitions,
    catalogue,
    options.actor,
  );

  if (!authority || (options.superuserOnly && !authority.superuser)) {
    throw new AccessError("forbidden");
  }

  if (
    options.permission &&
    options.accessEntity &&
    !authority.superuser &&
    !(await session.hasResourceAccess(
      options.accessEntity.id,
      options.permission,
    ))
  ) {
    throw new AccessError("forbidden");
  }

  return { caller, authority };
}

/** Shared `checkInput` / `checkResult` pair for assignment and hold commands. */
export function buildAssignChecks(
  definitions: SecurityDefinitions,
  actorId: string,
  target: string,
  permission: string,
) {
  return {
    checkInput: (read: ReadSession) =>
      mayAdminister(read, definitions, actorId, target, permission),
    checkResult: (read: ReadSession, id: string) =>
      hasSecurityAccess(read, definitions, actorId, id, permission),
  };
}

/** Stage an access edge and its optional pair value (removing the pair value when `isDefault`). */
export function stageEdgeValue<T>(
  entity: SessionEntity,
  relationship: Relationship,
  component: Component<T>,
  edge: Readonly<{
    target: SessionEntity;
    value: T;
    isDefault: boolean;
  }>,
): void {
  const { target, value, isDefault } = edge;

  if (!entity.has(relationship, target)) {
    entity.add(relationship, target);
  }

  if (isDefault) {
    entity.remove(component, target);
  } else {
    entity.set(component, target, value);
  }
}
