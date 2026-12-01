import type { VerifiedTenantContext } from "../../contracts/context";
import { securityBootstrapPlan } from "../../contracts/security-bootstrap";
import type { SecurityBootstrapPlan } from "../../contracts/security-bootstrap";
import { securityContainersRepairPlan } from "../../contracts/security-maintenance";
import type { SecurityContainersRepairPlan } from "../../contracts/security-maintenance";
import { AccessError } from "../../index";
import type { ReadSession, Session, SessionEntity, Tag } from "../../index";
import {
  securityContainerPaths,
  securityRootPath,
  securitySubjectPath,
  securitySuperuserRolePath,
  superuserRoleLabel,
} from "../data";
import type { SecurityDefinitions } from "../data";
import { bootstrapAction, repairAction } from "../permissions";
import { runSecurityCommand } from "../shared/command";
import {
  hasSuperuser,
  isSuperuser,
  lockSecurity,
  requireSuperuser,
  superusersOf,
} from "../shared/superuser";
import type { SecurityContext } from "../shared/types";
import { stageSubject } from "./subject-staging";

/**
 * The entity at a path, made by this command when it is missing, tagged as the seed needs it. An existing entity is
 * reused only when it already carries every tag (a half-built or foreign one is refused by the guard, which grants
 * tags only on entities this command created).
 */
async function ensureTagged(
  session: Session,
  path: string,
  tags: readonly Tag[],
): Promise<SessionEntity> {
  const entity = await session.create({ path });

  for (const tag of tags) {
    if (!entity.has(tag)) {
      entity.add(tag);
    }
  }

  return entity;
}

/**
 * Make the four path segments above every security entity exist, live and tagged `Container` (D-66). Idempotent: a
 * missing one is created (with its parents), an untagged one (a tenant seeded before the tag existed, or one whose
 * segment something else made first) is tagged, an archived one is restored, and a segment that is already right is not
 * written. Everything is created before anything is tagged, because a tagged container takes children only from
 * security's own commands and this function may be called from any command of the security slice. It never touches
 * what is below a container: an entity squatting on the path of a Subject, a Role or a Permission is not adopted.
 *
 * It is the one place that gives a tenant its containers: the seed command calls it, and so must anything that
 * brings an existing tenant under managed access (the legacy tenant tool, U10), as a Superuser or with the seed
 * capability; the guard grants the tag and the restore to nobody else.
 * @param session - The command's session.
 * @param definitions - The security definitions.
 * @returns The containers, in `securityContainerPaths` order.
 */
export async function ensureSecurityContainers(
  session: Session,
  definitions: SecurityDefinitions,
): Promise<readonly SessionEntity[]> {
  const containers: SessionEntity[] = [];

  for (const path of securityContainerPaths) {
    containers.push(await session.create({ path }));
  }

  let restored = false;

  for (const container of containers) {
    if (!container.has(definitions.container)) {
      container.add(definitions.container);
    }

    if (container.isArchived) {
      container.restore();
      restored = true;
    }
  }

  if (restored) {
    await session.invalidateVisibility();
  }

  return containers;
}

/**
 * The container paths that are not as `ensureSecurityContainers` would leave them: missing, archived or untagged, in
 * `securityContainerPaths` order. Read-only; the dry run of the legacy tenant tool prints it.
 * @param read - A read session over the tenant.
 * @param definitions - The security definitions.
 * @returns The paths that a repair would write; empty for a tenant whose containers are right.
 */
export async function containersNeedingRepair(
  read: ReadSession,
  definitions: SecurityDefinitions,
): Promise<readonly string[]> {
  const wrong: string[] = [];

  for (const path of securityContainerPaths) {
    const container = await read.lookup(path);

    if (
      !container ||
      container.isArchived ||
      !container.has(definitions.container)
    ) {
      wrong.push(path);
    }
  }

  return wrong;
}

/**
 * Stage the whole seed under the lock on `Security::Root`: lock the Root first, check that no Superuser
 * exists, repair/ensure the containers under the lock, re-check that restoring a container did not revive an
 * intact Superuser, then stage the system role `Superuser` and the actor's Subject (with residue refusal in
 * `stageSubject`). Two commands racing for the same tenant serialize on the Root lock and end with one Superuser.
 */
async function stageSeed(
  session: Session,
  definitions: SecurityDefinitions,
  actor: string,
  plan: SecurityBootstrapPlan,
): Promise<string> {
  const root = await ensureTagged(session, securityRootPath, [
    definitions.root,
  ]);

  // The anchor of every security invariant (I4): everything below happens one command at a time per tenant.
  if (!(await session.lockEntities([root]))) {
    throw new AccessError("not_found");
  }

  if (await hasSuperuser(session, definitions)) {
    throw new AccessError("forbidden");
  }

  await ensureSecurityContainers(session, definitions);

  if (await hasSuperuser(session, definitions)) {
    throw new AccessError("forbidden");
  }

  const role = await ensureTagged(session, securitySuperuserRolePath, [
    definitions.role,
    definitions.system,
  ]);

  if (role.get(definitions.label) === undefined) {
    role.set(definitions.label, superuserRoleLabel);
  }

  if (role.get(definitions.version) === undefined) {
    role.set(definitions.version, 0);
  }

  const { subject, version } = await stageSubject(session, definitions, actor);

  subject.set(definitions.state, "active");
  subject.set(definitions.label, plan.name);
  subject.set(definitions.version, version);
  subject.add(definitions.receives, role);
  await session.invalidateVisibility();
  return subject.id;
}

/**
 * The one-shot seed command (spec 5.4 step 4, D-2): make the caller the tenant's first Superuser. It runs only for an
 * actor whose membership holds `security.bootstrap`, which the admin-credential seed writes and later replaces, and
 * only while the tenant has no Superuser. `checkInput` refuses a tenant that has one, `execute` refuses it again under
 * the `Security::Root` lock, and `checkResult` requires that exactly one remains and that it is the caller's own
 * Subject, so a lost race or a malformed tree rolls the whole command back.
 * @param ctx - The slice context `setup` received.
 * @param context - The context the seed's in-process verifier issued.
 * @param input - The display name of the Subject.
 * @param key - The idempotency key.
 * @returns The id of the new Superuser's Subject.
 */
async function tryGenerateSeed(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityBootstrapPlan,
  key: string,
) {
  const { definitions } = ctx;
  const plan = securityBootstrapPlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: bootstrapAction,
      command: bootstrapAction,
      key,
      input: plan,
      checkInput: async (read) => !(await hasSuperuser(read, definitions)),
      async checkResult(read, id) {
        const holders = await superusersOf(read, definitions, 2);
        const own = await read.lookup(securitySubjectPath(context.actorId));
        return holders.length === 1 && holders[0] === id && own?.id === id;
      },
    },
    (session) => stageSeed(session, definitions, context.actorId, plan),
  );
}

/**
 * Give an already seeded tenant its protected containers (D-67): the command the seed cannot be, because the seed is a
 * no-op for a tenant that has a Superuser. Superuser only, whoever else holds the action: `checkInput` judges the caller
 * from the committed state and `execute` judges it again under the `Security::Root` lock. It then calls
 * `ensureSecurityContainers`, which creates what is missing, tags what is untagged, restores what is archived and writes
 * nothing for a container that is right, so a second run is a no-op. A caller that is a Superuser can only ever find
 * `Security::Permission` archived: `Security`, `Security::Subject` and `Security::Role` are what makes it one, so with any
 * of them archived nobody is a Superuser, the command is refused, and the way back is the seed's `--recover`, never a
 * restore that would bring the old Superusers back (D-66 residual 4).
 * @param ctx - The slice context `setup` received.
 * @param context - The caller's verified context.
 * @param input - Empty.
 * @param key - The idempotency key.
 * @returns The id of the `Security` container.
 */
async function tryRepairContainers(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  input: SecurityContainersRepairPlan,
  key: string,
) {
  const { definitions } = ctx;
  const plan = securityContainersRepairPlan.parse(input);
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: repairAction,
      command: repairAction,
      key,
      input: plan,
      checkInput: (read) => isSuperuser(read, definitions, context.actorId),
      checkResult: (read) => isSuperuser(read, definitions, context.actorId),
    },
    async (session) => {
      // The lock first and the authority read again under it, so a Superuser removed while this command waited cannot finish it.
      await lockSecurity(session, definitions, [], true);
      await requireSuperuser(session, definitions, context.actorId);
      const containers = await ensureSecurityContainers(session, definitions);
      return containers[0]?.id ?? "";
    },
  );
}

/**
 * The seed command of the security administration, and the container repair. The seed has no route: its only caller is
 * the seed script, which builds its own engine over the runtime role with an in-process verifier. The repair is the route
 * `POST /api/security/maintenance/containers` and the first step of the legacy tenant tool.
 * @param ctx - The slice context `setup` received.
 * @returns The bootstrap and maintenance commands.
 */
export function buildBootstrapCommands(ctx: SecurityContext) {
  return {
    tryGenerateSeed: (
      context: VerifiedTenantContext,
      input: SecurityBootstrapPlan,
      key: string,
    ) => tryGenerateSeed(ctx, context, input, key),
    tryRepair: (
      context: VerifiedTenantContext,
      input: SecurityContainersRepairPlan,
      key: string,
    ) => tryRepairContainers(ctx, context, input, key),
  };
}
