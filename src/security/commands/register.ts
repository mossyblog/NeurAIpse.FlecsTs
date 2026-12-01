import type { VerifiedTenantContext } from "../../contracts/context";
import type { ReadSession, Tag } from "../../index";
import { securityConfigure } from "../permissions";
import { authorityOf } from "../shared/authority";
import { runSecurityCommand } from "../shared/command";
import { findLive } from "../shared/entities";
import type { SecurityContext } from "../shared/types";

/**
 * Register a role or cohort: a new, unnamed entity with its tag, a `Label` and version 0 (D-46, D-57). Anyone the
 * policy lets run `security.configure` and who has an active Subject may; a delegated administrator holds no per-entity
 * grant on what it creates, so only a Superuser can configure the new entity until grants are provisioned (D-49, G14).
 */
export async function tryRegisterSecurityEntity<
  TPlan extends Readonly<{ name: string }>,
>(
  ctx: SecurityContext,
  context: VerifiedTenantContext,
  options: Readonly<{
    command: string;
    tag: Tag;
    plan: TPlan;
    key: string;
  }>,
): Promise<{ id: string }> {
  const { definitions, catalogue } = ctx;
  const may = async (read: ReadSession) =>
    !!(await authorityOf(read, definitions, catalogue, context.actorId));
  return runSecurityCommand(
    ctx,
    context,
    {
      permission: securityConfigure,
      command: options.command,
      key: options.key,
      input: options.plan,
      checkInput: may,
      checkResult: async (read, id) =>
        !!(await findLive(read, id, options.tag)) && (await may(read)),
    },
    async (session) => {
      const entity = session.create();
      // The tag goes first: `Version` is decided by the owners of the entity's tags.
      entity.add(options.tag);
      entity.set(definitions.label, options.plan.name);
      entity.set(definitions.version, 0);
      await session.invalidateVisibility();
      return entity.id;
    },
  );
}
