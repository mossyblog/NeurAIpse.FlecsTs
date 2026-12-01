import type { VerifiedTenantContext } from "../src/contracts/context";
import { recordSecurityFacts } from "../src/security/commands/facts";
import type { SecurityDefinitions, SecurityFacts } from "../src/security/data";
import type { CommandTransaction } from "../src/ecs/transaction";
import { createSession } from "../src/ecs/session";

/** Seed fixtures write with a transaction; the module records facts through a `Session` over that same transaction. */
export async function recordFacts(
  tx: CommandTransaction,
  definitions: SecurityDefinitions,
  actor: VerifiedTenantContext["actorId"],
  facts: SecurityFacts,
): Promise<void> {
  await recordSecurityFacts(createSession(tx), definitions, actor, facts);
}
