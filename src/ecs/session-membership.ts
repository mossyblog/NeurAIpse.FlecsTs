import { InvariantError } from "./errors";
import type { MembershipAdmin } from "./storage";
import type { Transaction } from "./transaction";
import { internalStorageOf } from "./transaction-internals";

/**
 * Membership provisioning over one command's transaction (spec §5.5). Each call applies what the
 * Session staged first, so the storage-side Superuser check sees the command's own earlier writes
 * (a demotion made earlier in the same command counts), then runs inside the attempt so a failure
 * poisons it like any other write: a refused call fails the command.
 * @param tx - The command's transaction.
 * @param flush - Applies the Session's staged writes.
 * @returns The capability, resolved against storage on every call so an expired scope is refused.
 */
export function membershipAdminFor(
  tx: Transaction,
  flush: () => Promise<void>,
): MembershipAdmin {
  const call = async <T>(work: (admin: MembershipAdmin) => Promise<T>) => {
    await flush();
    return tx.run(async () => {
      const admin = internalStorageOf(tx).capabilities.membershipAdmin;

      if (!admin) {
        throw new InvariantError("membership administration unavailable");
      }

      return work(admin);
    });
  };

  return Object.freeze({
    add: (actor: string) => call((admin) => admin.add(actor)),
    remove: (actor: string) => call((admin) => admin.remove(actor)),
    superuserActors: () => call((admin) => admin.superuserActors()),
  });
}
