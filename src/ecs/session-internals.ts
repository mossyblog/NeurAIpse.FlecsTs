/**
 * The one internal door into a `Session` for package code that must run a query it cannot
 * express through the public `Session` surface: the schedule (systems and pipelines) and the
 * session observer registry. Nothing here is exported from `packages/server/src/index.ts`.
 */
import type { EntityId } from "../contracts/context";
import { InvariantError } from "./errors";
import type { QueryId, QueryRow, QueryTerm } from "./query";
import type { Registry } from "./registry";
import type { ReadSession, Session } from "./session";
import type { MembershipAdmin } from "./storage";

/** Slot every `Session` carries; read it only through `sessionInternalsOf`. */
export const sessionInternals = Symbol("session.internals");

export interface SessionInternals {
  /**
   * Evaluate observer terms against one entity in memory, as the attempt's store holds it now
   * (ecs-core.md D3b): the rows the entity matches, empty when it does not.
   */
  match(
    terms: readonly QueryId[],
    subject: EntityId,
  ): Promise<readonly QueryRow[]>;
  /**
   * Evaluate a query, after applying what the Session staged. With a subject the rows are
   * pinned to that one entity.
   */
  rows(
    registry: Registry,
    terms: readonly QueryTerm[],
    subject?: EntityId,
  ): Promise<readonly QueryRow[]>;
  /**
   * Membership provisioning for the command this writable Session belongs to. Absent on a
   * `ReadSession`. Reached only through `SliceContext.membershipAdmin`, which refuses every slice
   * but the platform's security slice.
   */
  membershipAdmin?(): MembershipAdmin;
  /**
   * Read a named, transaction-scoped host storage extension. Reached only through
   * `SliceContext.extension`, which checks both slice declaration and engine `extensionAccess`.
   */
  extension<T>(name: string): T | undefined;
}

/**
 * Read a Session's internals.
 * @param session - A Session or ReadSession built by `createSession` / `createReadSession`.
 * @returns The internals bound to that Session.
 */
export function sessionInternalsOf(
  session: Session | ReadSession,
): SessionInternals {
  const internals = (
    session as unknown as { [sessionInternals]?: SessionInternals }
  )[sessionInternals];

  if (!internals) {
    throw new InvariantError("invalid session");
  }

  return internals;
}
