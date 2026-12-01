import type { ReadTransaction } from "./read-transaction";
import type { VerifiedTenantContext } from "../contracts/context";
import type { Query } from "./query";
import type { Transaction } from "./transaction";
import { unwrapCapability } from "./transaction-capability";
import type { createPolicyEcs } from "./runtime";
import { InvariantError } from "./errors";

export type AuthorizedRow = Readonly<{ id: string }>;
type ReadExecutor = <T>(
  context: VerifiedTenantContext,
  work: (tx: ReadTransaction) => Promise<T>,
) => Promise<T>;
const registration = Symbol("authorized read registration");

async function readIds(
  context: VerifiedTenantContext,
  query: Query,
  permission: string,
  execute: ReadExecutor,
): Promise<AuthorizedRow[]> {
  return execute(context, async (tx) => {
    const rows: AuthorizedRow[] = [];
    // Wildcard bindings can yield one entity several times; check and return it once.
    const decided = new Map<string, Promise<boolean>>();

    const allowed = (id: string) => {
      let verdict = decided.get(id);

      if (!verdict) {
        verdict = tx.hasResourceAccess(id, permission);
        decided.set(id, verdict);
      }

      return verdict;
    };

    const seen = new Set<string>();
    // Filtering inside the query keeps rows the actor cannot see from being
    // parsed, so their bad data cannot fail the read or reveal their existence.
    const sqlFiltered = unwrapCapability(tx)?.restrictGrantPermission(
      permission,
      allowed,
    );
    await query.each(tx as unknown as Transaction, async ({ entity }) => {
      if (!seen.has(entity.id) && (sqlFiltered || (await allowed(entity.id)))) {
        seen.add(entity.id);
        rows.push({ id: entity.id });
      }
    });
    return rows;
  });
}

/** An opaque query whose policy and runtime were bound at registration. */
export class AuthorizedReadQuery {
  readonly #query: Query;
  readonly #permission: string;
  readonly #execute: ReadExecutor;
  constructor(
    token: symbol,
    query: Query,
    permission: string,
    execute: ReadExecutor,
  ) {
    if (token !== registration) {
      throw new InvariantError("unregistered authorized query");
    }

    this.#query = query;
    this.#permission = permission;
    this.#execute = execute;
    Object.freeze(this);
  }
  static readRegistered(
    query: AuthorizedReadQuery,
    context: VerifiedTenantContext,
  ): Promise<AuthorizedRow[]> {
    if (!(#query in query)) {
      throw new InvariantError("unregistered authorized query");
    }

    return readIds(context, query.#query, query.#permission, query.#execute);
  }
}

/** Internal composition hook; policy and runtime are closed over immutably. */
export function createAuthorizedReadQuery(
  query: Query,
  permission: string,
  execute: ReadExecutor,
): AuthorizedReadQuery {
  return new AuthorizedReadQuery(registration, query, permission, execute);
}

/**
 * Read a registered query, or explicitly supply a policy ECS and options.
 *
 * The read is unbounded by design: it takes no limit or cursor and returns
 * every row the actor may see. Pagination belongs to the calling feature, which
 * must bound the result (ecs.md "Feature reads": the feature selects fields and
 * relationships and bounds list pagination).
 */
export function authorizeRead(
  context: VerifiedTenantContext,
  query: AuthorizedReadQuery,
): Promise<AuthorizedRow[]>;
export function authorizeRead(
  ecs: ReturnType<typeof createPolicyEcs>,
  context: VerifiedTenantContext,
  options: { permission: string; feature: string; query: Query },
): Promise<AuthorizedRow[]>;

export function authorizeRead(
  first: VerifiedTenantContext | ReturnType<typeof createPolicyEcs>,
  second: AuthorizedReadQuery | VerifiedTenantContext,
  options?: { permission: string; feature: string; query: Query },
): Promise<AuthorizedRow[]> {
  // Misuse rejects instead of throwing, so callers handle every failure alike.
  try {
    if (options === undefined) {
      if (!(second instanceof AuthorizedReadQuery)) {
        throw new InvariantError("unregistered authorized query");
      }

      return AuthorizedReadQuery.readRegistered(
        second,
        first as VerifiedTenantContext,
      );
    }

    if (!options.permission?.trim() || !options.feature?.trim()) {
      throw new InvariantError("read policy is required");
    }

    const ecs = first as ReturnType<typeof createPolicyEcs>;
    const context = second as VerifiedTenantContext;
    ecs.assertQuery(options.query);
    return readIds(context, options.query, options.permission, (ctx, work) =>
      ecs.read(ctx, options.permission, options.feature, work),
    );
  } catch (error) {
    return Promise.reject(
      error instanceof Error ? error : new InvariantError(String(error)),
    );
  }
}
