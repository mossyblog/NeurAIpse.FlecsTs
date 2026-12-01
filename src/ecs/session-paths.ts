import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import { AccessError, ValidationError } from "./errors";
import { endpointToId } from "./session-entity";
import type { SessionEndpoint } from "./session-entity";
import type { SessionHydration } from "./session-hydration";
import type { TxStateStore } from "./state-store";
import { commitNamed } from "./mutation-core";
import { parsePath } from "./transaction";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";
import { childOfName } from "./definition";

/** How a path is written: the separator between names and the prefix that marks it absolute. */
export type SessionPathFormat = Readonly<{
  separator?: string;
  prefix?: string;
}>;

/** What a path is resolved against; without a parent a path starts at the root. */
export type SessionPathOptions = SessionPathFormat &
  Readonly<{ parent?: SessionEndpoint }>;

export type SessionLookupOptions = SessionPathOptions &
  Readonly<{
    /** When the path is not found under the parent, retry under each ancestor of the parent. */
    recursive?: boolean;
  }>;

/**
 * Named entities of a `Session` (ecs-core.md D5): find or create the entity a path names, and
 * look one up. A path is `::`-separated names (`\` escapes), absolute when it starts with the
 * prefix. Creation is an immediate, race-safe write: storage finds or inserts each segment, an
 * existing segment is reused and not guarded again, and a name that lost a race is an
 * `EntityPathConflictError`, never a raw unique violation.
 */
export class SessionPaths {
  readonly #tx: Transaction;
  readonly #store: TxStateStore;
  readonly #hydration: SessionHydration;

  constructor(
    tx: Transaction,
    store: TxStateStore,
    hydration: SessionHydration,
  ) {
    this.#tx = tx;
    this.#store = store;
    this.#hydration = hydration;
  }

  async #requireParent(parent: EntityId | undefined): Promise<void> {
    if (parent && !(await this.#tx.txEntityExists(parent))) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /**
   * Find or create the entity a path names, creating each missing segment under its parent.
   * @returns The entity the whole path names.
   */
  async create(path: string, options: SessionPathOptions): Promise<EntityId> {
    const parent =
      options.parent === undefined ? undefined : endpointToId(options.parent);
    return this.#tx.run(async () => {
      await this.#requireParent(parent);
      const { absolute, parts } = parsePath(path, options);
      let scope = absolute ? undefined : parent;

      for (const part of parts) {
        scope = await commitNamed(this.#tx, part, scope);
      }

      return entityIdSchema.parse(scope);
    });
  }

  async #requireReadableParent(parent: EntityId | undefined): Promise<void> {
    if (
      parent &&
      (!(await this.#hydration.mayRead(parent)) ||
        !(await this.#tx.txEntityExists(parent)))
    ) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /**
   * Resolve a path to an entity.
   * @returns The entity, or `undefined` when no segment chain matches or the row filter hides
   * the entity or any ancestor on the way.
   */
  async lookup(
    path: string,
    options: SessionLookupOptions,
  ): Promise<EntityId | undefined> {
    const parent =
      options.parent === undefined ? undefined : endpointToId(options.parent);
    return this.#tx.run(async () => {
      await this.#requireReadableParent(parent);

      if (path === "") {
        return parent;
      }

      const { absolute, parts } = parsePath(path, options);
      let scope = absolute ? undefined : parent;
      const visited = new Set<EntityId>();

      for (;;) {
        const found = await this.#walk(scope, parts);

        if (found !== undefined) {
          return found;
        }

        if (!options.recursive || !scope) {
          return undefined;
        }

        if (visited.has(scope)) {
          throw new ValidationError("cyclic entity path");
        }

        visited.add(scope);
        [scope] = await this.#tx.txTargets(scope, childOfName);

        if (scope && !(await this.#hydration.mayRead(scope))) {
          return undefined;
        }
      }
    });
  }

  /** One attempt: the names in order under `scope`, every entity on the way readable. */
  async #walk(
    scope: EntityId | undefined,
    parts: readonly string[],
  ): Promise<EntityId | undefined> {
    const reads = internalReadsOf(this.#tx);
    let match = scope;

    for (const part of parts) {
      match = await reads.findNamedEntity(part, match);

      if (!match) {
        return undefined;
      }

      const id = entityIdSchema.parse(match);

      if (!(await this.#hydration.readable([id])).length) {
        return undefined;
      }

      this.#store.markExists(id);
    }

    return match === undefined ? undefined : entityIdSchema.parse(match);
  }
}
