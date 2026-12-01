import type { EntityId } from "../contracts/context";

/**
 * Per-attempt row-filter readability verdicts and memoised grant / operation-access answers
 * owned by a single `TxStateStore`.
 */
export class AccessStateFacet {
  /** Row-filter verdicts (`true` = readable) a Session decided while hydrating. */
  readonly #readable = new Map<EntityId, boolean>();
  readonly #grants = new Map<string, boolean>();
  readonly #operationAccess = new Map<string, boolean>();

  /** Clear every readability verdict and memoised access answer. */
  reset(): void {
    this.#readable.clear();
    this.invalidateAccess();
  }

  /** Drop verdicts and memoised access answers after row locks. */
  invalidateReads(): void {
    this.#readable.clear();
    this.invalidateAccess();
  }

  /** Forget memoised grant and operation-access answers after mutations or locks. */
  invalidateAccess(): void {
    this.#grants.clear();
    this.#operationAccess.clear();
  }

  /** Drop verdicts for deleted entities and clear memoised access answers. */
  markDestructed(removed: ReadonlySet<EntityId>): void {
    for (const id of removed) {
      this.#readable.delete(id);
    }

    this.invalidateAccess();
  }

  /** A memoised resource-access answer. */
  knownGrant(id: EntityId, permission: string): boolean | undefined {
    return this.#grants.get(`${id}\0${permission}`);
  }

  /** Memoise a resource-access answer until the next lock or delete. */
  setGrant(id: EntityId, permission: string, allowed: boolean): void {
    this.#grants.set(`${id}\0${permission}`, allowed);
  }

  /** A memoised operation-access answer. */
  knownOperationAccess(
    permission: string,
    feature: string,
  ): boolean | undefined {
    return this.#operationAccess.get(`${permission}\0${feature}`);
  }

  /** Memoise an operation-access answer until the next lock. */
  setOperationAccess(
    permission: string,
    feature: string,
    allowed: boolean,
  ): void {
    this.#operationAccess.set(`${permission}\0${feature}`, allowed);
  }

  /**
   * The row-filter verdict recorded for an entity: `true` readable, `false` hidden, `undefined`
   * when nobody has decided yet.
   */
  knownReadable(id: EntityId): boolean | undefined {
    return this.#readable.get(id);
  }

  /** Record the row-filter verdict for an entity (both outcomes). */
  setReadable(id: EntityId, readable: boolean): void {
    this.#readable.set(id, readable);
  }

  /** Forget every verdict; a new row filter makes them stale. */
  forgetReadability(): void {
    this.#readable.clear();
  }
}
