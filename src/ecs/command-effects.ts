import { InvariantError } from "./errors";

/**
 * The requirements guards raise against the command being guarded, kept in one place per
 * attempt (ecs-core.md D2). A guard records one (`requirePublication`,
 * `requireVisibilityInvalidation`), the write that satisfies it clears it, and `assertSatisfied`
 * fails the attempt when it finishes with one still open. Guard readers share their parent's
 * collector, so a requirement raised inside a guard lands on the command it guards.
 */
export class CommandEffectsCollector {
  readonly #unpublished = new Set<string>();
  #invalidation = false;

  /** The protected `view` must be published before the attempt finishes. */
  requirePublication(view: string): void {
    this.#unpublished.add(view);
  }

  /** The attempt must invalidate visibility before it finishes. */
  requireVisibilityInvalidation(): void {
    this.#invalidation = true;
  }

  /** A view was published, which settles its requirement. */
  published(view: string): void {
    this.#unpublished.delete(view);
  }

  /** Whether a guard asked for visibility to be invalidated and nothing has done it yet. */
  get invalidationRequired(): boolean {
    return this.#invalidation;
  }

  /** Visibility was invalidated, which settles the requirement. */
  invalidated(): void {
    this.#invalidation = false;
  }

  /** Forget every requirement; the owning transaction calls this when it closes. */
  clear(): void {
    this.#unpublished.clear();
    this.#invalidation = false;
  }

  /** Fail when a requirement is still open. */
  assertSatisfied(): void {
    if (this.#unpublished.size) {
      throw new InvariantError("protected view update was not published");
    }

    if (this.#invalidation) {
      throw new InvariantError("visibility was not invalidated");
    }
  }
}
