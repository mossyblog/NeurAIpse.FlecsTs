import type { EntityId } from "../contracts/context";

/**
 * The one IsA traversal order, shared by every reader (ecs-core.md D7): depth-first pre-order,
 * the bases of an entity in creation order, each entity visited once so a cycle or a diamond
 * cannot loop or repeat a branch. The first match wins. Flecs resolves an inherited component
 * the same way, so a diamond answers from the grand-base behind the first base, never from a
 * nearer second base.
 *
 * `BaseWalk` is only the order. The caller decides what a match is, whether a visited entity
 * may be read at all (an unreadable base ends its branch: it is never descended into), and
 * whether the walk is synchronous (a hydrated Session, an in-memory query) or asynchronous
 * (storage-backed reads).
 */
export class BaseWalk {
  readonly #visited: Set<EntityId>;
  readonly #pending: EntityId[];

  /**
   * Start a walk below `source`, which is never itself yielded.
   * @param source - The entity whose bases are walked.
   * @param bases - The direct IsA bases of `source`, in creation order.
   */
  constructor(source: EntityId, bases: readonly EntityId[]) {
    this.#visited = new Set([source]);
    this.#pending = [...bases];
  }

  /** The next base not visited yet, in Flecs order, or `undefined` when the walk is over. */
  next(): EntityId | undefined {
    for (;;) {
      const id = this.#pending.shift();

      if (id === undefined) {
        return undefined;
      }

      if (!this.#visited.has(id)) {
        this.#visited.add(id);
        return id;
      }
    }
  }

  /**
   * Continue below the base `next` just returned, before its later siblings.
   * Skipping this call is how a base that did not match but may not be read ends its branch.
   * @param bases - The direct IsA bases of the entity just visited, in creation order.
   */
  descend(bases: readonly EntityId[]): void {
    this.#pending.unshift(...bases);
  }
}

/** How a storage-backed read sees the IsA graph. */
export type InheritanceGraph = Readonly<{
  /** The direct IsA bases of an entity, in creation order. */
  bases: (id: EntityId) => Promise<readonly EntityId[]>;
  /** Whether the actor may read the entity; an unreadable base ends its branch. Default: all. */
  readable?: (id: EntityId) => Promise<boolean>;
}>;

/**
 * Find the first value on a base of `source` in Flecs order.
 * @param source - The entity whose bases are searched; it is not consulted itself.
 * @param graph - Base lookup and the optional readability gate.
 * @param valueAt - The value a base holds itself, or `undefined` when it holds none.
 * @returns The first value found, or `undefined`.
 */
export async function findInherited<T>(
  source: EntityId,
  graph: InheritanceGraph,
  valueAt: (id: EntityId) => Promise<T | undefined>,
): Promise<T | undefined> {
  const walk = new BaseWalk(source, await graph.bases(source));

  for (let id = walk.next(); id !== undefined; id = walk.next()) {
    if (graph.readable && !(await graph.readable(id))) {
      continue;
    }

    const value = await valueAt(id);

    if (value !== undefined) {
      return value;
    }

    walk.descend(await graph.bases(id));
  }

  return undefined;
}

/**
 * Whether any base of `source` in Flecs order satisfies a membership test.
 * @param source - The entity whose bases are searched; it is not consulted itself.
 * @param graph - Base lookup and the optional readability gate.
 * @param holds - Whether a base holds the thing asked for itself.
 * @returns `true` as soon as one base does.
 */
export async function hasInherited(
  source: EntityId,
  graph: InheritanceGraph,
  holds: (id: EntityId) => Promise<boolean>,
): Promise<boolean> {
  return (
    (await findInherited(source, graph, async (id) =>
      (await holds(id)) ? true : undefined,
    )) === true
  );
}

/**
 * The one IsA cycle check: whether making `entity` a base-holder of `target` closes a loop,
 * that is whether `target` is `entity` or already inherits from it. It ignores readability on
 * purpose, because a cycle is a property of the stored graph, not of what the actor may see.
 * @param entity - The entity gaining the IsA edge.
 * @param target - The base it is about to inherit from.
 * @param bases - Stored direct IsA bases of an entity.
 * @returns `true` when the edge would create a cycle.
 */
export async function closesIsACycle(
  entity: EntityId,
  target: EntityId,
  bases: (id: EntityId) => Promise<readonly EntityId[]>,
): Promise<boolean> {
  return (
    target === entity ||
    (await hasInherited(target, { bases }, async (id) => id === entity))
  );
}
