import type { EntityId } from "../contracts/context";
import { edgeGate, notFound } from "./core-context";
import type { CoreContext } from "./core-context";
import { childOfName, isAName } from "./definition";
import type { Relationship } from "./definition";
import { ValidationError } from "./errors";
import { closesIsACycle } from "./inheritance";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import { OnAdd } from "./observer";
import { sortEdge } from "./shared";
import type { StorageFlushBatch } from "./storage";
import { internalReadsOf } from "./transaction-internals";

type EdgeWrite = {
  source: EntityId;
  relationship: string;
  target: EntityId;
  before: boolean;
  after: boolean;
};

/** Buffers per-flush edge changes and performs guarded `addEdge` / `removeEdge` mutations. */
export class EntityEdgeOps {
  readonly #ctx: CoreContext;
  readonly #edges = new Map<string, EdgeWrite>();

  constructor(ctx: CoreContext) {
    this.#ctx = ctx;
  }

  /** Clear buffered edge transitions after a batch settles. */
  settle(): void {
    this.#edges.clear();
  }

  /** Emit sorted `addEdges` and `removeEdges` batch fields and register insert gates. */
  batch(): Pick<StorageFlushBatch, "addEdges" | "removeEdges"> {
    const edges = [...this.#edges.values()].filter(
      (write) => write.before !== write.after,
    );
    const edgeOf = (write: EdgeWrite) => ({
      source: write.source,
      relationship: write.relationship,
      target: write.target,
    });
    const addEdges = edges
      .filter((write) => write.after)
      .map(edgeOf)
      .sort(sortEdge);
    const removeEdges = edges
      .filter((write) => !write.after)
      .map(edgeOf)
      .sort(sortEdge);

    for (const { source, relationship, target } of addEdges) {
      this.#ctx.asked.set(edgeGate(source, relationship, target), undefined);
    }

    return {
      ...(addEdges.length ? { addEdges } : {}),
      ...(removeEdges.length ? { removeEdges } : {}),
    };
  }

  /** Add an edge, handling ChildOf replacement and IsA cycle checks. */
  async addEdge(
    mutation: Extract<CoreMutation, { type: "addEdge" }>,
  ): Promise<void> {
    const { tx, store, journal } = this.#ctx;
    const { entity, relationship, target } = mutation;
    tx.assertDefinition(relationship, "relationship");
    const childOf = relationship.name === childOfName;

    if (!(await this.#ctx.read(() => tx.txEntityExists(target)))) {
      throw notFound();
    }

    if (childOf && entity === target) {
      throw new ValidationError("invalid ChildOf parent");
    }

    const previous = childOf ? (await this.#parents(entity))[0] : undefined;

    if (
      childOf
        ? previous === target
        : await this.#hasEdge(entity, relationship.name, target)
    ) {
      return;
    }

    await this.#guardAndValidateAdd(mutation, previous);
    const gate = edgeGate(entity, relationship.name, target);

    if (previous !== undefined) {
      await this.#replaceChildParent(
        entity,
        relationship,
        previous,
        target,
        gate,
      );
    }

    this.#applyAddedEdgeToStore(entity, relationship.name, target, childOf);
    store.invalidateAccess();
    this.#touch(entity, relationship.name, target, false, true);
    journal.history(
      entity,
      { op: "addEdge", relationship: relationship.name, target },
      gate,
    );
    this.#ctx.emit(
      OnAdd,
      tx.pair(relationship, target),
      entity,
      undefined,
      gate,
    );
  }

  /** Remove an edge; removing an absent edge is a no-op. */
  async removeEdge(
    mutation: Extract<CoreMutation, { type: "removeEdge" }>,
  ): Promise<void> {
    const { tx, store, journal } = this.#ctx;
    const { entity, relationship, target } = mutation;
    tx.assertDefinition(relationship, "relationship");
    const childOf = relationship.name === childOfName;
    const present = childOf
      ? (await this.#parents(entity)).includes(target)
      : await this.#hasEdge(entity, relationship.name, target);

    if (!present) {
      return;
    }

    await this.#ctx.guard(guardMutationOf(mutation));
    const notified = await this.#ctx.removing(
      tx.pair(relationship, target),
      entity,
    );

    if (notified) {
      this.#ctx.assertLive(entity);
      const stillPresent = childOf
        ? (await this.#parents(entity)).includes(target)
        : await this.#hasEdge(entity, relationship.name, target);

      if (!stillPresent) {
        return;
      }
    }

    if (childOf) {
      store.setEdges(entity, relationship.name, []);
    } else {
      store.removeEdgeTarget(entity, relationship.name, target);
    }

    store.invalidateAccess();
    this.#touch(entity, relationship.name, target, true, false);
    journal.history(entity, {
      op: "removeEdge",
      relationship: relationship.name,
      target,
    });
  }

  async #guardAndValidateAdd(
    mutation: Extract<CoreMutation, { type: "addEdge" }>,
    previous: EntityId | undefined,
  ): Promise<void> {
    const { tx } = this.#ctx;
    const { entity, relationship, target } = mutation;

    if (previous !== undefined) {
      await this.#ctx.guard({
        type: "removeEdge",
        entity,
        relationship,
        target: previous,
      });
    }

    await this.#ctx.guard(guardMutationOf(mutation));

    if (
      relationship.name === isAName &&
      (await closesIsACycle(entity, target, (candidate) =>
        tx.txTargets(candidate, isAName),
      ))
    ) {
      throw new ValidationError("cyclic IsA relationship");
    }
  }

  async #replaceChildParent(
    entity: EntityId,
    relationship: Relationship,
    previous: EntityId,
    target: EntityId,
    gate: string,
  ): Promise<void> {
    const { tx, journal } = this.#ctx;
    await this.#ctx.removing(tx.pair(relationship, previous), entity);
    this.#ctx.assertLive(entity);
    this.#ctx.assertLive(target);
    this.#touch(entity, relationship.name, previous, true, false);
    journal.history(
      entity,
      { op: "removeEdge", relationship: relationship.name, target: previous },
      gate,
    );
  }

  #applyAddedEdgeToStore(
    entity: EntityId,
    relationship: string,
    target: EntityId,
    childOf: boolean,
  ): void {
    const { store } = this.#ctx;
    const known = store.knownEdges(entity, relationship);

    if (childOf) {
      store.setEdges(entity, relationship, [target]);
    } else if (known && this.#ctx.foldsEdges) {
      store.setEdges(entity, relationship, [...known, target]);
    } else {
      store.addEdgeTarget(entity, relationship, target, false);
    }
  }

  async #parents(entity: EntityId): Promise<readonly EntityId[]> {
    const { tx, store } = this.#ctx;
    return (
      store.knownEdges(entity, childOfName) ??
      (await this.#ctx.read(() => tx.txTargets(entity, childOfName)))
    );
  }

  async #hasEdge(
    entity: EntityId,
    relationship: string,
    target: EntityId,
  ): Promise<boolean> {
    const { tx, store } = this.#ctx;
    const written = this.#edges.get(`${entity}\0${relationship}\0${target}`);

    if (written) {
      return written.after;
    }

    const known = store.knownEdges(entity, relationship);

    if (known) {
      return known.includes(target);
    }

    return this.#ctx.read(() =>
      internalReadsOf(tx).hasEdge(entity, relationship, target),
    );
  }

  #touch(
    source: EntityId,
    relationship: string,
    target: EntityId,
    had: boolean,
    has: boolean,
  ): void {
    const key = `${source}\0${relationship}\0${target}`;
    this.#edges.set(key, {
      source,
      relationship,
      target,
      before: this.#edges.get(key)?.before ?? had,
      after: has,
    });
  }
}
