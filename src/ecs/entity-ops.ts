import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import { archiveGate, notFound } from "./core-context";
import type { CoreContext } from "./core-context";
import { childOfName } from "./definition";
import { EntityEdgeOps } from "./entity-edge-ops";
import { ValidationError } from "./errors";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import { OnAdd } from "./observer";
import { compareUtf16, validEntityName } from "./shared";
import type { StorageFlushBatch } from "./storage";
import { internalReadsOf, internalStorageOf } from "./transaction-internals";

type Move<T> = { before: T; after: T };
type Creation = {
  id: EntityId;
  name: string | null;
  parentId: EntityId | null;
};

/**
 * Entity-level writes of the mutation core (ecs-core.md D2/D6): create (unnamed and
 * find-or-create by name), rename, archive/restore, and edge ops via `EntityEdgeOps`.
 */
export class EntityOps {
  readonly #ctx: CoreContext;
  readonly #edgeOps: EntityEdgeOps;
  readonly #creations: Creation[] = [];
  readonly #renames = new Map<EntityId, Move<string | null>>();
  readonly #archives = new Map<EntityId, Move<boolean>>();

  constructor(ctx: CoreContext) {
    this.#ctx = ctx;
    this.#edgeOps = new EntityEdgeOps(ctx);
  }

  /** Create an entity under a client-allocated id and queue its create row in staged order. */
  async create(
    mutation: Extract<CoreMutation, { type: "create" }>,
  ): Promise<void> {
    const { tx, store } = this.#ctx;
    const { entity, name, parent } = mutation;

    if (name !== null && !validEntityName(name)) {
      throw new ValidationError("invalid entity name");
    }

    store.markCreated(entity, true);
    store.setName(entity, name);
    store.setEdges(entity, childOfName, parent ? [parent] : []);
    await this.#ctx.guard(guardMutationOf(mutation));

    if (parent) {
      if (!(await this.#ctx.read(() => tx.txEntityExists(parent)))) {
        throw notFound();
      }

      await this.#ctx.guard({
        type: "addEdge",
        entity,
        relationship: tx.definitions.childOf,
        target: parent,
      });
    }

    store.invalidateAccess();
    this.#creations.push({ id: entity, name, parentId: parent });
    this.#recordCreate(entity, name, parent);
  }

  #recordCreate(
    entity: EntityId,
    name: string | null,
    parent: EntityId | null,
  ): void {
    const { tx, journal } = this.#ctx;
    journal.history(entity, { op: "create" });

    if (name !== null) {
      journal.history(entity, { op: "setName", before: null, after: name });
    }

    if (parent) {
      journal.history(entity, {
        op: "addEdge",
        relationship: childOfName,
        target: parent,
      });
      this.#ctx.emit(OnAdd, tx.pair(tx.definitions.childOf, parent), entity);
    }
  }

  /** Find or create the entity a name resolves to under `parent` (D5). */
  async createNamed(
    name: string,
    parent: EntityId | undefined,
  ): Promise<EntityId> {
    const { tx, store } = this.#ctx;
    const { id, created } = await internalStorageOf(tx).createNamedEntity(
      name,
      parent,
    );
    const entity = entityIdSchema.parse(id);
    store.markCreated(entity, created);

    if (created) {
      store.setName(entity, name);
      store.setEdges(entity, childOfName, parent ? [parent] : []);
      store.invalidateAccess();
      await this.#ctx.guard({ type: "create", entity });

      if (parent) {
        await this.#ctx.guard({
          type: "addEdge",
          entity,
          relationship: tx.definitions.childOf,
          target: parent,
        });
      }

      this.#recordCreate(entity, name, parent ?? null);
    }

    return entity;
  }

  async #nameOf(entity: EntityId): Promise<string | null> {
    const { tx, store } = this.#ctx;
    const known = store.knownName(entity);

    if (known !== undefined) {
      return known;
    }

    const name =
      (await this.#ctx.read(() => internalReadsOf(tx).getEntityName(entity))) ??
      null;
    store.setName(entity, name);
    return name;
  }

  /** Rename an entity (`null` clears the name). Renaming to the current name is a no-op. */
  async setName(
    mutation: Extract<CoreMutation, { type: "setName" }>,
  ): Promise<void> {
    const { store, journal } = this.#ctx;
    const { entity, name } = mutation;

    if (name !== null && !validEntityName(name)) {
      throw new ValidationError("invalid entity name");
    }

    const current = await this.#nameOf(entity);

    if (current === name) {
      return;
    }

    await this.#ctx.guard(guardMutationOf(mutation));
    store.setName(entity, name);
    store.invalidateAccess();
    this.#renames.set(entity, {
      before: this.#renames.get(entity)?.before ?? current,
      after: name,
    });
    journal.history(entity, { op: "setName", before: current, after: name });
  }

  async #archivedState(entity: EntityId): Promise<boolean> {
    const { tx, store } = this.#ctx;
    const known = store.knownArchived(entity);

    if (known !== undefined) {
      return known;
    }

    const archived = await this.#ctx.read(() =>
      internalReadsOf(tx).isArchived(entity),
    );
    store.setArchived(entity, archived);
    return archived;
  }

  /** Archive or restore an entity; no-op when already in the target state. */
  async archive(
    mutation: Extract<CoreMutation, { type: "archive" | "restore" }>,
  ): Promise<void> {
    const { store, journal } = this.#ctx;
    const { entity } = mutation;
    const archive = mutation.type === "archive";
    const current = await this.#archivedState(entity);

    if (current === archive) {
      return;
    }

    await this.#ctx.guard(guardMutationOf(mutation));
    store.setArchived(entity, archive);
    store.invalidateAccess();
    this.#archives.set(entity, {
      before: this.#archives.get(entity)?.before ?? current,
      after: archive,
    });
    journal.history(
      entity,
      { op: mutation.type },
      archiveGate(entity, archive),
    );
  }

  /** Add an edge via `EntityEdgeOps`. */
  addEdge(mutation: Extract<CoreMutation, { type: "addEdge" }>): Promise<void> {
    return this.#edgeOps.addEdge(mutation);
  }

  /** Remove an edge via `EntityEdgeOps`. */
  removeEdge(
    mutation: Extract<CoreMutation, { type: "removeEdge" }>,
  ): Promise<void> {
    return this.#edgeOps.removeEdge(mutation);
  }

  /** Return entity and edge fields of the pending `StorageFlushBatch`. */
  batch(): StorageFlushBatch {
    const renames = [...this.#renames]
      .filter(([, move]) => move.before !== move.after)
      .map(([id, move]) => ({ id, name: move.after }))
      .sort((a, b) => compareUtf16(a.id, b.id));
    const archives: EntityId[] = [];
    const restores: EntityId[] = [];

    for (const [id, move] of this.#archives) {
      if (move.after && !move.before) {
        archives.push(id);
      } else if (!move.after && move.before) {
        restores.push(id);
      }
    }

    archives.sort(compareUtf16);
    restores.sort(compareUtf16);

    for (const id of archives) {
      this.#ctx.asked.set(archiveGate(id, true), undefined);
    }

    for (const id of restores) {
      this.#ctx.asked.set(archiveGate(id, false), undefined);
    }

    return {
      ...(this.#creations.length
        ? { createEntities: [...this.#creations] }
        : {}),
      ...(renames.length ? { renames } : {}),
      ...(archives.length ? { archives } : {}),
      ...(restores.length ? { restores } : {}),
      ...this.#edgeOps.batch(),
    };
  }

  /** Reset buffers after storage settles the batch. */
  settle(): void {
    this.#creations.length = 0;
    this.#renames.clear();
    this.#archives.clear();
    this.#edgeOps.settle();
  }
}
