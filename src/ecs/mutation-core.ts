import type { EntityId } from "../contracts/context";
import {
  archiveGate,
  CoreContext,
  edgeGate,
  initGate,
  tagGate,
} from "./core-context";
import type { CoreOptions } from "./core-context";
import type { Component } from "./definition";
import { DestructOps } from "./destruct-ops";
import { EffectOps } from "./effect-ops";
import { EntityOps } from "./entity-ops";
import { FlushJournal } from "./flush-journal";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import { defaultValueOf, MutationBatchBuffer } from "./mutation-batch";
import {
  applyInitializePair,
  applyModified,
  applyRemovePair,
  applySetPair,
} from "./mutation-pairs";
import { OnAdd, OnSet } from "./observer";
import { absent } from "./shared";
import type { TxStateStore } from "./state-store";
import type { StorageFlushBatch, StorageFlushResult } from "./storage";
import type { Transaction } from "./transaction";
import { internalReadsOf, internalStorageOf } from "./transaction-internals";

export type { CoreObservers, CoreOptions } from "./core-context";
export { defaultValueOf } from "./mutation-batch";

/** Nothing was asked of storage, so nothing was written. */
const emptyResult: StorageFlushResult = Object.freeze({
  addedTags: [],
  initializedComponents: [],
  addedEdges: [],
  archived: [],
  restored: [],
});

/** A first-touch value that was deliberately not read. */
const unread = Symbol("unread");

/**
 * The mutation core (ecs-core.md D2/D3b/D6), shared by the `Session` flush and the `Transaction`
 * front-end: coordinates tags, components, pairs, `EntityOps`, `DestructOps`, `EffectOps` and
 * `MutationBatchBuffer` behind one ordered pipeline.
 */
export class MutationCore {
  readonly #ctx: CoreContext;
  readonly #ops: EntityOps;
  readonly #destruct: DestructOps;
  readonly #effects: EffectOps;
  readonly #tx: Transaction;
  readonly #store: TxStateStore;
  readonly #journal = new FlushJournal();
  readonly #batchBuffer = new MutationBatchBuffer();

  constructor(tx: Transaction, options: CoreOptions = {}) {
    this.#ctx = new CoreContext(tx, this.#journal, options);
    this.#ctx.flushPoint = () => this.flush();
    this.#ctx.writePending = () => this.writePending();
    this.#ops = new EntityOps(this.#ctx);
    this.#destruct = new DestructOps(this.#ctx, (mutation) =>
      this.apply(mutation),
    );
    this.#effects = new EffectOps(this.#ctx);
    this.#tx = tx;
    this.#store = this.#ctx.store;
  }

  /** Whether the core is reading storage for its own bookkeeping. */
  get reading(): boolean {
    return this.#ctx.reading;
  }

  /** Every entity a destruct removed through this core. */
  get destructed(): ReadonlySet<EntityId> {
    return this.#ctx.destructed;
  }

  /** Whether an op raised an event that waits for its flush point. */
  get hasEvents(): boolean {
    return this.#journal.hasEvents;
  }

  /** Process one write in arrival order. */
  async apply(mutation: CoreMutation): Promise<void> {
    if (
      "entity" in mutation &&
      mutation.type !== "create" &&
      mutation.type !== "destruct"
    ) {
      this.#ctx.assertLive(mutation.entity);
    }

    switch (mutation.type) {
      case "create":
        return this.#ops.create(mutation);
      case "setName":
        return this.#ops.setName(mutation);
      case "archive":
      case "restore":
        return this.#ops.archive(mutation);
      case "addEdge":
        return this.#ops.addEdge(mutation);
      case "removeEdge":
        return this.#ops.removeEdge(mutation);
      case "addTag":
      case "removeTag":
        return this.#tag(mutation);
      case "setComponent":
        return this.#setComponent(mutation);
      case "initializeComponent":
        return this.#initialize(mutation);
      case "removeComponent":
        return this.#removeComponent(mutation);
      case "setPair":
        return applySetPair(
          this.#tx,
          this.#ctx,
          this.#store,
          this.#journal,
          this.#batchBuffer,
          mutation,
        );
      case "initializePair":
        return applyInitializePair(
          this.#tx,
          this.#ctx,
          this.#store,
          this.#journal,
          mutation,
        );
      case "removePair":
        return applyRemovePair(
          this.#tx,
          this.#ctx,
          this.#store,
          this.#journal,
          this.#batchBuffer,
          mutation,
        );
      case "modified":
        return applyModified(this.#tx, this.#ctx, mutation);
      case "destruct":
        return this.#destruct.destruct(mutation);
      case "publishView":
        return this.#effects.publishView(mutation);
      case "enqueue":
        return this.#effects.enqueue(mutation);
      case "invalidateVisibility":
        return this.#effects.invalidateVisibility();
      case "emit":
        return this.#effects.emit(mutation);
    }
  }

  /** Remove an entity's own name, tags, components, pairs and edges, keeping its identity. */
  clear(entity: EntityId): Promise<void> {
    return this.#destruct.clear(entity);
  }

  /** Find or create the entity a name resolves to under `parent` (D5). */
  createNamed(name: string, parent: EntityId | undefined): Promise<EntityId> {
    return this.#ops.createNamed(name, parent);
  }

  /** Write pending batch changes so a subsequent storage read sees them. */
  async writePending(): Promise<void> {
    if (this.#ctx.reading) {
      return;
    }

    const batch = this.#batch();

    if (Object.keys(batch).length) {
      this.#settle(await internalStorageOf(this.#tx).flushBatch(batch));
    }
  }

  /** Flush point (D3b): write pending batch, settle gates, record history and deliver events. */
  async flush(): Promise<void> {
    const batch = this.#batch();
    this.#settle(
      Object.keys(batch).length
        ? await internalStorageOf(this.#tx).flushBatch(batch)
        : emptyResult,
    );
    this.#journal.recordHistory(this.#tx);
    const events = this.#journal.takeEvents();

    for (const event of events) {
      await this.#ctx.deliver(event);
    }
  }

  async #tagPresent(entity: EntityId, name: string): Promise<boolean> {
    const known = this.#store.knownTag(entity, name);

    if (known !== undefined) {
      return known;
    }

    const present = await this.#ctx.read(() =>
      internalReadsOf(this.#tx).hasTag(entity, name),
    );
    this.#store.setTag(entity, name, present);
    return present;
  }

  async #tag(
    mutation: Extract<CoreMutation, { type: "addTag" | "removeTag" }>,
  ): Promise<void> {
    const { entity, tag } = mutation;
    const add = mutation.type === "addTag";
    this.#tx.assertDefinition(tag, "tag");
    const current = await this.#tagPresent(entity, tag.name);

    if (current === add) {
      return;
    }

    await this.#ctx.guard(guardMutationOf(mutation));

    if (!add) {
      const notified = await this.#ctx.removing(tag, entity);

      if (notified) {
        this.#ctx.assertLive(entity);

        if (!(await this.#tagPresent(entity, tag.name))) {
          return;
        }
      }
    }

    this.#store.setTag(entity, tag.name, add);
    this.#store.invalidateAccess();
    this.#batchBuffer.recordTag(entity, tag.name, current, add);
    const gate = add ? tagGate(entity, tag.name) : undefined;
    this.#journal.history(
      entity,
      add
        ? { op: "addTag", name: tag.name }
        : { op: "removeTag", name: tag.name },
      gate,
    );

    if (add) {
      this.#ctx.emit(OnAdd, tag, entity, undefined, gate);
    }
  }

  async #beforeSet(entity: EntityId, component: Component): Promise<unknown> {
    const known = this.#store.knownComponent(entity, component.name);

    if (known !== undefined) {
      return known === absent ? undefined : known;
    }

    return this.#tx.isHistoryEnabled() || this.#ctx.wantsAdd(component)
      ? this.#ctx.componentValue(entity, component.name)
      : unread;
  }

  async #setComponent(
    mutation: Extract<CoreMutation, { type: "setComponent" }>,
  ): Promise<void> {
    const { entity, component } = mutation;
    this.#tx.assertDefinition(component, "component");
    const before = await this.#beforeSet(entity, component);
    await this.#ctx.guard(guardMutationOf(mutation));
    this.#store.setComponent(entity, component.name, mutation.value);
    this.#store.invalidateAccess();
    const value = structuredClone(mutation.value);
    this.#batchBuffer.touchComponent(
      entity,
      component.name,
      before === unread ? undefined : before !== undefined,
    ).last = { kind: "set", value };
    const prior = before === unread ? undefined : before;
    this.#journal.history(entity, {
      op: "setComponent",
      name: component.name,
      ...(prior !== undefined ? { before: structuredClone(prior) } : {}),
      after: structuredClone(value),
    });

    if (!mutation.silent) {
      if (before === undefined) {
        this.#ctx.emit(OnAdd, component, entity, structuredClone(value));
      }

      this.#ctx.emit(OnSet, component, entity, structuredClone(value));
    }
  }

  async #initialize(
    mutation: Extract<CoreMutation, { type: "initializeComponent" }>,
  ): Promise<void> {
    const { entity, component } = mutation;
    this.#tx.assertDefinition(component, "component");

    if (
      (await this.#ctx.componentValue(entity, component.name)) !== undefined
    ) {
      return;
    }

    const value =
      mutation.value === undefined
        ? defaultValueOf(component)
        : structuredClone(mutation.value);
    await this.#ctx.guard(guardMutationOf({ ...mutation, value }));
    this.#store.setComponent(entity, component.name, value);
    this.#store.invalidateAccess();
    const write = this.#batchBuffer.touchComponent(
      entity,
      component.name,
      false,
    );

    if (write.last === undefined) {
      write.initFirst = { value: structuredClone(value) };
    }

    write.last = { kind: "init", value: structuredClone(value) };
    const gate = initGate(entity, component.name);
    this.#journal.history(
      entity,
      {
        op: "setComponent",
        name: component.name,
        after: structuredClone(value),
      },
      gate,
    );
    this.#ctx.emit(OnAdd, component, entity, structuredClone(value), gate);
  }

  async #removeComponent(
    mutation: Extract<CoreMutation, { type: "removeComponent" }>,
  ): Promise<void> {
    const { entity, component } = mutation;
    this.#tx.assertDefinition(component, "component");
    let before = await this.#ctx.componentValue(entity, component.name);

    if (before === undefined) {
      return;
    }

    await this.#ctx.guard(guardMutationOf(mutation));
    const notified = await this.#ctx.removing(component, entity, before);

    if (notified) {
      this.#ctx.assertLive(entity);
      before = await this.#ctx.componentValue(entity, component.name);

      if (before === undefined) {
        return;
      }
    }

    this.#tx.definitions.destructor(component)?.(structuredClone(before));
    this.#store.setComponent(entity, component.name, absent);
    this.#store.invalidateAccess();
    this.#batchBuffer.touchComponent(entity, component.name, true).last = {
      kind: "remove",
    };
    this.#journal.history(entity, {
      op: "removeComponent",
      name: component.name,
      before: structuredClone(before),
    });
  }

  #batch(): StorageFlushBatch {
    this.#ctx.asked.clear();
    return this.#batchBuffer.build(this.#ctx, this.#store, this.#ops.batch());
  }

  #settle(result: StorageFlushResult): void {
    const inserted = new Set<string>([
      ...result.addedTags.map(({ entityId, name }) => tagGate(entityId, name)),
      ...result.initializedComponents.map(({ entityId, name }) =>
        initGate(entityId, name),
      ),
      ...result.addedEdges.map(({ source, relationship, target }) =>
        edgeGate(source, relationship, target),
      ),
      ...result.archived.map((id) => archiveGate(id, true)),
      ...result.restored.map((id) => archiveGate(id, false)),
    ]);
    const lost = new Set<string>();

    for (const [gate, onLost] of this.#ctx.asked) {
      if (!inserted.has(gate)) {
        lost.add(gate);
        onLost?.();
      }
    }

    this.#ctx.asked.clear();
    this.#journal.settle(lost);
    this.#ops.settle();
    this.#batchBuffer.clear();
  }
}

/** Apply one write now through the mutation core. */
export async function commitMutation(
  tx: Transaction,
  mutation: CoreMutation,
): Promise<void> {
  const core = new MutationCore(tx);
  await core.apply(mutation);
  await core.flush();
}

/** Clear an entity now (its own name, tags, components, pairs and edges), through the core. */
export async function commitClear(
  tx: Transaction,
  entity: EntityId,
): Promise<void> {
  const core = new MutationCore(tx);
  await core.clear(entity);
  await core.flush();
}

/** Find or create one named entity now (D5), through the core. */
export async function commitNamed(
  tx: Transaction,
  name: string,
  parent?: EntityId,
): Promise<EntityId> {
  const core = new MutationCore(tx);
  const id = await core.createNamed(name, parent);
  await core.flush();
  return id;
}
