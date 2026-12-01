import type { EntityId } from "../contracts/context";
import { AccessError } from "./errors";
import type { FlushJournal, QueuedEvent } from "./flush-journal";
import { attributedSlice, runAsSlice } from "./guard-ownership";
import { OnAdd, OnRemove } from "./observer";
import type { EcsEvent } from "./observer";
import type { Mutation } from "./mutation";
import type { QueryId } from "./query";
import { absent } from "./shared";
import type { ObservedEvent } from "./session-observer";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalReadsOf, internalStateOf } from "./transaction-internals";

/** The error for an entity that does not exist, or no longer does. */
export const notFound = (): AccessError =>
  new AccessError("not_found", "entity not found");

/** Observers of a Session's changes, as the core needs them. */
export type CoreObservers = Readonly<{
  interested(event: EcsEvent, id?: QueryId): boolean;
  /**
   * Deliver one event to the Session's observers. Whatever they stage is processed before this
   * returns, so the writes land immediately after the op that raised the event (D3b).
   */
  deliver(event: ObservedEvent): Promise<void>;
  /** A destruct removed these entities: the Session drops their handles and pair facts now. */
  removed(ids: ReadonlySet<EntityId>): void;
}>;

export type CoreOptions = Readonly<{
  /** Session observers whose events the flush delivers. */
  observers?: CoreObservers;
  /**
   * Fold an added edge into an edge list the store already knows (the `Session`, which answers
   * `targets()` from memory and keeps its created-this-flush facts) instead of dropping the list
   * so the next read re-fetches storage's order (the write-through `Transaction`).
   */
  foldEdges?: boolean;
}>;

/*
 * The keys of the inserts a batch can lose. A history op or event that only makes sense if
 * storage really inserted (or transitioned) a row carries one, and `settle` drops it when the
 * batch asked for that row and the `StorageFlushResult` did not report it.
 */
export const tagGate = (entity: EntityId, name: string): string =>
  `tag\0${entity}\0${name}`;
export const initGate = (entity: EntityId, name: string): string =>
  `init\0${entity}\0${name}`;
export const edgeGate = (
  source: EntityId,
  relationship: string,
  target: EntityId,
): string => `edge\0${source}\0${relationship}\0${target}`;
export const archiveGate = (entity: EntityId, archive: boolean): string =>
  `${archive ? "archive" : "restore"}\0${entity}`;

/**
 * What the pieces of one core share for the length of a flush: the attempt's transaction and
 * state store, the journal history and events are queued on, and the observer plumbing. The
 * tag/component/pair writes, the entity writes, the destruct cascade and the effects are
 * separate classes over one context.
 */
export class CoreContext {
  readonly tx: Transaction;
  readonly store: TxStateStore;
  readonly journal: FlushJournal;
  /**
   * The inserts the batch being written asked storage for, by gate, each with what to do when
   * storage did not make it (the store forgets a default it applied).
   */
  readonly asked = new Map<string, (() => void) | undefined>();
  /** Every entity a destruct removed through this core. */
  readonly destructed = new Set<EntityId>();
  /**
   * A `clear` is applying its removals: they were guarded together first and announce one bulk
   * OnRemove, so the per-op guard and per-op OnRemove are skipped.
   */
  bulk = false;
  /** Write what the core has processed, record its history and deliver its events (a flush point). */
  flushPoint: () => Promise<void> = () => Promise.resolve();
  /** Write what the core has processed so a storage read sees it; no history, no delivery. */
  writePending: () => Promise<void> = () => Promise.resolve();
  readonly #observers: CoreObservers | undefined;
  /** See `CoreOptions.foldEdges`. */
  readonly foldsEdges: boolean;
  #reading = 0;

  constructor(
    tx: Transaction,
    journal: FlushJournal,
    options: CoreOptions = {},
  ) {
    this.tx = tx;
    this.store = internalStateOf(tx);
    this.journal = journal;
    this.#observers = options.observers;
    this.foldsEdges = options.foldEdges === true;
  }

  /**
   * Whether the core is reading storage for its own bookkeeping. A flush's prefix hook skips
   * such reads: they only ask about keys the pending batch has not touched.
   */
  get reading(): boolean {
    return this.#reading > 0;
  }

  /** Run a storage read the core makes for its own bookkeeping. */
  async read<T>(read: () => Promise<T>): Promise<T> {
    this.#reading += 1;

    try {
      return await read();
    } finally {
      this.#reading -= 1;
    }
  }

  /** A component value as the applied view holds it, reading storage on a miss; `undefined` when absent. */
  async componentValue(entity: EntityId, name: string): Promise<unknown> {
    const known = this.store.knownComponent(entity, name);

    if (known !== undefined) {
      return known === absent ? undefined : known;
    }

    const value = await this.read(() =>
      internalReadsOf(this.tx).getComponent(entity, name),
    );
    this.store.setComponent(entity, name, value);
    return value;
  }

  /** A pair-component value as the applied view holds it, reading storage on a miss; `undefined` when absent. */
  async pairValue(
    source: EntityId,
    component: string,
    target: EntityId,
  ): Promise<unknown> {
    const known = this.store.knownPair(source, component, target);

    if (known !== undefined) {
      return known === absent ? undefined : known;
    }

    const value = await this.read(() =>
      internalReadsOf(this.tx).getPair(source, component, target),
    );
    this.store.setPair(source, component, target, value);
    return value;
  }

  /** Run the guards for a mutation (skipped while a `clear` applies removals it already guarded). */
  async guard(mutation: Mutation): Promise<void> {
    if (!this.bulk) {
      await this.tx.guard(mutation);
    }
  }

  /** Throw `not_found` when an earlier destruct of this attempt removed the entity. */
  assertLive(entity: EntityId): void {
    if (this.store.isDestructed(entity)) {
      throw notFound();
    }
  }

  /** Queue an event for whoever observes it; a `gate` makes it depend on a storage insert. */
  emit(
    event: EcsEvent,
    id: QueryId | undefined,
    entityId: EntityId,
    payload?: unknown,
    gate?: string,
  ): void {
    const legacy = this.tx.observes(event, id);
    const session = this.#observers?.interested(event, id) ?? false;

    if (legacy || session) {
      this.journal.event(
        {
          event,
          id,
          entityId,
          legacy,
          session,
          slice: attributedSlice(),
          ...(payload !== undefined ? { payload } : {}),
        },
        gate,
      );
    }
  }

  /** Whether any observer wants OnAdd for `id`. */
  wantsAdd(id: QueryId): boolean {
    return (
      this.tx.observes(OnAdd, id) ||
      (this.#observers?.interested(OnAdd, id) ?? false)
    );
  }

  /**
   * Deliver one queued event to the transaction observers and then the session observers, each
   * counted against the attempt's one nesting bound (D3b) and attributed to the slice that raised
   * the event (slice-registered observers still override to their own registrar).
   */
  async deliver(event: QueuedEvent): Promise<void> {
    const { tx } = this;

    await runAsSlice(event.slice, async () => {
      if (event.legacy) {
        await tx.notify(
          event.event,
          event.id,
          tx.handle(event.entityId),
          event.payload,
        );
      }

      if (event.session && this.#observers) {
        const observers = this.#observers;
        await tx.delivering(() => observers.deliver(event));
      }
    });
  }

  /**
   * Deliver an OnRemove while the removal is still unapplied (D3b/D6): the prefix is written so
   * storage and the store agree, then every observer sees the pre-removal state. An observer's
   * own writes are processed before the removal is.
   * @param id - The removed id, or `undefined` for the bulk removal of a destruct.
   * @param entity - The entity losing it.
   * @param payload - The pre-removal value of a component or pair.
   * @returns Whether any observer was notified.
   */
  async removing(
    id: QueryId | undefined,
    entity: EntityId,
    payload?: unknown,
  ): Promise<boolean> {
    const legacy = this.tx.observes(OnRemove, id);
    const session = this.#observers?.interested(OnRemove, id) ?? false;

    if (this.bulk || (!legacy && !session)) {
      return false;
    }

    const slice = attributedSlice();
    await this.flushPoint();
    await this.deliver({
      event: OnRemove,
      id,
      entityId: entity,
      legacy,
      session,
      slice,
      ...(payload !== undefined ? { payload: structuredClone(payload) } : {}),
    });
    return true;
  }

  /** Tell the Session which entities a destruct removed. */
  removed(ids: ReadonlySet<EntityId>): void {
    this.#observers?.removed(ids);
  }
}
