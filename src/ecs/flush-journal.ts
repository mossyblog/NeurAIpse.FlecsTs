import type { EntityId } from "../contracts/context";
import type { ObservedEvent } from "./session-observer";
import type { EntityHistoryOp } from "./storage";
import type { Transaction } from "./transaction";

/** An observer event a flush queued, with who wants it and the slice that raised it. */
export type QueuedEvent = ObservedEvent &
  Readonly<{
    /** A transaction observer wants it. */
    legacy: boolean;
    /** A session observer wants it. */
    session: boolean;
    /** The slice attributed to the mutation that raised the event (`undefined` outside any slice). */
    slice?: string | undefined;
  }>;

/** What a history op asks of the snapshot the attempt writes with it (a destruct forces one). */
export type HistoryOptions = Readonly<{
  forceSnapshot?: boolean;
  snapshotOverride?: Readonly<Record<string, unknown>>;
}>;

type HistoryEntry = {
  entityId: EntityId;
  op: EntityHistoryOp;
  options: HistoryOptions | undefined;
  gate: string | undefined;
  open: boolean;
};
type EventEntry = {
  event: QueuedEvent;
  gate: string | undefined;
  open: boolean;
};

/**
 * The history ops and observer events a mutation core queued, in the order the ops were
 * processed (ecs-core.md D2). An entry that only makes sense if storage really inserted a row
 * (an added tag, an initialized component) carries a `gate`, the key of that insert: it stays
 * open until the batch holding the insert is written, and `settle` drops it when storage did
 * not report the insert (a lost race), so history and OnAdd come from what storage did, never
 * a guess.
 *
 * Each flush point takes what is queued (`recordHistory`, `takeEvents`) and clears it, so a
 * flush with several points records and delivers every entry exactly once and in order.
 */
export class FlushJournal {
  readonly #history: HistoryEntry[] = [];
  readonly #events: EventEntry[] = [];

  /** Whether an event waits for a flush point. */
  get hasEvents(): boolean {
    return this.#events.length > 0;
  }

  /** Queue a history op; a `gate` makes it depend on a storage insert. */
  history(
    entityId: EntityId,
    op: EntityHistoryOp,
    gate?: string,
    options?: HistoryOptions,
  ): void {
    this.#history.push({
      entityId,
      op,
      options,
      gate,
      open: gate !== undefined,
    });
  }

  /** Queue an observer event; a `gate` makes it depend on a storage insert. */
  event(event: QueuedEvent, gate?: string): void {
    this.#events.push({ event, gate, open: gate !== undefined });
  }

  /**
   * A batch was written: close every open entry. An entry whose gate is in `lost` (the batch
   * asked storage for that insert and storage did not make it) is dropped.
   * @param lost - Gates of the inserts the batch asked for and storage did not report.
   */
  settle(lost: ReadonlySet<string>): void {
    for (const list of [this.#history, this.#events] as const) {
      for (let index = list.length - 1; index >= 0; index -= 1) {
        const entry = list[index];

        if (!entry?.open) {
          continue;
        }

        if (entry.gate !== undefined && lost.has(entry.gate)) {
          list.splice(index, 1);
        } else {
          entry.open = false;
        }
      }
    }
  }

  /**
   * Record the settled history ops on the transaction, in order, and forget them. An op still
   * waiting for its batch stays, with everything queued after it, so order never changes.
   */
  recordHistory(tx: Transaction): void {
    const waiting = this.#history.findIndex(({ open }) => open);
    const settled = this.#history.splice(
      0,
      waiting === -1 ? this.#history.length : waiting,
    );

    for (const { entityId, op, options } of settled) {
      tx.recordHistoryOp(entityId, op, options);
    }
  }

  /** The settled events, in order; the journal forgets them (one still waiting for its batch stays). */
  takeEvents(): QueuedEvent[] {
    const waiting = this.#events.findIndex(({ open }) => open);
    return this.#events
      .splice(0, waiting === -1 ? this.#events.length : waiting)
      .map(({ event }) => event);
  }
}
