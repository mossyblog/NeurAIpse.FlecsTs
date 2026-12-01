import { randomUUID } from "node:crypto";
import { watchReplayWindow } from "../contracts/watch";
import type { StreamJournal } from "../ecs/stream";

type JournalEvent = { position: bigint; previous: unknown; value: unknown };
type Cursor = {
  actor: string;
  view: string;
  visibility: string;
  position: string;
  issuedAt: number;
};

/** Mutable stream view and cursor tables held in a tenant's in-memory snapshot. */
export type MemoryJournal = {
  views: Map<string, JournalEvent[]>;
  cursors: Map<string, Cursor>;
};

const cursorLifetime = 24 * 60 * 60 * 1000;

function readJournalHead(
  state: MemoryJournal,
  currentVisibility: number,
  view?: string,
) {
  let position = state.views.get(view ?? "")?.at(-1)?.position ?? 0n;

  if (view === undefined) {
    for (const events of state.views.values()) {
      const latest = events.at(-1)?.position ?? 0n;
      position = latest > position ? latest : position;
    }
  }

  return {
    position: String(position),
    visibility: String(currentVisibility),
  };
}

function publishJournalView(
  state: MemoryJournal,
  view: string,
  value: unknown,
): void {
  const events = state.views.get(view) ?? [];
  const previous = events.at(-1);
  events.push({
    position: (previous?.position ?? 0n) + 1n,
    previous: structuredClone(previous?.value ?? null),
    value: structuredClone(value),
  });

  if (events.length > watchReplayWindow) {
    events.shift();
  }

  state.views.set(view, events);
}

function readJournalEntries(
  state: MemoryJournal,
  actor: string,
  currentVisibility: number,
  view: string,
  cursor?: string,
) {
  const head = readJournalHead(state, currentVisibility, view);
  const issued = cursor ? state.cursors.get(cursor) : undefined;
  const events = state.views.get(view) ?? [];
  const floor = (events[0]?.position ?? 1n) - 1n;
  const resumable =
    issued !== undefined &&
    issued.actor === actor &&
    issued.view === view &&
    issued.visibility === head.visibility &&
    issued.issuedAt > Date.now() - cursorLifetime &&
    BigInt(issued.position) >= floor &&
    BigInt(issued.position) <= BigInt(head.position);
  return {
    head,
    resumable,
    records: resumable
      ? events
          .filter((event) => event.position > BigInt(issued.position))
          .map(({ position, previous, value }) => ({
            position: String(position),
            previous: structuredClone(previous),
            value: structuredClone(value),
          }))
      : [],
  };
}

function issueJournalCursor(
  state: MemoryJournal,
  actor: string,
  view: string,
  point: Readonly<{ visibility: string; position: string }>,
): string {
  const now = Date.now();
  let matching: string | undefined;

  for (const [key, issued] of state.cursors) {
    if (issued.actor !== actor) {
      continue;
    }

    if (issued.issuedAt <= now - cursorLifetime) {
      state.cursors.delete(key);
    } else if (
      issued.view === view &&
      issued.position === point.position &&
      issued.visibility === point.visibility
    ) {
      matching = key;
    }
  }

  const cursor = matching ?? randomUUID();
  state.cursors.set(cursor, { actor, view, ...point, issuedAt: now });
  return cursor;
}

/** Mirror the database's per-view replay window and actor-bound cursor lifetime. */
export function memoryJournal(
  state: MemoryJournal,
  actor: string,
  visibility: { current: () => number; bump: () => void },
): StreamJournal {
  return {
    async bumpStreamVisibility() {
      visibility.bump();
    },
    async readStreamHead(view) {
      return readJournalHead(state, visibility.current(), view);
    },
    async publishView(view, value) {
      publishJournalView(state, view, value);
    },
    async readJournal(view, cursor) {
      return readJournalEntries(
        state,
        actor,
        visibility.current(),
        view,
        cursor,
      );
    },
    async issueStreamCursor(view, point) {
      return issueJournalCursor(state, actor, view, point);
    },
  };
}
