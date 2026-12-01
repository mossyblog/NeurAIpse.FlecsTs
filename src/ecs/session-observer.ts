import type { EntityId } from "../contracts/context";
import { InvariantError } from "./errors";
import { runRegistered } from "./guard-ownership";
import { subscribed, validateEvent } from "./observer";
import type { EcsEvent } from "./observer";
import type { QueryId } from "./query";
import { overlaps } from "./query-id";
import type { Registry } from "./registry";
import type { Session } from "./session";
import type { SessionEntity } from "./session-entity";
import { sessionInternalsOf } from "./session-internals";

/**
 * What an observer of a Session's change receives (ecs-core.md D3b): the changed entity as a
 * `SessionEntity` of the Session that staged the change, hydrated and reading the attempt's
 * store as the flush has processed it so far (an OnRemove observer reads the state before the
 * removal), and that `Session`, to stage the observer's own writes on. The writes are
 * processed right after the op that raised the event, before the next staged op.
 */
export type SessionObservation = Readonly<{
  event: EcsEvent;
  id?: QueryId;
  payload?: unknown;
  entity: SessionEntity;
  session: Session;
}>;

type Visit = (observation: SessionObservation) => unknown;

export interface SessionObserver {
  readonly name: string;
  event(...events: EcsEvent[]): SessionObserver;
  each(visit: Visit): SessionObserver;
}

/** One change the flush queued for session observers. */
export type ObservedEvent = Readonly<{
  event: EcsEvent;
  id: QueryId | undefined;
  entityId: EntityId;
  payload?: unknown;
}>;

/** What a `Session` asks of the observers registered for it. */
export interface SessionObserverDispatch {
  /** Whether any observer wants this event, so the flush only queues what will be delivered. */
  interested(event: EcsEvent, id?: QueryId): boolean;
  /** Deliver one queued event, on the Session that flushed it. */
  deliver(session: Session, observed: ObservedEvent): Promise<void>;
}

type Entry = {
  name: string;
  /** The slice that registered the observer: its writes are decided as that slice (ecs-core.md D12). Unset outside a slice. */
  registrar?: string;
  terms: readonly QueryId[];
  events: Set<EcsEvent>;
  visit?: Visit;
  validated?: boolean;
};

/**
 * The observers of Session changes. An observer names the events it wants and, optionally,
 * terms the changed entity must match; `interested` and `deliver` are what the Session calls
 * during a flush. Delivery follows ecs-core.md D3b: OnRemove before the removal is applied,
 * OnAdd/OnSet and custom events at the flush point right after their op, and the writes an
 * observer stages are processed before the next staged op. The terms are matched in memory
 * against the attempt's store.
 *
 * An observer a slice registered (`SliceContext.observer`) is attributed to that slice: whatever it stages is decided as
 * the slice that registered it (`runRegistered`), whichever command raised the event and whichever observer raised it.
 * One registered without a slice keeps the attribution of the command that runs it.
 * @param registry - The registry the terms are resolved against.
 * @returns The `observer` builder and the `dispatch` a Session is created with.
 */
function validateEntry(registry: Registry, entry: Entry): void {
  if (entry.validated) {
    return;
  }

  if (!entry.visit || !entry.events.size) {
    throw new InvariantError(
      `observer ${entry.name} requires event() and each() before use`,
    );
  }

  for (const term of entry.terms) {
    const definition = term.kind === "pair" ? term.definition : term;
    registry.assert(definition, definition.kind);
  }

  entry.validated = true;
}

async function matchesEntry(
  session: Session,
  entry: Entry,
  observed: ObservedEvent,
): Promise<boolean> {
  if (!entry.terms.length) {
    return true;
  }

  const rows = await sessionInternalsOf(session).match(
    entry.terms,
    observed.entityId,
  );
  const bound = observed.id;

  return rows.some((row) => {
    if (row.entity.id !== observed.entityId) {
      return false;
    }

    if (!bound || bound.kind !== "pair") {
      return true;
    }

    const target =
      typeof bound.target === "object" ? bound.target.id : bound.target;
    return entry.terms.some(
      (term, index) =>
        overlaps(term, bound) && row.fields[index]?.target?.id === target,
    );
  });
}

async function deliverToEntries(
  entries: Map<string, Entry>,
  session: Session,
  observed: ObservedEvent,
): Promise<void> {
  for (const entry of [...entries.values()]) {
    const visit = entry.visit;

    if (!visit || !subscribed(entry, observed.event, observed.id)) {
      continue;
    }

    const entity = await session.tryLoad(observed.entityId);

    if (!entity || !(await matchesEntry(session, entry, observed))) {
      continue;
    }

    const observation: SessionObservation = {
      event: observed.event,
      ...(observed.id ? { id: observed.id } : {}),
      payload: structuredClone(observed.payload),
      entity,
      session,
    };

    if (entry.registrar === undefined) {
      await visit(observation);
    } else {
      await runRegistered(entry.registrar, () => visit(observation));
    }

    await session.flush();
  }
}

export function createSessionObservers(registry: Registry) {
  const entries = new Map<string, Entry>();

  function observer(
    name: string,
    terms: readonly QueryId[] = [],
    registrar?: string,
  ): SessionObserver {
    if (!name.trim() || entries.has(name)) {
      throw new InvariantError("invalid or duplicate observer name");
    }

    const entry: Entry = {
      name,
      ...(registrar === undefined ? {} : { registrar }),
      terms: [...terms],
      events: new Set(),
    };
    const handle: SessionObserver = Object.freeze({
      name,
      event(...events: EcsEvent[]) {
        for (const event of events) {
          validateEvent(event);
          entry.events.add(event);
        }

        return handle;
      },
      each(visit: Visit) {
        entry.visit = visit;
        return handle;
      },
    });
    entries.set(name, entry);
    return handle;
  }

  const dispatch: SessionObserverDispatch = {
    interested(event, id) {
      for (const entry of entries.values()) {
        validateEntry(registry, entry);
      }

      return [...entries.values()].some((entry) =>
        subscribed(entry, event, id),
      );
    },
    deliver: (session, observed) =>
      deliverToEntries(entries, session, observed),
  };

  return Object.freeze({ observer, dispatch });
}
