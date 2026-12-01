import type { QueryId, QueryRow } from "./query";
import { matchSubject } from "./observer-match";
import { attachRowAccessors, pair } from "./query";
import { overlaps } from "./query-id";
import type { EntityId } from "../contracts/context";
import type { Definition } from "./definition";
import type { Registry } from "./registry";
import type { Entity, Transaction } from "./transaction";
import { InvariantError, ValidationError } from "./errors";

export const OnAdd = Symbol("OnAdd");
export const OnSet = Symbol("OnSet");
export const OnRemove = Symbol("OnRemove");
export type EcsEvent = string | symbol;

export type Observation = Readonly<
  QueryRow & {
    event: EcsEvent;
    id?: QueryId;
    payload?: unknown;
  }
>;
type Visit = (observation: Observation) => unknown;

export interface Observer {
  readonly name: string;
  event(...events: EcsEvent[]): Observer;
  each(visit: Visit): Observer;
}

export interface ObserverDispatch {
  interested(event: EcsEvent, id?: QueryId): boolean;
  notify(
    tx: Transaction,
    event: EcsEvent,
    id: QueryId | undefined,
    entity: Entity,
    payload?: unknown,
  ): Promise<void>;
}

type Subscription = {
  name: string;
  terms: readonly QueryId[];
  events: Set<EcsEvent>;
  visit?: Visit;
  validated?: boolean;
};

/**
 * Maximum nested observer deliveries in one attempt (ecs-core.md D3b), counted by
 * `Transaction.delivering` across transaction and session observers alike.
 */
export const observerDepthLimit = 32;
/** Maximum deliveries of one observer for one entity and event in a transaction. */
export const observerRepeatLimit = 10_000;

/** Reject incomplete or unregistered observers on first dispatch, once. */
function validateSubscription(registry: Registry, entry: Subscription) {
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

export function validateEvent(event: EcsEvent): void {
  if (
    typeof event !== "symbol" &&
    (typeof event !== "string" || !event.trim())
  ) {
    throw new ValidationError("invalid ECS event");
  }
}

/** What `subscribed` reads of an observer: the events and terms it asked for and whether it can run. */
export type SubscribedEntry = Readonly<{
  terms: readonly QueryId[];
  events: ReadonlySet<EcsEvent>;
  visit?: unknown;
}>;

export function subscribed(
  subscription: SubscribedEntry,
  event: EcsEvent,
  id?: QueryId,
) {
  // Flecs registers tag terms subscribed to OnSet through their OnAdd event.
  const isTag =
    id?.kind === "tag" ||
    (id?.kind === "pair" && id.definition.kind === "relationship");
  const receivesEvent =
    subscription.events.has(event) ||
    (event === OnAdd && isTag && subscription.events.has(OnSet));

  return (
    subscription.visit &&
    receivesEvent &&
    (!id ||
      !subscription.terms.length ||
      subscription.terms.some((term) => overlaps(term, id)))
  );
}

type Removal = {
  id: QueryId;
  definition: Definition;
  target?: EntityId;
  payload: unknown;
};
type Delivery = {
  candidates: readonly Removal[];
  deliver(removal?: Removal): unknown;
};

function removals(terms: readonly QueryId[], row: QueryRow) {
  const candidates: Removal[] = [];

  for (const [index, term] of terms.entries()) {
    const field = row.fields[index];

    if (field?.isSet && !field.source) {
      candidates.push({
        id:
          term.kind === "pair" && field.target
            ? pair(term.definition, field.target)
            : term,
        definition: term.kind === "pair" ? term.definition : term,
        ...(field.target && term.kind === "pair"
          ? { target: field.target.id }
          : {}),
        payload: field.value,
      });
    }
  }

  return candidates;
}

function firstRemoval(
  candidates: readonly Removal[],
  definitions: readonly Definition[],
): Removal | undefined {
  if (candidates.length < 2) {
    return candidates[0];
  }

  // The pair flag puts these after ordinary IDs in physical type order.
  const plain = candidates.filter(({ id }) => id.kind !== "pair");
  const comparable = plain.length ? plain : candidates;
  const earliest = definitions.find((definition) =>
    comparable.some((candidate) => candidate.definition === definition),
  );
  const matches = earliest
    ? comparable.filter(({ definition }) => definition === earliest)
    : comparable;

  if (matches.length < 2) {
    return matches[0];
  }

  return [...matches].sort((lhs, rhs) => {
    const left = lhs.target ?? "";
    const right = rhs.target ?? "";
    return left < right ? -1 : left > right ? 1 : 0;
  })[0];
}

async function deliverRemovals(tx: Transaction, pending: readonly Delivery[]) {
  const definitions = tx.tenantDefinitions();

  for (const { candidates, deliver } of pending) {
    await deliver(firstRemoval(candidates, definitions));
  }
}

function observedBinding(
  terms: readonly QueryId[],
  id: QueryId | undefined,
  row: QueryRow,
) {
  if (!id || id.kind !== "pair" || !terms.length) {
    return true;
  }

  const target = typeof id.target === "object" ? id.target.id : id.target;
  return terms.some(
    (term, index) =>
      overlaps(term, id) && row.fields[index]?.target?.id === target,
  );
}

function registerObserver(
  subscriptions: Map<string, Subscription>,
  name: string,
  terms: readonly QueryId[] = [],
): Observer {
  if (!name.trim() || subscriptions.has(name)) {
    throw new InvariantError("invalid or duplicate observer name");
  }

  const subscription: Subscription = {
    name,
    terms: [...terms],
    events: new Set(),
  };
  const handle: Observer = Object.freeze({
    name,
    event(...events: EcsEvent[]) {
      for (const event of events) {
        validateEvent(event);
      }

      for (const event of events) {
        subscription.events.add(event);
      }

      return handle;
    },
    each(visit: Visit) {
      subscription.visit = visit;
      return handle;
    },
  });
  subscriptions.set(name, subscription);
  return handle;
}

function countObserverRepeat(
  repeats: WeakMap<Transaction, Map<string, number>>,
  tx: Transaction,
  key: string,
): void {
  const counts = repeats.get(tx) ?? new Map<string, number>();
  repeats.set(tx, counts);
  const next = (counts.get(key) ?? 0) + 1;
  counts.set(key, next);

  if (next > observerRepeatLimit) {
    throw new InvariantError(
      `observer recursion limit exceeded by ${key.split("\0")[0]}`,
    );
  }
}

function buildObservation(
  row: QueryRow,
  event: EcsEvent,
  eventId: QueryId | undefined,
  value: unknown,
): Observation {
  const obs = {
    ...row,
    event,
    id: eventId,
    payload: structuredClone(value),
  };
  Object.defineProperties(obs, {
    get: { value: row.get },
    has: { value: row.has },
    target: { value: row.target },
  });
  return obs as Observation;
}

async function deliverEntry(params: {
  tx: Transaction;
  repeats: WeakMap<Transaction, Map<string, number>>;
  entry: Subscription;
  event: EcsEvent;
  id: QueryId | undefined;
  entity: Entity;
  payload: unknown;
  bulkRemoval: boolean;
  pending: Delivery[];
}): Promise<void> {
  const {
    tx,
    repeats,
    entry,
    event,
    id,
    entity,
    payload,
    bulkRemoval,
    pending,
  } = params;
  const { terms, visit } = entry;

  if (!visit || !subscribed(entry, event, id)) {
    return;
  }

  const invoke = (row: QueryRow, eventId = id, value = payload) => {
    const idName = eventId
      ? eventId.kind === "pair"
        ? eventId.definition.name
        : eventId.name
      : "";
    countObserverRepeat(
      repeats,
      tx,
      `${entry.name}\0${row.entity.id}\0${String(event)}\0${idName}`,
    );
    return visit(buildObservation(row, event, eventId, value));
  };

  if (!terms.length) {
    const blank = attachRowAccessors({ entity, fields: [] }, []);

    if (bulkRemoval) {
      pending.push({ candidates: [], deliver: () => invoke(blank) });
    } else {
      await invoke(blank);
    }

    return;
  }

  const matches = await matchSubject(tx, terms, entity.id);

  for (const row of matches) {
    if (!observedBinding(terms, id, row)) {
      continue;
    }

    if (bulkRemoval) {
      pending.push({
        candidates: removals(terms, row),
        deliver: (removed) =>
          removed ? invoke(row, removed.id, removed.payload) : undefined,
      });
    } else {
      await invoke(row);
    }
  }
}

export function createObservers(registry: Registry) {
  const subscriptions = new Map<string, Subscription>();
  // State is keyed by transaction, never global, so tenants cannot interact.
  const repeats = new WeakMap<Transaction, Map<string, number>>();
  const observer = (name: string, terms: readonly QueryId[] = []): Observer =>
    registerObserver(subscriptions, name, terms);

  const dispatch: ObserverDispatch = {
    interested(event, id) {
      for (const entry of subscriptions.values()) {
        validateSubscription(registry, entry);
      }

      return [...subscriptions.values()].some((entry) =>
        subscribed(entry, event, id),
      );
    },
    async notify(tx, event, id, entity, payload) {
      const bulkRemoval = event === OnRemove && !id;
      const pending: Delivery[] = [];

      for (const entry of [...subscriptions.values()]) {
        await deliverEntry({
          tx,
          repeats,
          entry,
          event,
          id,
          entity,
          payload,
          bulkRemoval,
          pending,
        });
      }

      if (pending.length) {
        await deliverRemovals(tx, pending);
      }
    },
  };

  return { observer, dispatch };
}
