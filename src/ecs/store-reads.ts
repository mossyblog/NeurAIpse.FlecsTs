import type { EntityId } from "../contracts/context";
import { absent } from "./shared";
import type { Transaction } from "./transaction";
import type { TxStateStore } from "./state-store";
import { internalReadsOf, internals } from "./transaction-internals";

/** The attempt's state without the liveness check: these only read, or have just touched storage. */
const stateOf = (tx: Transaction): TxStateStore => tx[internals].state;

/*
 * The attempt's cache-first facts: each read answers from the `TxStateStore` when it knows the
 * fact, asks storage through the read gateway when it does not, and records the answer back so
 * the next read is free. `Entity` reads and the observer matcher share them; every write goes
 * through the mutation core.
 */

/** An entity's name; `undefined` when it has none. */
export async function txGetEntityName(
  tx: Transaction,
  id: EntityId,
): Promise<string | undefined> {
  const state = stateOf(tx);
  const known = state.knownName(id);

  if (known !== undefined) {
    return known ?? undefined;
  }

  const name = await internalReadsOf(tx).getEntityName(id);
  state.setName(id, name ?? null);
  return name;
}

/** Whether an entity is archived. */
export async function txIsArchived(
  tx: Transaction,
  id: EntityId,
): Promise<boolean> {
  const state = stateOf(tx);
  const known = state.knownArchived(id);

  if (known !== undefined) {
    return known;
  }

  const archived = await internalReadsOf(tx).isArchived(id);
  state.setArchived(id, archived);
  return archived;
}

/** Whether an entity carries a tag of its own. */
export async function txHasTag(
  tx: Transaction,
  id: EntityId,
  tag: string,
): Promise<boolean> {
  const state = stateOf(tx);
  const known = state.knownTag(id, tag);

  if (known !== undefined) {
    return known;
  }

  const present = await internalReadsOf(tx).hasTag(id, tag);
  state.setTag(id, tag, present);
  return present;
}

/** An entity's own component value; `undefined` when it has none. */
export async function txGetComponent(
  tx: Transaction,
  id: EntityId,
  name: string,
): Promise<unknown> {
  const state = stateOf(tx);
  const known = state.knownComponent(id, name);

  if (known !== undefined) {
    return known === absent ? undefined : known;
  }

  const value = await internalReadsOf(tx).getComponent(id, name);
  state.setComponent(id, name, value);
  return value;
}

/** An entity's own pair-component value; `undefined` when it has none. */
export async function txGetPair(
  tx: Transaction,
  source: EntityId,
  component: string,
  target: EntityId,
): Promise<unknown> {
  const state = stateOf(tx);
  const known = state.knownPair(source, component, target);

  if (known !== undefined) {
    return known === absent ? undefined : known;
  }

  const value = await internalReadsOf(tx).getPair(source, component, target);
  state.setPair(source, component, target, value);
  return value;
}

/** An entity's pair-component target ids, cached in the attempt's state store. */
export async function txPairTargets(
  tx: Transaction,
  source: EntityId,
  component: string,
): Promise<EntityId[]> {
  const state = stateOf(tx);
  const known = state.knownPairTargets(source, component);

  if (known !== undefined) {
    return [...known];
  }

  const targets = await internalReadsOf(tx).pairTargets(source, component);
  state.setPairTargets(source, component, targets);
  return targets;
}

/** Whether an entity has an edge of its own to a target. */
export async function txHasEdge(
  tx: Transaction,
  source: EntityId,
  relationship: string,
  target: EntityId,
): Promise<boolean> {
  const known = stateOf(tx).knownEdges(source, relationship);

  if (known) {
    return known.includes(target);
  }

  return internalReadsOf(tx).hasEdge(source, relationship, target);
}
