import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import { isAName } from "./definition";
import { endpointToId } from "./session-entity";
import type { SessionEndpoint, SessionEntity } from "./session-entity";
import type { SessionHydration } from "./session-hydration";
import type { SessionLoadOptions } from "./session-types";
import { compareUtf16 } from "./shared";
import type { StagedView } from "./staged-view";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalStorageOf } from "./transaction-internals";

type LoadPlan = Readonly<{
  fetchComponents?: readonly string[];
  fetchRelationships?: readonly string[];
  needsInheritedLookup: boolean;
}>;

function planLoadOptions(
  tx: Transaction,
  options?: SessionLoadOptions,
): LoadPlan {
  const hasInclude = options?.include !== undefined;
  const requestedComponents: string[] = [];
  const requestedRelationships: string[] = [];
  let needsInheritedLookup = !hasInclude;

  for (const def of options?.include ?? []) {
    tx.assertDefinition(def, def.kind);

    if (tx.definitions.isInheritable(def)) {
      needsInheritedLookup = true;
    }

    if (def.kind === "component") {
      requestedComponents.push(def.name);
    } else if (def.kind === "relationship") {
      requestedRelationships.push(def.name);
    }
  }

  return {
    fetchComponents: hasInclude ? requestedComponents : undefined,
    fetchRelationships: hasInclude
      ? [...new Set([...requestedRelationships, isAName])]
      : undefined,
    needsInheritedLookup,
  };
}

/** Hydrate a batch of entity ids (plus IsA ancestors and edge-target verdicts) and return handles. */
export async function loadSessionEntities(params: {
  tx: Transaction;
  store: TxStateStore;
  view: StagedView;
  hydration: SessionHydration;
  ids: readonly EntityId[];
  options?: SessionLoadOptions;
  handle: (id: EntityId) => SessionEntity;
}): Promise<Map<EntityId, SessionEntity>> {
  const { tx, store, view, hydration, ids, options, handle } = params;
  const unique = [...new Set(ids.map((id) => entityIdSchema.parse(id)))];
  const { fetchComponents, fetchRelationships, needsInheritedLookup } =
    planLoadOptions(tx, options);
  const readable = await hydration.readable(unique);
  const needFetch = readable.filter(
    (id) =>
      !view.isPending(id) &&
      !view.isDestructed(id) &&
      !store.isHydrated(id, fetchComponents, fetchRelationships),
  );
  await hydration.hydrate(needFetch, fetchComponents, fetchRelationships);

  if (needsInheritedLookup && readable.length) {
    await hydration.hydrateAncestors(
      readable,
      fetchComponents,
      fetchRelationships,
    );
  }

  await hydration.decideEdgeTargets(readable.filter((id) => view.isAlive(id)));
  const result = new Map<EntityId, SessionEntity>();

  for (const id of readable) {
    if (view.isAlive(id) && !hydration.isHidden(id)) {
      result.set(id, handle(id));
    }
  }

  return result;
}

/** Lock rows in deterministic UTF-16 order, invalidate stale store facts, and re-hydrate handles. */
export async function lockSessionEntities(params: {
  tx: Transaction;
  store: TxStateStore;
  view: StagedView;
  hydration: SessionHydration;
  entities: readonly SessionEndpoint[];
  trackedIds: Iterable<EntityId>;
  loadMany: (ids: readonly EntityId[]) => Promise<Map<EntityId, SessionEntity>>;
  evict: (ids: Iterable<EntityId>) => void;
}): Promise<boolean> {
  const { tx, store, view, hydration, entities, trackedIds, loadMany, evict } =
    params;
  const ids = [...new Set(entities.map(endpointToId))].sort(compareUtf16);
  const tracked = [...new Set([...ids, ...trackedIds])].filter((id) =>
    view.isAlive(id),
  );
  const profiles = store.hydrationProfiles(tracked);
  const storage = internalStorageOf(tx);
  const locked = await tx.run(() => storage.lockEntities(ids));
  store.invalidateReads();

  if (locked) {
    for (const id of ids) {
      store.markExists(id);
    }
  }

  await hydration.rehydrate(profiles, loadMany);
  const dead = [...trackedIds].filter((id) => !view.isAlive(id));

  if (dead.length) {
    evict(dead);
  }

  return locked;
}
