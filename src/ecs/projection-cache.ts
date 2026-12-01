import type { VerifiedTenantContext } from "../contracts/context";
import { span } from "./telemetry";

type CacheRead<T> = {
  value: T;
  fill?: { tenant: string; key: string };
};

export type ProjectionCacheOptions = {
  /** Entry lifetime in milliseconds; bounds staleness if invalidation fails. */
  ttlMs?: number;
  /** Most entries one tenant may hold; evicts that tenant's least recent. */
  perTenant?: number;
  /** Most entries overall; evicts from the tenant holding the most. */
  max?: number;
  now?: () => number;
};

type Entry<T> = { value: T; expires: number };

type CacheState<T> = {
  tenants: Map<string, Map<string, Entry<T>>>;
  size: number;
  ttlMs: number;
  perTenant: number;
  max: number;
  now: () => number;
};

function dropEntry<T>(state: CacheState<T>, tenant: string, key: string): void {
  const entries = state.tenants.get(tenant);

  if (entries?.delete(key)) {
    state.size -= 1;

    if (!entries.size) {
      state.tenants.delete(tenant);
    }
  }
}

function evictOldest<T>(state: CacheState<T>, tenant: string): void {
  const oldest = state.tenants.get(tenant)?.keys().next().value;

  if (oldest !== undefined) {
    dropEntry(state, tenant, oldest);
  }
}

function evictOverflow<T>(state: CacheState<T>, tenant: string): void {
  while ((state.tenants.get(tenant)?.size ?? 0) > state.perTenant) {
    evictOldest(state, tenant);
  }

  while (state.size > state.max) {
    let largest: string | undefined;

    for (const [id, held] of state.tenants) {
      if (!largest || held.size > (state.tenants.get(largest)?.size ?? 0)) {
        largest = id;
      }
    }

    if (largest === undefined) {
      break;
    }

    evictOldest(state, largest);
  }
}

async function loadFromCache<T>(
  state: CacheState<T>,
  context: VerifiedTenantContext,
  view: string,
  revision: { position: string; visibility: string } | undefined,
  access: readonly (string | boolean)[],
  compute: () => Promise<T>,
): Promise<CacheRead<T>> {
  if (!revision) {
    return { value: await span("cache", "projection bypass", compute) };
  }

  const key = JSON.stringify([
    context.tenantId,
    context.actorId,
    view,
    revision.visibility,
    revision.position,
    access,
  ]);
  const entries = state.tenants.get(context.tenantId);
  const found = entries?.get(key);

  if (found && found.expires <= state.now()) {
    dropEntry(state, context.tenantId, key);
  } else if (found && entries) {
    entries.delete(key);
    entries.set(key, found);
    return {
      value: await span("cache", "projection hit", async () =>
        structuredClone(found.value),
      ),
    };
  }

  return {
    value: await span("cache", "projection miss", compute),
    fill: { tenant: context.tenantId, key },
  };
}

/** Keep a disposable projection keyed by durable revisions and current access. */
export function projectionCache<T>({
  ttlMs = 60_000,
  perTenant = 32,
  max = 256,
  now = Date.now,
}: ProjectionCacheOptions = {}) {
  const state: CacheState<T> = {
    tenants: new Map(),
    size: 0,
    ttlMs,
    perTenant,
    max,
    now,
  };

  return {
    load: (
      context: VerifiedTenantContext,
      view: string,
      revision: { position: string; visibility: string } | undefined,
      access: readonly (string | boolean)[],
      compute: () => Promise<T>,
    ): Promise<CacheRead<T>> =>
      loadFromCache(state, context, view, revision, access, compute),
    /** Fill only after the authorized read transaction successfully commits. */
    finish(result: CacheRead<T>): T {
      if (result.fill) {
        const { tenant, key } = result.fill;
        dropEntry(state, tenant, key);
        const entries =
          state.tenants.get(tenant) ?? new Map<string, Entry<T>>();
        state.tenants.set(tenant, entries);
        entries.set(key, {
          value: structuredClone(result.value),
          expires: state.now() + state.ttlMs,
        });
        state.size += 1;
        evictOverflow(state, tenant);
      }

      return result.value;
    },
  };
}
