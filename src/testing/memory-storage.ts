import { isDeepStrictEqual } from "node:util";
import type { VerifiedTenantContext } from "../contracts/context";
import { AccessError, StorageConflict } from "../ecs/errors";
import type {
  EntityHistoryEntry,
  StorageAdapter,
  StorageCapabilities,
  StorageTransaction,
} from "../ecs/storage";
import {
  entityMethods,
  historyMethods,
  namedEntityMethods,
  snapshotMethods,
} from "./memory-entities";
import { buildMemoryCapabilities, Grants } from "./memory-grants";
import type { MemoryJournal } from "./memory-journal";
import type { MemoryRow as Row } from "./memory-query";
import type { Receipt } from "./memory-receipts";
import {
  edgeMethods,
  pairMethods,
  queryMethods,
  valueMethods,
} from "./memory-relations";
import { withMemoryScope } from "./memory-scope";

export { superuserActorsOf } from "./memory-grants";
export { retryMemoryCommand } from "./memory-receipts";

/**
 * Members a test may replace on top of the full in-memory core. `capabilities`, when given,
 * replaces the declared capabilities wholesale (so a test can declare none).
 */
export type TestOverrides = Partial<
  Omit<StorageTransaction, "capabilities">
> & { capabilities?: StorageCapabilities };

/** Transaction-scoped in-memory host storage extensions built from context and staged tenant rows. */
export type MemoryExtensionFactory = (
  ctx: VerifiedTenantContext,
  rows: ReadonlyMap<string, Row>,
) => Readonly<Record<string, unknown>>;

/** Copy-on-write snapshots with optimistic write conflict detection per tenant. */
export class Double implements StorageAdapter {
  data = new Map<string, Map<string, Row>>();
  visibility = new Map<string, number>();
  history = new Map<string, Map<string, EntityHistoryEntry[]>>();
  streams = new Map<string, MemoryJournal>();
  /** Events persisted through `capabilities.durableEvents.enqueue`, per tenant. */
  events = new Map<string, { id: string; name: string; payload: unknown }[]>();
  /** Flags `capabilities.featureFlags.featureEnabled` reports as on. */
  features = new Map<string, Set<string>>();
  /** Tenant and actor scoped grants for operations. */
  operationGrants = new Grants();
  resourceGrants = new Grants();
  /** Tenant memberships (actor to permissions), changed only through `capabilities.membershipAdmin`. */
  memberships = new Map<string, Map<string, string[]>>();
  /** Optional transaction-scoped host extensions exposed through `capabilities.extensions`. */
  extensions?: MemoryExtensionFactory;
  /** Per-transaction replacements layered over the full core (see `createTestStorage`). */
  overrides?: TestOverrides | ((ctx: VerifiedTenantContext) => TestOverrides);
  decorate?: (
    tx: StorageTransaction,
    context: VerifiedTenantContext,
  ) => StorageTransaction;
  private receipts = new Map<string, Map<string, Receipt>>();
  private revisions = new Map<string, number>();
  private seq = 0;
  private historySeq = 0;

  /**
   * Stage a tenant copy and publish it only after the callback succeeds.
   * @param ctx - Tenant and actor for the test transaction.
   * @param fn - Work to run against staged storage.
   * @returns A promise resolving to the callback result.
   */
  transaction<T>(
    ctx: VerifiedTenantContext,
    fn: (tx: StorageTransaction) => Promise<T>,
  ): Promise<T> {
    return this.run(ctx, fn);
  }

  /** Run a transaction against a cloned tenant snapshot with optimistic commit detection. */
  async run<T>(
    ctx: VerifiedTenantContext,
    fn: (tx: StorageTransaction, receipts: Map<string, Receipt>) => Promise<T>,
  ): Promise<T> {
    if (
      ctx.expiresAt !== undefined &&
      !(ctx.expiresAt > Date.now() && Number.isFinite(ctx.expiresAt))
    ) {
      throw new AccessError("unauthenticated");
    }

    const tenant = ctx.tenantId;
    const revision = this.revisions.get(tenant) ?? 0;
    const baseline = this.snapshot(tenant);
    const staged = structuredClone(baseline);
    const tx = this.buildTransaction(ctx, staged);
    const overrides =
      typeof this.overrides === "function"
        ? this.overrides(ctx)
        : (this.overrides ?? {});
    Object.assign(tx, overrides);
    const result = await withMemoryScope(
      this.decorate?.(tx, ctx) ?? tx,
      (scoped) => fn(scoped, staged.receipts),
    );

    if (isDeepStrictEqual(baseline, staged)) {
      return result;
    }

    if (revision !== (this.revisions.get(tenant) ?? 0)) {
      throw StorageConflict.race("tenant changed during memory transaction");
    }

    this.commitSnapshot(tenant, staged, revision);
    return result;
  }

  private snapshot(tenant: string) {
    return {
      rows: this.data.get(tenant) ?? new Map<string, Row>(),
      historyMap:
        this.history.get(tenant) ?? new Map<string, EntityHistoryEntry[]>(),
      visibility: this.visibility.get(tenant) ?? 0,
      stream:
        this.streams.get(tenant) ??
        ({ views: new Map(), cursors: new Map() } as MemoryJournal),
      events: this.events.get(tenant) ?? [],
      members: this.memberships.get(tenant) ?? new Map<string, string[]>(),
      receipts: this.receipts.get(tenant) ?? new Map<string, Receipt>(),
    };
  }

  private commitSnapshot(
    tenant: string,
    staged: ReturnType<Double["snapshot"]>,
    revision: number,
  ): void {
    this.data.set(tenant, staged.rows);
    this.history.set(tenant, staged.historyMap);
    this.visibility.set(tenant, staged.visibility);
    this.streams.set(tenant, staged.stream);
    this.events.set(tenant, staged.events);
    this.memberships.set(tenant, staged.members);
    this.receipts.set(tenant, staged.receipts);
    this.revisions.set(tenant, revision + 1);
  }

  private buildTransaction(
    ctx: VerifiedTenantContext,
    staged: ReturnType<Double["snapshot"]>,
  ): StorageTransaction {
    const { rows, historyMap, receipts } = staged;
    const granted = (id: string, permission: string) =>
      this.resourceGrants.has(ctx, id, permission);
    const nextOrdinal = () => this.seq++;
    const nextHistoryId = () => String(++this.historySeq);

    const row = (id: string) => {
      const found = rows.get(id);

      if (!found) {
        throw new AccessError("not_found", "entity not found");
      }

      return found;
    };

    return {
      capabilities: buildMemoryCapabilities(
        ctx,
        staged,
        this.features,
        this.operationGrants,
        this.extensions,
      ),
      ...queryMethods(rows, row, granted),
      ...namedEntityMethods(rows, row, granted, nextOrdinal),
      ...pairMethods(rows, row),
      ...snapshotMethods(rows, row),
      ...historyMethods(rows, historyMap, ctx, nextHistoryId),
      ...entityMethods(rows, receipts, row),
      ...valueMethods(rows, row),
      ...edgeMethods(rows, row),
    };
  }
}
