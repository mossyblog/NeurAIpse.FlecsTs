import type { EntityId } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import { enqueueOf, publishViewOf } from "./effect-ops";
import type { Entity } from "./entity";
import { InvariantError } from "./errors";
import { commitMutation } from "./mutation-core";
import type { EventId, Guard, Mutation } from "./mutation";
import type { EcsEvent } from "./observer";
import type { QueryId, QueryTerm } from "./query";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryOptions,
} from "./query-storage";
import type { Registry } from "./registry";
import type { EntityHistoryOp } from "./storage";
import { createTxEntity, lockTxEntities } from "./tx-entities";
import { capturePreDeleteSnapshots } from "./tx-history";
import { matchTargetsOf, queryPairsOf } from "./tx-lookup";
import {
  runTransactionGuards,
  TxDeferralQueue,
  TxObserverGate,
} from "./tx-mutations";
import { aggregateRowsOf, queryRowsOf } from "./tx-query";
import type { QueryRowsResult } from "./tx-query";
import { TransactionReadBase } from "./tx-readonly";
import type { CommandTransaction, TransactionInit } from "./tx-types";

export { Entity } from "./entity";
export type { MutableComponent } from "./entity";
export { parsePath } from "./entity-path";
export type { SnapshotConfig } from "./tx-history";
export type { EntityHistoryReadOptions } from "./history-read";
export type { CommandTransaction, TransactionInit };

/**
 * Transaction facade coordinating lifecycle, guards, deferral, observers, effects,
 * entity creation, locking, and history writes atop `TransactionReadBase`.
 */
export class Transaction extends TransactionReadBase {
  readonly #deferral = new TxDeferralQueue();
  readonly #observerGate: TxObserverGate;
  readonly #guards: readonly Guard[];
  readonly #publication?: (view: string) => void;
  readonly #invalidate?: () => void;

  constructor(init: TransactionInit) {
    super(init);
    this.#guards = [...init.guards];
    this.#observerGate = new TxObserverGate(init.observers);
    this.#publication = init.access?.requirePublication;
    this.#invalidate = init.access?.requireVisibilityInvalidation;
    Object.freeze(this);
  }

  /** Expire this transaction and its handles. */
  close(): void {
    this.#deferral.clear();
    this.closeBase();
  }

  /** Reject failed or unawaited operations and flush pending history entries before commit. */
  async finish(): Promise<void> {
    await this.finishBase(this.#deferral.hasOpenScopes);
  }

  /** Return a read-only Transaction view sharing this attempt's state, read gateway and filters. */
  readOnlyView(): Transaction {
    return this.makeReadOnlyView((init) => new Transaction(init));
  }

  /** Own a system stage without letting its callback close the stage early (ecs-core.md D4). */
  async withDeferredMutations<T>(work: () => Promise<T>): Promise<T> {
    return this.run(async () => {
      this.#deferral.begin("system", () => this.checkWritable());
      const result = await work();
      await this.#deferral.end("system", () => this.check());
      return result;
    });
  }

  /** Stage a mutation or apply it immediately, using the same validation path. */
  async mutate(write: () => Promise<void>): Promise<void> {
    await this.run(async () => {
      this.checkWritable();
      await this.#deferral.enqueueOrRun(write);
    });
  }

  /** Apply a write now even inside a deferral scope, for idempotent initialization. */
  async applyNow(write: () => Promise<void>): Promise<void> {
    await this.run(async () => {
      this.checkWritable();
      await write();
    });
  }

  observes(event: EcsEvent, id?: QueryId): boolean {
    return this.#observerGate.observes(event, id);
  }

  async notify(
    event: EcsEvent,
    id: QueryId | undefined,
    entity: Entity,
    payload?: unknown,
  ): Promise<void> {
    await this.#observerGate.notify(this, event, id, entity, payload);
  }

  /** Run one observer delivery counted against the attempt's nesting bound. */
  async delivering<T>(work: () => Promise<T>): Promise<T> {
    return this.#observerGate.delivering(work);
  }

  /** Run each policy guard before a mutation. */
  async guard(mutation: Mutation): Promise<void> {
    this.checkWritable();
    const { registry, context, state, reads, effects } = this.txParts();
    await runTransactionGuards({
      tx: this,
      registry,
      context,
      guards: this.#guards,
      state,
      reads,
      effects,
      mutation,
      createReader: (init) => new Transaction(init),
    });
  }

  /** Create an entity and guard its generated identity. */
  async entity(name?: string, parent?: Entity): Promise<Entity> {
    return this.run(async () => {
      this.checkWritable();
      return createTxEntity(
        this,
        name,
        parent,
        this.txParts().entities.getScope(),
      );
    });
  }

  /** Change the default entity scope and return its previous handle. */
  async setScope(scope?: Entity): Promise<Entity | undefined> {
    return this.run(async () => {
      this.checkWritable();

      if (scope) {
        await this.exists(scope);
      }

      return this.txParts().entities.replaceScope(scope);
    });
  }

  /** Stage a validated, guarded durable event in the current transaction. */
  async enqueue(
    event: Readonly<{ name: string; payload: unknown }>,
  ): Promise<EventId> {
    return this.run(async () => {
      const staged = enqueueOf(event);
      await this.mutate(() => commitMutation(this, staged));
      return staged.event.id;
    });
  }

  /** Publish an authorized view update in the same transaction as its write. */
  async publishView(view: string, value: unknown): Promise<void> {
    return this.run(async () => {
      this.checkWritable();
      await commitMutation(this, publishViewOf(view, value));
    });
  }

  /** Require a guarded protected write to be journaled before commit. */
  requirePublication(view: string): void {
    this.check();

    if (this.#publication) {
      this.#publication(view);
      return;
    }

    this.checkWritable();
    this.txParts().effects.requirePublication(view);
  }

  /** Declare a visibility revision update for the guarded write. */
  requireVisibilityInvalidation(): void {
    this.check();

    if (!this.#invalidate) {
      throw new InvariantError(
        "visibility invalidation requires an active guard",
      );
    }

    this.#invalidate();
  }

  /** Invalidate durable access-dependent read models inside a policy write. */
  async invalidateVisibility(): Promise<void> {
    return this.run(async () => {
      this.checkWritable();
      await commitMutation(this, { type: "invalidateVisibility" });
    });
  }

  /** Lock the owning rows of live, transaction-bound handles. */
  async lockEntities(entities: readonly Entity[]): Promise<boolean> {
    return this.run(async () => {
      this.checkWritable();
      return lockTxEntities(this, this.txParts().state, entities);
    });
  }

  /** @internal */
  isHistoryEnabled(): boolean {
    return this.txParts().history.enabled;
  }

  /** @internal */
  recordHistoryOp(
    entityId: EntityId,
    op: EntityHistoryOp,
    options?: Readonly<{
      forceSnapshot?: boolean;
      snapshotOverride?: Readonly<Record<string, unknown>>;
    }>,
  ): void {
    this.txParts().history.record(entityId, op, options);
  }

  async capturePreDeleteSnapshots(
    ids: readonly EntityId[],
  ): Promise<Map<EntityId, Readonly<Record<string, unknown>>>> {
    return capturePreDeleteSnapshots(this, ids);
  }

  /** Resolve registered query terms into the storage-neutral query plan. */
  async queryRows(
    registry: Registry,
    terms: readonly QueryTerm[],
    grouped: boolean,
    subject?: Entity,
    extraOptions?: StorageQueryOptions,
  ): Promise<QueryRowsResult> {
    this.check();
    return this.run(() =>
      queryRowsOf(
        this,
        this.queryScope(),
        registry,
        terms,
        grouped,
        subject,
        extraOptions,
      ),
    );
  }

  /** Evaluate SQL push-down aggregates or fall back to row-filtered aggregation. */
  async aggregateRows(
    registry: Registry,
    terms: readonly QueryTerm[],
    spec: StorageQueryAggregateSpec,
    extraOptions?: StorageQueryOptions,
  ): Promise<StorageQueryAggregateResult> {
    this.check();
    return this.run(() =>
      aggregateRowsOf(
        this,
        this.queryScope(),
        registry,
        terms,
        spec,
        extraOptions,
      ),
    );
  }

  /** Enumerate wildcard pair matches as individually bound source/target rows. */
  async queryPairs<T>(
    component: Component<T>,
  ): Promise<{ source: Entity; target: Entity; value: T }[]> {
    return this.run(() => queryPairsOf(this, component));
  }

  /** Match a single entity by registered tag and follow a registered relationship. */
  async matchTargets(
    rawId: EntityId,
    tag: Tag,
    relationship: Relationship,
    requiredTag?: Tag,
  ): Promise<Entity[]> {
    return this.run(() =>
      matchTargetsOf(this, rawId, tag, relationship, requiredTag),
    );
  }
}
