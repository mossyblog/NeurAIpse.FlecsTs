import { randomUUID } from "node:crypto";
import type { EntityId, VerifiedTenantContext } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import { CommandEffectsCollector } from "./command-effects";
import type { Component, Definition, Relationship } from "./definition";
import type { Entity } from "./entity";
import type { LookupFormat, PathOptions } from "./entity-path";
import { AccessError, InvariantError } from "./errors";
import type {
  EntityHistoryReadOptions,
  HistoryComponentFilter,
} from "./history-read";
import type { InheritanceGraph } from "./inheritance";
import { createQuery, Wildcard } from "./query";
import type { QueryId } from "./query";
import { StorageReadGateway } from "./read-gateway";
import type { Registry } from "./registry";
import { TxStateStore } from "./state-store";
import type { EntityHistoryEntry } from "./storage";
import type { Transaction } from "./transaction";
import { internalStorageOf, internals } from "./transaction-internals";
import type { TransactionInternals } from "./transaction-internals";
import {
  operationAccess,
  projectionRevisionOf,
  resourceAccess,
} from "./tx-access";
import {
  readTxEntityExists,
  readTxTargets,
  resolveEntityById,
  TxEntityScope,
} from "./tx-entities";
import { HistoryBuffer, readEntityHistory } from "./tx-history";
import { lookupPathOf } from "./tx-lookup";
import type { QueryScope } from "./tx-query";
import { TxReadAccess } from "./tx-read-access";
import type { BaseCollaborators, TransactionInit } from "./tx-types";

export { TxReadAccess };

/**
 * Base class carrying a `Transaction`'s read, lookup, filter, history, handle, and
 * lifecycle-tracking operations behind ES private fields so `Object.freeze(this)` stays intact.
 */
export class TransactionReadBase {
  #active = true;
  #failed: unknown;
  #pending = 0;
  readonly #effects = new CommandEffectsCollector();
  readonly #entities = new TxEntityScope();
  readonly #readAccess: TxReadAccess;
  readonly #state: TxStateStore;
  readonly #ownsState: boolean;
  readonly #reads: StorageReadGateway;
  readonly #ownsReads: boolean;
  /** @internal Reached only through `transaction-internals.ts`. */
  readonly [internals]: TransactionInternals;
  readonly #history: HistoryBuffer;
  readonly #registry: Registry;
  readonly #context: VerifiedTenantContext;
  readonly #readOnly: boolean;

  constructor(init: TransactionInit) {
    const { storage, registry, context, access, state, reads, parent } = init;
    this.#registry = registry;
    this.#context = Object.freeze({
      actorId: context.actorId,
      tenantId: context.tenantId,
    }) as VerifiedTenantContext;
    this.#readAccess = new TxReadAccess(parent);
    this.#readOnly = access !== undefined;
    this.#ownsState = !state;
    this.#state = state ?? new TxStateStore();
    this.#ownsReads = !reads;
    this.#reads = reads ?? new StorageReadGateway(storage);
    this.#history = new HistoryBuffer(
      randomUUID(),
      this.#readOnly,
      init.command,
      init.snapshots,
    );
    this[internals] = Object.freeze({
      state: this.#state,
      storage,
      reads: this.#reads,
      effects: this.#effects,
    });
  }

  protected asTx(): Transaction {
    return this as unknown as Transaction;
  }

  protected txParts(): BaseCollaborators {
    return {
      registry: this.#registry,
      context: this.#context,
      state: this.#state,
      reads: this.#reads,
      effects: this.#effects,
      entities: this.#entities,
      history: this.#history,
    };
  }

  protected closeBase(): void {
    this.#active = false;
    this.#effects.clear();
    this.#history.clear();
    this.#readAccess.closeViews();

    if (this.#ownsReads) {
      this.#reads.clear();
    }

    if (this.#ownsState) {
      this.#state.reset();
    }
  }

  protected checkWritable(): void {
    this.check();

    if (this.#readOnly) {
      throw new InvariantError("read-only ECS transaction");
    }
  }

  protected async finishBase(hasOpenScopes: boolean): Promise<void> {
    this.rethrowFailure();
    this.check();
    this.#effects.assertSatisfied();

    if (this.#pending) {
      throw new InvariantError("unawaited transaction operation");
    }

    if (hasOpenScopes) {
      throw new InvariantError("unclosed deferral scope");
    }

    const entries = this.#history.pendingWrites();

    if (entries) {
      await this.run(() =>
        internalStorageOf(this.asTx()).recordHistory(entries),
      );
      this.#history.clear();
    }
  }

  protected makeReadOnlyView(
    createView: (init: TransactionInit) => Transaction,
  ): Transaction {
    this.check();

    if (this.#readOnly) {
      return this.asTx();
    }

    return this.#readAccess.registerReadOnlyView(
      {
        storage: internalStorageOf(this.asTx()),
        registry: this.#registry,
        context: this.#context,
        guards: [],
        access: {},
        state: this.#state,
        reads: this.#reads,
        parent: this.asTx(),
      },
      createView,
    );
  }

  /** Surface the failure that poisoned the attempt as itself. */
  rethrowFailure(): void {
    if (this.#active && this.#failed) {
      throw this.#failed;
    }
  }

  /** Reject use after failure or closure. */
  check(): void {
    this.#readAccess.checkParent();

    if (!this.#active) {
      throw new InvariantError("transaction expired");
    }

    if (this.#failed) {
      throw new InvariantError("transaction failed", { cause: this.#failed });
    }
  }

  /** Track an operation and poison the transaction on failure. */
  async run<T>(fn: () => Promise<T>): Promise<T> {
    this.check();
    this.#pending++;

    try {
      const result = await fn();
      this.check();
      return result;
    } catch (error) {
      this.#failed ??= error || new InvariantError("transaction failed");
      throw error;
    } finally {
      this.#pending--;
    }
  }

  restrictRows(filter: (id: EntityId) => Promise<boolean>): void {
    this.check();
    this.#readAccess.restrictRows(this.#state, filter);
  }

  restrictGrantPermission(
    permission: string,
    fallbackFilter: (id: EntityId) => Promise<boolean>,
  ): boolean {
    this.check();
    return this.#readAccess.restrictGrantPermission(
      this.asTx(),
      this.#state,
      permission,
      fallbackFilter,
    );
  }

  hasRowFilter(): boolean {
    return this.#readAccess.hasRowFilter();
  }

  async mayReadSource(id: EntityId): Promise<boolean> {
    return this.#readAccess.mayReadSource(id);
  }

  async readableIds(ids: readonly EntityId[]): Promise<EntityId[]> {
    return this.#readAccess.readableIds(ids);
  }

  isaGraph(): InheritanceGraph {
    return this.#readAccess.isaGraph(this.asTx());
  }

  restrictHistoryComponents(filter: HistoryComponentFilter): void {
    this.check();
    this.#readAccess.restrictHistoryComponents(filter);
  }

  getScope(): Entity | undefined {
    this.check();
    return this.#entities.getScope();
  }

  async getPath(
    identity: Entity,
    options: PathOptions = {},
  ): Promise<string | undefined> {
    return this.run(async () => {
      this.valid(identity);
      return identity.getPath(options);
    });
  }

  async lookup(
    path: string,
    parent?: Entity,
    format?: LookupFormat,
  ): Promise<Entity | undefined> {
    return this.run(() =>
      lookupPathOf(
        this.asTx(),
        path,
        parent ?? this.#entities.getScope(),
        parent,
        format,
      ),
    );
  }

  async entityExists(id: EntityId): Promise<boolean> {
    return this.run(() => this.readableExists(entityIdSchema.parse(id)));
  }

  async hasResourceAccess(id: EntityId, permission: string): Promise<boolean> {
    return this.run(() =>
      resourceAccess(this.asTx(), entityIdSchema.parse(id), permission),
    );
  }

  async projectionRevision(cacheFlag: string, view?: string) {
    return this.run(() => projectionRevisionOf(this.asTx(), cacheFlag, view));
  }

  async hasOperationAccess(
    permission: string,
    feature: string,
  ): Promise<boolean> {
    return this.run(() => operationAccess(this.asTx(), permission, feature));
  }

  async entityById(id: EntityId): Promise<Entity> {
    return this.run(() => resolveEntityById(this.asTx(), id));
  }

  async history(
    target: Entity | EntityId,
    options?: EntityHistoryReadOptions,
  ): Promise<EntityHistoryEntry[]> {
    return this.run(() =>
      readEntityHistory(this.asTx(), this.historyFilter(), target, options),
    );
  }

  /** @internal */
  historyFilter(): HistoryComponentFilter | undefined {
    return this.#readAccess.historyFilter();
  }

  query(terms?: readonly QueryId[]) {
    return createQuery(this.#registry, terms).bind(this.asTx());
  }

  pair(
    definition: Component | Relationship,
    target: Entity | EntityId | typeof Wildcard,
  ) {
    return this.#entities.pair(this.asTx(), definition, target);
  }

  /** @internal */
  async txEntityExists(id: EntityId): Promise<boolean> {
    return readTxEntityExists(this.#state, this.#reads, id);
  }

  /** @internal */
  async txTargets(source: EntityId, relationship: string): Promise<EntityId[]> {
    return readTxTargets(this.#state, this.#reads, source, relationship);
  }

  /** @internal */
  queryScope(): QueryScope {
    return this.#readAccess.queryScope();
  }

  /** @internal */
  handle(id: EntityId): Entity {
    return this.#entities.handle(this.asTx(), id);
  }

  valid(e: Entity): void {
    this.#entities.valid(this.asTx(), e);
  }

  async exists(e: Entity): Promise<void> {
    this.valid(e);

    if (!(await this.txEntityExists(e.id))) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /** @internal */
  async readableExists(id: EntityId): Promise<boolean> {
    return (await this.mayReadSource(id)) && (await this.txEntityExists(id));
  }

  async existsReadable(e: Entity): Promise<void> {
    this.valid(e);

    if (!(await this.readableExists(e.id))) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  assertDefinition(definition: Definition, kind: Definition["kind"]): void {
    this.#registry.assert(definition, kind);
  }

  tenantDefinitions(): readonly Definition[] {
    return this.#registry.definitionsInOrder();
  }

  get definitions(): Registry {
    return this.#registry;
  }
}
