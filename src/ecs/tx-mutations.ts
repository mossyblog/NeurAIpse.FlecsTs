import type { VerifiedTenantContext } from "../contracts/context";
import type { CommandEffectsCollector } from "./command-effects";
import { bumpVisibility } from "./effect-ops";
import type { Entity } from "./entity";
import { InvariantError } from "./errors";
import type { Guard, Mutation } from "./mutation";
import { observerDepthLimit } from "./observer";
import type { EcsEvent, ObserverDispatch } from "./observer";
import type { QueryId } from "./query";
import type { StorageReadGateway } from "./read-gateway";
import type { Registry } from "./registry";
import type { TxStateStore } from "./state-store";
import { span } from "./telemetry";
import type { Transaction, TransactionInit } from "./transaction";
import { guardCapability } from "./transaction-capability";
import { internalStorageOf } from "./transaction-internals";

/** Upper bound on writes merged when the outermost deferral scope ends. */
const maxDeferredMerges = 10_000;

type DeferredScope = "system";

/**
 * Manages system-stage deferral scopes for `Transaction` (ecs-core.md D4).
 * Writes issued while a scope is open or merging are queued and drained in issue order.
 */
export class TxDeferralQueue {
  readonly #scopes: DeferredScope[] = [];
  #deferred: (() => Promise<void>)[] = [];
  #merging = false;

  /** Whether any deferral scope has not been closed yet. */
  get hasOpenScopes(): boolean {
    return this.#scopes.length > 0;
  }

  /** Discard queued writes when the owning transaction closes. */
  clear(): void {
    this.#deferred = [];
  }

  /** Enter a deferral scope after verifying the transaction is writable. */
  begin(scope: DeferredScope, checkWritable: () => void): void {
    checkWritable();

    if (this.#merging) {
      throw new InvariantError("deferral merge in progress");
    }

    this.#scopes.push(scope);
  }

  /** Close a deferral scope and drain queued writes when the outermost scope finishes. */
  async end(scope: DeferredScope, check: () => void): Promise<void> {
    if (this.#scopes.at(-1) !== scope) {
      throw new InvariantError("unbalanced deferral scope");
    }

    this.#scopes.pop();

    if (this.#scopes.length) {
      return;
    }

    this.#merging = true;

    try {
      let merged = 0;

      for (const write of this.#deferred) {
        if (++merged > maxDeferredMerges) {
          throw new InvariantError(
            `deferral merge exceeded ${maxDeferredMerges} writes; a write is re-queuing itself`,
          );
        }

        check();
        await write();
      }
    } finally {
      this.#deferred = [];
      this.#merging = false;
    }
  }

  /** Queue `write` while deferring/merging, or execute it immediately otherwise. */
  async enqueueOrRun(write: () => Promise<void>): Promise<void> {
    if (this.#merging || this.#scopes.length) {
      this.#deferred.push(write);
    } else {
      await write();
    }
  }
}

/**
 * Tracks observer dispatch and enforces the attempt-wide observer recursion limit (ecs-core.md D3b).
 */
export class TxObserverGate {
  #deliveryDepth = 0;
  readonly #observers?: ObserverDispatch;

  constructor(observers?: ObserverDispatch) {
    this.#observers = observers;
  }

  /** Whether any registered observer cares about `(event, id)`. */
  observes(event: EcsEvent, id?: QueryId): boolean {
    return this.#observers?.interested(event, id) ?? false;
  }

  /** Deliver an event to interested observers under the recursion bound. */
  async notify(
    tx: Transaction,
    event: EcsEvent,
    id: QueryId | undefined,
    entity: Entity,
    payload?: unknown,
  ): Promise<void> {
    if (this.#observers?.interested(event, id)) {
      tx.valid(entity);
      const dispatch = this.#observers;
      await this.delivering(() =>
        dispatch.notify(tx, event, id, entity, payload),
      );
    }
  }

  /** Run one observer delivery counted against the attempt's nesting cap. */
  async delivering<T>(work: () => Promise<T>): Promise<T> {
    if (this.#deliveryDepth >= observerDepthLimit) {
      throw new InvariantError("observer recursion limit exceeded");
    }

    this.#deliveryDepth += 1;

    try {
      return await work();
    } finally {
      this.#deliveryDepth -= 1;
    }
  }
}

/** Run every policy guard for `mutation` using a shared-state read-only guard reader. */
export async function runTransactionGuards(params: {
  tx: Transaction;
  registry: Registry;
  context: VerifiedTenantContext;
  guards: readonly Guard[];
  state: TxStateStore;
  reads: StorageReadGateway;
  effects: CommandEffectsCollector;
  mutation: Mutation;
  createReader: (init: TransactionInit) => Transaction;
}): Promise<void> {
  const { tx, registry, context, guards, state, reads, effects, mutation } =
    params;
  Object.freeze(mutation);

  for (const guard of guards) {
    await span("guard", "validate mutation", async () => {
      const reader = params.createReader({
        storage: internalStorageOf(tx),
        registry,
        context,
        guards: [],
        access: {
          requirePublication: (view) => tx.requirePublication(view),
          requireVisibilityInvalidation: () =>
            effects.requireVisibilityInvalidation(),
        },
        state,
        reads,
      });

      try {
        await guard(context, mutation, guardCapability(reader));
        await reader.finish();
      } finally {
        reader.close();
      }
    });
    tx.check();
  }

  if (effects.invalidationRequired) {
    await bumpVisibility(tx);
  }
}
