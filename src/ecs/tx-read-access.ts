import type { EntityId } from "../contracts/context";
import { InvariantError } from "./errors";
import type { HistoryComponentFilter } from "./history-read";
import type { InheritanceGraph } from "./inheritance";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalStorageOf } from "./transaction-internals";
import type { QueryScope } from "./tx-query";
import type { TransactionInit } from "./tx-types";

/**
 * Manages read-only child views, row filters, SQL grant push-down, and history component filters
 * for a `Transaction` (ecs-core.md D7).
 */
export class TxReadAccess {
  #rowFilter?: (id: EntityId) => Promise<boolean>;
  #historyComponentFilter?: HistoryComponentFilter;
  #grantPermission?: string;
  readonly #parent?: Transaction;
  readonly #readViews: Transaction[] = [];

  constructor(parent?: Transaction) {
    this.#parent = parent;
  }

  checkParent(): void {
    this.#parent?.check();
  }

  closeViews(): void {
    for (const view of this.#readViews) {
      view.close();
    }

    this.#readViews.length = 0;
  }

  registerReadOnlyView(
    viewInit: TransactionInit,
    createView: (init: TransactionInit) => Transaction,
  ): Transaction {
    const view = createView(viewInit);
    this.#readViews.push(view);
    return view;
  }

  restrictRows(
    state: TxStateStore,
    filter: (id: EntityId) => Promise<boolean>,
  ): void {
    if (this.#rowFilter) {
      throw new InvariantError("row filter already set");
    }

    this.#rowFilter = filter;
    state.forgetReadability();
  }

  restrictGrantPermission(
    tx: Transaction,
    state: TxStateStore,
    permission: string,
    fallbackFilter: (id: EntityId) => Promise<boolean>,
  ): boolean {
    this.restrictRows(state, fallbackFilter);
    const pushedDown =
      internalStorageOf(tx).capabilities.sqlGrantFiltering === true;

    if (pushedDown) {
      this.#grantPermission = permission;
    }

    return pushedDown;
  }

  hasRowFilter(): boolean {
    return (
      this.#rowFilter !== undefined || (this.#parent?.hasRowFilter() ?? false)
    );
  }

  async mayReadSource(id: EntityId): Promise<boolean> {
    if (this.#parent) {
      return this.#parent.mayReadSource(id);
    }

    return !this.#rowFilter || (await this.#rowFilter(id));
  }

  async readableIds(ids: readonly EntityId[]): Promise<EntityId[]> {
    const readable: EntityId[] = [];

    for (const id of ids) {
      if (await this.mayReadSource(id)) {
        readable.push(id);
      }
    }

    return readable;
  }

  isaGraph(tx: Transaction): InheritanceGraph {
    return {
      bases: (id) => tx.txTargets(id, tx.definitions.isA.name),
      readable: (id) => this.mayReadSource(id),
    };
  }

  restrictHistoryComponents(filter: HistoryComponentFilter): void {
    if (this.#historyComponentFilter) {
      throw new InvariantError("history component filter already set");
    }

    this.#historyComponentFilter = filter;
  }

  historyFilter(): HistoryComponentFilter | undefined {
    return this.#historyComponentFilter ?? this.#parent?.historyFilter();
  }

  queryScope(): QueryScope {
    if (this.#parent) {
      return this.#parent.queryScope();
    }

    return {
      rowFilter: this.#rowFilter,
      grantPermission: this.#grantPermission,
    };
  }
}
