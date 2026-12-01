import type { VerifiedTenantContext } from "../contracts/context";
import type { CommandEffectsCollector } from "./command-effects";
import type { Guard } from "./mutation";
import type { ObserverDispatch } from "./observer";
import type { StorageReadGateway } from "./read-gateway";
import type { Registry } from "./registry";
import type { TxStateStore } from "./state-store";
import type { StorageTransaction } from "./storage";
import type { Transaction } from "./transaction";
import type { TxEntityScope } from "./tx-entities";
import type { HistoryBuffer, SnapshotConfig } from "./tx-history";

/** Internal collaborators shared between `TransactionReadBase` and `Transaction`. */
export type BaseCollaborators = Readonly<{
  registry: Registry;
  context: VerifiedTenantContext;
  state: TxStateStore;
  reads: StorageReadGateway;
  effects: CommandEffectsCollector;
  entities: TxEntityScope;
  history: HistoryBuffer;
}>;

/** Public command capability; lifecycle and internal dispatch are not exposed. */
export type CommandTransaction = Pick<
  Transaction,
  | "entity"
  | "getScope"
  | "getPath"
  | "setScope"
  | "lookup"
  | "entityExists"
  | "hasResourceAccess"
  | "enqueue"
  | "publishView"
  | "requirePublication"
  | "requireVisibilityInvalidation"
  | "invalidateVisibility"
  | "projectionRevision"
  | "hasOperationAccess"
  | "entityById"
  | "history"
  | "query"
  | "lockEntities"
  | "pair"
  | "queryPairs"
  | "matchTargets"
>;

/** What a `Transaction` is built over. */
export type TransactionInit = Readonly<{
  storage: StorageTransaction;
  registry: Registry;
  context: VerifiedTenantContext;
  guards: readonly Guard[];
  observers?: ObserverDispatch;
  access?: Readonly<{
    requirePublication?: (view: string) => void;
    requireVisibilityInvalidation?: () => void;
  }>;
  state?: TxStateStore;
  reads?: StorageReadGateway;
  parent?: Transaction;
  command?: string;
  snapshots?: SnapshotConfig;
}>;
