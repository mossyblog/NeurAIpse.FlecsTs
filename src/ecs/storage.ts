import type { EntityId, VerifiedTenantContext } from "../contracts/context";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryOptions,
  StorageQueryRow,
  StorageQueryTerm,
} from "./query-storage";
import type { StreamJournal } from "./stream";

/** A transaction is scoped to context. All reads see its earlier writes. The
 * adapter must isolate tenants (including both edge endpoints), and protect
 * every read used by a decision against concurrent invalidation, e.g. via
 * serializable transactions or appropriate locks/version checks. Conflicts must
 * reject, never silently commit a stale decision. Writes commit atomically;
 * any callback or commit failure rolls back all writes. No operation may escape
 * the transaction callback. Authentication and resource authorisation are not
 * supplied by this interface. */
export type StorageTypeEntry =
  | Readonly<{
      kind: "tag" | "component" | "relationship" | "componentPair";
      name: string;
      target?: EntityId;
    }>
  | Readonly<{ kind: "name" }>;

export type EntityHistoryOp =
  | Readonly<{ op: "create" }>
  | Readonly<{
      op: "setName";
      before: string | null;
      after: string | null;
    }>
  | Readonly<{ op: "addTag"; name: string }>
  | Readonly<{ op: "removeTag"; name: string }>
  | Readonly<{
      op: "setComponent";
      name: string;
      before?: unknown;
      after: unknown;
    }>
  | Readonly<{ op: "removeComponent"; name: string; before?: unknown }>
  | Readonly<{ op: "addEdge"; relationship: string; target: EntityId }>
  | Readonly<{ op: "removeEdge"; relationship: string; target: EntityId }>
  | Readonly<{
      op: "setPair";
      name: string;
      target: EntityId;
      before?: unknown;
      after: unknown;
    }>
  | Readonly<{
      op: "removePair";
      name: string;
      target: EntityId;
      before?: unknown;
    }>
  | Readonly<{ op: "archive" }>
  | Readonly<{ op: "restore" }>
  | Readonly<{ op: "destruct" }>;

export type EntityHistoryWrite = Readonly<{
  entityId: EntityId;
  txId: string;
  command?: string;
  ops: readonly EntityHistoryOp[];
  forceSnapshot?: boolean;
  checkpointEvery?: number;
  snapshotOverride?: Readonly<Record<string, unknown>>;
}>;

export type EntityHistoryEntry = Readonly<{
  id: string;
  entityId: EntityId;
  txId: string;
  actorId: EntityId;
  command?: string;
  sequence: number;
  ops: readonly EntityHistoryOp[];
  snapshot?: Readonly<Record<string, unknown>>;
  createdAt: string;
}>;

export type HydratedEntitySnapshot = Readonly<{
  id: EntityId;
  name: string | null;
  parentId: EntityId | null;
  archivedAt: string | null;
  tags: readonly string[];
  components: Readonly<Record<string, unknown>>;
  edges: Readonly<Record<string, readonly EntityId[]>>;
  ambiguousIsA?: boolean;
}>;

export type StorageFlushBatch = Readonly<{
  createEntities?: readonly Readonly<{
    id: EntityId;
    name: string | null;
    parentId: EntityId | null;
  }>[];
  renames?: readonly Readonly<{ id: EntityId; name: string | null }>[];
  archives?: readonly EntityId[];
  restores?: readonly EntityId[];
  addTags?: readonly Readonly<{ entityId: EntityId; name: string }>[];
  removeTags?: readonly Readonly<{ entityId: EntityId; name: string }>[];
  setComponents?: readonly Readonly<{
    entityId: EntityId;
    name: string;
    value: unknown;
  }>[];
  /** Insert-if-absent component defaults (`add(component)`); a present value is kept. */
  initializeComponents?: readonly Readonly<{
    entityId: EntityId;
    name: string;
    value: unknown;
  }>[];
  removeComponents?: readonly Readonly<{ entityId: EntityId; name: string }>[];
  /** Pair-component rows to upsert; applied after `removePairs`, so a remove-then-set ends set. */
  setPairs?: readonly Readonly<{
    source: EntityId;
    component: string;
    target: EntityId;
    value: unknown;
  }>[];
  removePairs?: readonly Readonly<{
    source: EntityId;
    component: string;
    target: EntityId;
  }>[];
  addEdges?: readonly Readonly<{
    source: EntityId;
    relationship: string;
    target: EntityId;
  }>[];
  removeEdges?: readonly Readonly<{
    source: EntityId;
    relationship: string;
    target: EntityId;
  }>[];
}>;

/**
 * What a flush actually changed, as decided by storage (never guessed by the caller). A row that
 * already existed (a lost race, a repeated add) is absent from the matching list, and an archive
 * or restore that found the entity already in the target state is absent from its list.
 * A ChildOf edge in `addEdges` is reported when the entity's parent really changed.
 */
export type StorageFlushResult = Readonly<{
  addedTags: readonly Readonly<{ entityId: EntityId; name: string }>[];
  initializedComponents: readonly Readonly<{
    entityId: EntityId;
    name: string;
  }>[];
  addedEdges: readonly Readonly<{
    source: EntityId;
    relationship: string;
    target: EntityId;
  }>[];
  archived: readonly EntityId[];
  restored: readonly EntityId[];
}>;

/**
 * Membership provisioning (security module, spec §5.5): the only runtime path that changes who may
 * enter a tenant. Platform only, offered to a command's `execute` and nowhere else, and gated by
 * storage itself on the CALLER being an active Superuser in this tenant; a refusal is an
 * `AccessError("forbidden")`. The tenant is the transaction's, never an argument.
 */
export type MembershipAdmin = Readonly<{
  /** Admit `actor` as a managed member. `false` when a membership already exists: it is never changed. */
  add(actor: string): Promise<boolean>;
  /** Remove `actor`'s membership (never the caller's own). `false` when the actor had none. */
  remove(actor: string): Promise<boolean>;
  /** The actors that currently satisfy the Superuser predicate in this tenant, ascending. */
  superuserActors(): Promise<readonly string[]>;
}>;

/** Optional features an adapter declares once; absence is a hard error for callers that need one. */
export type StorageCapabilities = Readonly<{
  /** Grant checks are pushed into the query SQL; otherwise a JS row filter is applied. */
  sqlGrantFiltering?: true;
  /** Per-view stream journal (publish, replay, cursors, visibility revision). */
  streamJournal?: StreamJournal;
  /** Persist an event within this same transaction. */
  durableEvents?: Readonly<{
    enqueue(
      event: Readonly<{ id: EntityId; name: string; payload: unknown }>,
    ): Promise<void>;
  }>;
  /** Tenant feature flags (e.g. whether a protected projection's cache is enabled). */
  featureFlags?: Readonly<{ featureEnabled(name: string): Promise<boolean> }>;
  /** Ask the active policy scope whether it grants a separate operation. */
  operationAccess?: Readonly<{
    hasOperationAccess(permission: string, feature: string): Promise<boolean>;
  }>;
  /** Platform-only membership provisioning; present only in a command's execute scope. */
  membershipAdmin?: MembershipAdmin;
  /** Named, transaction-scoped host storage extensions. Each method is lifetime-guarded by the adapter. */
  extensions?: Readonly<Record<string, unknown>>;
}>;

/**
 * The required core every adapter implements, plus `capabilities` declaring the optional
 * features. `assertStorageContract` rejects an adapter missing any core member, so nothing in the
 * engine falls back silently (ecs-core D8).
 */
export interface StorageTransaction {
  readonly capabilities: StorageCapabilities;
  lockEntities(ids: readonly EntityId[]): Promise<boolean>;
  matchTargets(
    id: EntityId,
    tags: readonly string[],
    relationship: string,
  ): Promise<EntityId[]>;
  initializeComponent(
    id: EntityId,
    component: string,
    value: unknown,
  ): Promise<boolean>;
  initializePair(
    source: EntityId,
    component: string,
    target: EntityId,
    value: unknown,
  ): Promise<boolean>;
  query(
    terms: readonly StorageQueryTerm[],
    grouped: boolean,
    subject?: EntityId,
    options?: StorageQueryOptions,
  ): Promise<StorageQueryRow[]>;
  aggregateQuery(
    terms: readonly StorageQueryTerm[],
    spec: StorageQueryAggregateSpec,
    subject?: EntityId,
    options?: StorageQueryOptions,
  ): Promise<StorageQueryAggregateResult>;
  queryPairs(
    component: string,
    affected?: readonly EntityId[],
  ): Promise<{ source: EntityId; target: EntityId; value: unknown }[]>;
  setPair(
    source: EntityId,
    component: string,
    target: EntityId,
    value: unknown,
  ): Promise<void>;
  getPair(
    source: EntityId,
    component: string,
    target: EntityId,
  ): Promise<unknown | undefined>;
  removePair(
    source: EntityId,
    component: string,
    target: EntityId,
  ): Promise<void>;
  pairTargets(source: EntityId, component: string): Promise<EntityId[]>;
  /** Enumerate direct physical IDs for type inspection. */
  typeEntries(id: EntityId): Promise<StorageTypeEntry[]>;
  /** Check an actor grant for a resource in the current transaction. */
  hasResourceAccess(id: EntityId, permission: string): Promise<boolean>;
  /**
   * Create a tenant-scoped entity.
   * @param id - Optional caller-supplied entity UUID for pre-staged creation.
   * @returns A promise resolving to its identity.
   */
  createEntity(id?: EntityId): Promise<EntityId>;
  /** Batch-hydrate entity metadata, tags, requested components, and relationships in one query. */
  loadEntities(
    ids: readonly EntityId[],
    options?: Readonly<{
      components?: readonly string[];
      relationships?: readonly string[];
    }>,
  ): Promise<HydratedEntitySnapshot[]>;
  /**
   * Apply dirty entity creations, tags, component writes, and edges in batched writes, reporting
   * which inserts and archive/restore transitions actually changed state.
   */
  flushBatch(batch: StorageFlushBatch): Promise<StorageFlushResult>;
  /** Allocate a named identity in its immediate parent scope, or reuse it. */
  createNamedEntity(
    name: string,
    parent?: EntityId,
  ): Promise<{ id: EntityId; created: boolean }>;
  findNamedEntity(
    name: string,
    parent?: EntityId,
  ): Promise<EntityId | undefined>;
  setEntityName(id: EntityId, name: string | null): Promise<void>;
  getEntityName(id: EntityId): Promise<string | undefined>;
  childIds(parent: EntityId): Promise<EntityId[]>;
  /** Delete an entity atomically, rejecting if an unguarded descendant would be deleted. */
  deleteEntity(id: EntityId, guarded: readonly EntityId[]): Promise<void>;
  /** Soft-delete an entity by setting an archival timestamp if not yet archived. */
  archiveEntity(id: EntityId): Promise<boolean>;
  /** Restore an archived entity by clearing its archival timestamp. */
  restoreEntity(id: EntityId): Promise<boolean>;
  /** Check whether an entity is currently archived. */
  isArchived(id: EntityId): Promise<boolean>;
  /** Persist transaction-level audit ops and optional checkpoint snapshots. */
  recordHistory(entries: readonly EntityHistoryWrite[]): Promise<void>;
  /** Read immutable audit history entries for an entity, newest first. */
  readHistory(
    entityId: EntityId,
    options?: Readonly<{ limit?: number; beforeSequence?: number }>,
  ): Promise<EntityHistoryEntry[]>;
  /**
   * Check whether an entity exists in the tenant.
   * @param id - Entity identity.
   * @returns A promise resolving to whether the entity exists.
   */
  entityExists(id: EntityId): Promise<boolean>;
  /**
   * Add an entity tag.
   * @param id - Entity identity.
   * @param tag - Tag name.
   * @returns Whether this operation inserted the tag.
   */
  addTag(id: EntityId, tag: string): Promise<boolean>;
  /**
   * Check an entity tag.
   * @param id - Entity identity.
   * @param tag - Tag name.
   * @returns A promise resolving to whether the tag exists.
   */
  hasTag(id: EntityId, tag: string): Promise<boolean>;
  /**
   * Remove an entity tag.
   * @param id - Entity identity.
   * @param tag - Tag name.
   * @returns A promise resolving when the tag is removed.
   */
  removeTag(id: EntityId, tag: string): Promise<void>;
  /**
   * Store a component value.
   * @param id - Entity identity.
   * @param component - Component name.
   * @param value - Value to store.
   * @returns A promise resolving when the value is stored.
   */
  setComponent(id: EntityId, component: string, value: unknown): Promise<void>;
  /**
   * Read a component value.
   * @param id - Entity identity.
   * @param component - Component name.
   * @returns A promise resolving to the value, or undefined if absent.
   */
  getComponent(id: EntityId, component: string): Promise<unknown | undefined>;
  /**
   * Remove a component.
   * @param id - Entity identity.
   * @param component - Component name.
   * @returns A promise resolving when the component is removed.
   */
  removeComponent(id: EntityId, component: string): Promise<void>;
  /**
   * Add an entity relationship.
   * @param source - Source entity identity.
   * @param relationship - Relationship name.
   * @param target - Target entity identity.
   * @returns A promise resolving when the edge is added.
   */
  addEdge(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): Promise<void>;
  /**
   * Remove an entity relationship.
   * @param source - Source entity identity.
   * @param relationship - Relationship name.
   * @param target - Target entity identity.
   * @returns A promise resolving when the edge is removed.
   */
  removeEdge(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): Promise<void>;
  /**
   * Check an entity relationship.
   * @param source - Source entity identity.
   * @param relationship - Relationship name.
   * @param target - Target entity identity.
   * @returns A promise resolving to whether the edge exists.
   */
  hasEdge(
    source: EntityId,
    relationship: string,
    target: EntityId,
  ): Promise<boolean>;
  /**
   * List entity relationship targets.
   * @param source - Source entity identity.
   * @param relationship - Relationship name.
   * @returns A promise resolving to the target identities.
   */
  targets(source: EntityId, relationship: string): Promise<EntityId[]>;
}

export type TransactionIsolation =
  | "read_only"
  | "repeatable_read"
  | "read_committed"
  | "serializable";

export type CommandResult<T = unknown> = Readonly<{
  id: string;
  payload: T;
}>;

export interface StorageAdapter {
  /**
   * Run work in an isolated storage transaction.
   * @param context - Verified tenant and actor.
   * @param callback - Work to run with scoped storage.
   * @returns A promise resolving to the callback result after commit.
   */
  transaction<T>(
    context: VerifiedTenantContext,
    callback: (tx: StorageTransaction) => Promise<T>,
    options?: Readonly<{ isolation?: TransactionIsolation }>,
  ): Promise<T>;
}

/**
 * Settings for an authorized, idempotent command: the one shape every layer (engine, runtime,
 * storage adapters, receipts) passes around.
 * @typeParam Read - Read-only handle the input and result checks receive.
 * @typeParam Payload - Structured result payload type seen by `checkResult`.
 */
export type CommandOptions<Read = StorageTransaction, Payload = unknown> = {
  permission: string;
  feature: string;
  command: string;
  key: string;
  input: unknown;
  isolation?: Extract<TransactionIsolation, "read_committed" | "serializable">;
  allowDestructedResult?: boolean;
  checkInput: (tx: Read) => Promise<boolean>;
  checkResult: (
    tx: Read,
    id: string,
    payload?: Payload,
    attempt?: CommandAttempt,
  ) => Promise<boolean>;
};

/**
 * `CommandOptions` plus what only the engine decides about a command, never the slice that issues it.
 * @internal `provisionsMembership` is set by the engine for commands issued by the slice that declares
 * `provisionsMembership` (the security slice); storage gives only those commands' execute scope the
 * `membershipAdmin` capability (spec §5.5). A slice's own `CommandOptions` can never carry it.
 */
export type StorageCommandOptions<
  Read = StorageTransaction,
  Payload = unknown,
> = CommandOptions<Read, Payload> & Readonly<{ provisionsMembership?: true }>;

/**
 * What the runtime knows about the attempt that produced the result being checked. The runtime
 * always supplies it; `destructed` is empty when `execute` did not run (a receipt replay).
 * Adapters that check a result themselves omit it.
 */
export type CommandAttempt = Readonly<{
  /** Entities the attempt deleted. */
  destructed: ReadonlySet<string>;
}>;

export type AuthenticateOptions = Readonly<{
  bypassCache?: boolean;
}>;

/** Internal persistence contract for feature-gated, idempotent operations. */
export interface PolicyStorage extends StorageAdapter {
  bindManagedPolicy?(
    resolve: (
      context: VerifiedTenantContext,
      storage: StorageTransaction,
      permission: string,
    ) => Promise<boolean>,
  ): void;
  authenticate(
    credential: string,
    tenant: string,
    options?: AuthenticateOptions,
  ): Promise<VerifiedTenantContext>;
  featureRead<T>(
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
    callback: (tx: StorageTransaction) => Promise<T>,
    options?: Readonly<{ readOnly?: boolean }>,
  ): Promise<T>;
  command<R extends string | CommandResult<unknown>>(
    context: VerifiedTenantContext,
    options: StorageCommandOptions,
    execute: (tx: StorageTransaction) => Promise<R>,
  ): Promise<R>;
}
