import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type { Component, Definition, Relationship, Tag } from "./definition";
import { InvariantError } from "./errors";
import type { QueryId } from "./query";
import type { ReadSessionEntity, SessionEndpoint } from "./session-entity";
import { SessionImpl } from "./session-impl";
import { sessionInternals, type SessionInternals } from "./session-internals";
import { membershipAdminFor } from "./session-membership";
import type {
  ReadSession,
  Session,
  SessionCreateOptions,
  SessionCreatePathOptions,
  SessionLoadOptions,
  SessionLookupRequest,
  SessionOptions,
} from "./session-types";
import type { EntityHistoryReadOptions, Transaction } from "./transaction";
import { unwrapHandle } from "./transaction-capability";
import { internalStateOf, internalStorageOf } from "./transaction-internals";

export type {
  ReadSession,
  ReadSessionEntity,
  Session,
  SessionCreateOptions,
  SessionCreatePathOptions,
  SessionEndpoint,
  SessionEntity,
  SessionLoadOptions,
  SessionLookupRequest,
  SessionOptions,
} from "./session-types";

function unwrapRawTx(handle: object): Transaction {
  const tx = unwrapHandle(handle);

  if (!tx) {
    throw new InvariantError("invalid transaction capability");
  }

  return tx;
}

/**
 * Whether the attempt behind a guard transaction created the entity itself. Only the command's
 * own writes can answer yes: no other transaction can see an entity before it commits.
 */
export function createdThisAttempt(handle: object, id: EntityId): boolean {
  return internalStateOf(unwrapRawTx(handle)).isCreated(
    entityIdSchema.parse(id),
  );
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) {
    return false;
  }

  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function wrapExtensionValue(tx: Transaction, value: unknown): unknown {
  if (typeof value === "function") {
    return (...args: unknown[]) =>
      tx.run(async () => Reflect.apply(value, undefined, args) as unknown);
  }

  if (isPlainRecord(value)) {
    return Object.freeze(
      Object.fromEntries(
        Object.entries(value).map(([key, member]) => [
          key,
          typeof member === "function"
            ? (...args: unknown[]) =>
                tx.run(
                  async () => Reflect.apply(member, value, args) as unknown,
                )
            : wrapExtensionValue(tx, member),
        ]),
      ),
    );
  }

  return value;
}

function readWrappedExtension<T>(tx: Transaction, name: string): T | undefined {
  const extensions = internalStorageOf(tx).capabilities.extensions;

  if (!extensions || !Object.prototype.hasOwnProperty.call(extensions, name)) {
    return undefined;
  }

  const ext = extensions[name];
  return ext === undefined ? undefined : (wrapExtensionValue(tx, ext) as T);
}

/**
 * The terminal flush of a command: write what the command left staged. A failure the command
 * swallowed earlier surfaces as itself (its class and code), not as the generic "transaction
 * failed" every later call on a poisoned attempt gets.
 */
export async function flushCommandSession(
  handle: object,
  session: Session,
): Promise<void> {
  unwrapRawTx(handle).rethrowFailure();
  await session.flush();
}

/**
 * Create a transaction-scoped mini-world `Session` holding an Identity Map
 * and dirty mutation buffer that validates guards and flushes batched SQL.
 */
export function createSession(
  handle: object,
  options: SessionOptions = {},
): Session {
  const tx = unwrapRawTx(handle);
  const impl = new SessionImpl(tx, false, options.observers);
  const session: Session = Object.freeze({
    create: ((opts?: SessionCreateOptions | SessionCreatePathOptions) =>
      impl.create(opts as SessionCreateOptions)) as Session["create"],
    lookup: (path: string, opts?: SessionLookupRequest) =>
      impl.lookup(path, opts),
    matchTargets: (
      id: EntityId,
      tag: Tag,
      relationship: Relationship,
      requiredTag?: Tag,
    ) => impl.matchTargets(id, tag, relationship, requiredTag),
    queryPairs: <T>(component: Component<T>) => impl.queryPairs(component),
    load: (id: EntityId, opts?: SessionLoadOptions) => impl.load(id, opts),
    tryLoad: (id: EntityId, opts?: SessionLoadOptions) =>
      impl.tryLoad(id, opts),
    loadMany: (ids: readonly EntityId[], opts?: SessionLoadOptions) =>
      impl.loadMany(ids, opts),
    ref: (id: EntityId) => impl.ref(id),
    flush: () => impl.flush(),
    query: (terms?: readonly QueryId[]) => impl.query(terms),
    pair: (definition: Definition, target: SessionEndpoint) =>
      impl.pair(definition, target),
    history: (target: SessionEndpoint, opts?: EntityHistoryReadOptions) =>
      impl.history(target, opts),
    entityExists: (id: EntityId) => impl.entityExists(id),
    hasResourceAccess: (id: EntityId, permission: string) =>
      impl.hasResourceAccess(id, permission),
    hasOperationAccess: (permission: string, feature: string) =>
      impl.hasOperationAccess(permission, feature),
    projectionRevision: (cacheFlag: string, view?: string) =>
      impl.projectionRevision(cacheFlag, view),
    lockEntities: (entities: readonly SessionEndpoint[]) =>
      impl.lockEntities(entities),
    enqueue: (event: Readonly<{ name: string; payload: unknown }>) =>
      impl.enqueue(event),
    publishView: (view: string, value: unknown) =>
      impl.publishView(view, value),
    invalidateVisibility: () => impl.invalidateVisibility(),
    [sessionInternals]: {
      rows: impl.rows.bind(impl),
      match: impl.match.bind(impl),
      membershipAdmin: () => membershipAdminFor(tx, () => impl.flush()),
      extension: <T>(name: string) => readWrappedExtension<T>(tx, name),
    } satisfies SessionInternals,
  });
  impl.bind(session);
  return session;
}

/** Create a read-only `Session` facade bound to an active read transaction. */
export function createReadSession(handle: object): ReadSession {
  const tx = unwrapRawTx(handle);
  const impl = new SessionImpl(tx, true);
  return Object.freeze({
    load: async (id: EntityId, opts?: SessionLoadOptions) => {
      await impl.load(id, opts);
      return impl.readHandle(entityIdSchema.parse(id));
    },
    tryLoad: async (id: EntityId, opts?: SessionLoadOptions) => {
      const found = await impl.tryLoad(id, opts);
      return found ? impl.readHandle(found.id) : undefined;
    },
    loadMany: async (ids: readonly EntityId[], opts?: SessionLoadOptions) => {
      const loaded = await impl.loadMany(ids, opts);
      const out = new Map<EntityId, ReadSessionEntity>();

      for (const [key] of loaded) {
        out.set(key, impl.readHandle(key));
      }

      return out;
    },
    ref: async (id: EntityId) => impl.readHandle((await impl.ref(id)).id),
    lookup: async (path: string, opts?: SessionLookupRequest) => {
      const found = await impl.lookup(path, opts);
      return found ? impl.readHandle(found.id) : undefined;
    },
    matchTargets: async (
      id: EntityId,
      tag: Tag,
      relationship: Relationship,
      requiredTag?: Tag,
    ) =>
      (await impl.matchTargets(id, tag, relationship, requiredTag)).map(
        (entity) => impl.readHandle(entity.id),
      ),
    queryPairs: async <T>(component: Component<T>) =>
      (await impl.queryPairs(component)).map((row) => ({
        source: impl.readHandle(row.source.id),
        target: impl.readHandle(row.target.id),
        value: row.value,
      })),
    query: (terms?: readonly QueryId[]) => impl.query(terms),
    pair: (definition: Definition, target: SessionEndpoint) =>
      impl.pair(definition, target),
    history: (target: SessionEndpoint, opts?: EntityHistoryReadOptions) =>
      impl.history(target, opts),
    entityExists: (id: EntityId) => impl.entityExists(id),
    hasResourceAccess: (id: EntityId, permission: string) =>
      impl.hasResourceAccess(id, permission),
    hasOperationAccess: (permission: string, feature: string) =>
      impl.hasOperationAccess(permission, feature),
    projectionRevision: (cacheFlag: string, view?: string) =>
      impl.projectionRevision(cacheFlag, view),
    [sessionInternals]: {
      rows: impl.rows.bind(impl),
      match: impl.match.bind(impl),
      extension: <T>(name: string) => readWrappedExtension<T>(tx, name),
    } satisfies SessionInternals,
  });
}
