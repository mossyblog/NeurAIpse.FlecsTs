import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type {
  Component,
  EntityHistoryEntry,
  Guard,
  Mutation,
  PolicyStorage,
  Relationship,
  SessionObservation,
  SliceContext,
  Tag,
} from "../src";
import {
  createEcsEngine,
  defineSlice,
  OnAdd,
  OnRemove,
  OnSet,
  Registry,
} from "../src";
import type { Workspace } from "../src/ecs/engine";
import type { Observation } from "../src/ecs/observer";
import type { QueryId } from "../src/ecs/query";
import type { GuardTransaction } from "../src/ecs/read-transaction";
import { createPolicyEcs } from "../src/ecs/runtime";
import { createReadSession } from "../src/ecs/session";
import type { CommandResult } from "../src/ecs/storage";
import type { Transaction } from "../src/ecs/transaction";
import { unwrapCapability } from "../src/ecs/transaction-capability";
import {
  SessionLike,
  SessionOps,
  SessionReader,
  TxLike,
  TxOps,
  TxReader,
} from "./ecs-characterization-ops";
import { memoryCommand } from "../src/testing/memory";
import { Double } from "./ecs-tx-double";
/**
 * The characterization suite drives the SAME case library through two write
 * front-ends (`transaction`: createPolicyEcs command + `Transaction`;
 * `session`: createEcsEngine + `workspace.command` + `Session`) over two
 * stores (`double`: tests/ecs-tx-double.ts; `pg`: Postgres). Everything a case
 * may do is expressed through `Ops` (inside a command) and `Reader` (after
 * commit), so each rule is written once.
 */

export type Id = string;
export type FrontKind = "transaction" | "session";
export type StoreKind = "double" | "pg";
export type VariantKey = `${FrontKind}/${StoreKind}`;

/** Raised when a store variant cannot support a case; the case must name a `skip` for it. */
export class StoreGap extends Error {
  constructor(capability: string) {
    super(`store lacks ${capability}`);
    this.name = "StoreGap";
  }
}

const meta = { description: "test value", secondUse: "another test value" };

/** Vocabulary shared by every front-end; registered once per world. */
export function registerVocabulary(registry: Registry) {
  const Count = registry.component("Count", z.number().default(0), meta);
  const Label = registry.component("Label", z.string(), meta);
  const Rating = registry.component("Rating", z.number(), meta);
  const Inh = registry.component("Inh", z.string(), meta);
  const Base = registry.tag("Base");
  registry.setInheritance(Inh, "inherit");
  return {
    A: registry.tag("A"),
    B: registry.tag("B"),
    Marked: registry.tag("Marked"),
    Trigger: registry.tag("Trigger"),
    Base,
    Count,
    Label,
    Rating,
    Inh,
    Link: registry.relationship("Link"),
    ChildOf: registry.childOf,
    IsA: registry.isA,
  };
}

export type Defs = ReturnType<typeof registerVocabulary>;

export type GuardRecord = Readonly<{
  type: string;
  entity?: Id;
  def?: string;
  target?: Id;
  name?: string | null;
}>;

export type EventRecord = Readonly<{
  observer: string;
  event: string;
  entity: Id;
  def?: string;
  target?: Id;
  payload: unknown;
  /** Storage-backed reads performed from inside the observer at delivery time. */
  live: Readonly<{
    hasA?: boolean;
    count?: unknown;
    linkTargets?: readonly Id[];
  }>;
}>;

export type ObserverName = "all" | "tagA" | "count" | "trigger" | "chain";

/** Per-case wiring that must exist before the engine/ECS is sealed. */
export type CaseSetup = Readonly<{ observers?: readonly ObserverName[] }>;

export type FrontHooks = {
  /** Runs inside every guard after it is logged; may read through the guard transaction. */
  guard?: (mutation: Readonly<Mutation>, tx: GuardTransaction) => Promise<void>;
};

export type HistoryOps = readonly Readonly<Record<string, unknown>>[];

export interface Reader {
  exists(id: Id): Promise<boolean>;
  hasTag(id: Id, tag: Tag): Promise<boolean>;
  hasEdge(id: Id, rel: Relationship, target: Id): Promise<boolean>;
  get(id: Id, component: Component): Promise<unknown>;
  getPair(id: Id, component: Component, target: Id): Promise<unknown>;
  targets(id: Id, rel: Relationship): Promise<Id[]>;
  name(id: Id): Promise<string | null>;
  isArchived(id: Id): Promise<boolean>;
  /** Newest-first history entries as stored (committed history only). */
  history(id: Id): Promise<EntityHistoryEntry[]>;
  lookup(path: string): Promise<Id | undefined>;
  count(terms: readonly QueryId[]): Promise<number>;
  /** Inherited value of `component` for each row matching `terms`, via the query path. */
  queryValues(
    terms: readonly QueryId[],
    component: Component,
  ): Promise<{ id: Id; value: unknown }[]>;
  matchTargets(
    id: Id,
    tag: Tag,
    rel: Relationship,
    required?: Tag,
  ): Promise<Id[]>;
}

export interface Ops extends Reader {
  create(options?: { name?: string; parent?: Id }): Promise<Id>;
  /** Find-or-create a (possibly nested) path such as `a::b` (D5). */
  createPath(path: string): Promise<Id>;
  setName(id: Id, name: string | null): Promise<void>;
  /** `cold` stages from a handle that has not hydrated the entity (Session `ref`). */
  addTag(id: Id, tag: Tag, options?: { cold?: boolean }): Promise<void>;
  removeTag(id: Id, tag: Tag): Promise<void>;
  /** `add(component)` with a schema default = initialize. */
  addComponent(id: Id, component: Component): Promise<void>;
  setComponent(id: Id, component: Component, value: unknown): Promise<void>;
  removeComponent(id: Id, component: Component): Promise<void>;
  setPair(
    id: Id,
    component: Component,
    target: Id,
    value: unknown,
  ): Promise<void>;
  removePair(id: Id, component: Component, target: Id): Promise<void>;
  /** `cold` stages from a handle that has not hydrated the entity (Session `ref`). */
  addEdge(
    id: Id,
    rel: Relationship,
    target: Id,
    options?: { cold?: boolean },
  ): Promise<void>;
  removeEdge(id: Id, rel: Relationship, target: Id): Promise<void>;
  archive(id: Id): Promise<void>;
  restore(id: Id): Promise<void>;
  destruct(id: Id): Promise<void>;
  lockEntities(ids: readonly Id[]): Promise<boolean>;
  /** Stage a durable event; effects are ordered with mutations (D2). */
  enqueue(name: string, payload: unknown): Promise<void>;
  /** Publish a view update; effects are ordered with mutations (D2). */
  publishView(view: string, value: unknown): Promise<void>;
  /** Merge point: Session flushes; Transaction writes are already applied. */
  flush(): Promise<void>;
  /** Run `work` as one staging scope (D4: Flecs defer_begin/defer_end is Session staging; the Session front only). */
  deferred<T>(work: () => Promise<T>): Promise<T>;
  /** The front-end's entity handle for `id`. */
  handle(id: Id): Promise<object>;
  /** Make sure the entity is hydrated the way a slice read would (Session load). */
  touch(id: Id): Promise<void>;
}

export interface Front {
  readonly kind: FrontKind;
  readonly defs: Defs;
  readonly guards: GuardRecord[];
  readonly events: EventRecord[];
  readonly hooks: FrontHooks;
  /** Id of an entity that exists in the tenant before the case starts. */
  readonly anchor: Id;
  command<T>(work: (ops: Ops) => Promise<T>): Promise<T>;
  read<T>(work: (reader: Reader) => Promise<T>): Promise<T>;
  /** Read under a row filter that only lets `allowed` ids be read (D7). */
  readRestricted<T>(
    allowed: readonly Id[],
    work: (reader: Reader) => Promise<T>,
  ): Promise<T>;
}

export interface StoreSession {
  readonly storage: PolicyStorage;
  readonly tenantId: string;
  readonly actorId: string;
  close(): Promise<void>;
}

export interface StoreCaps {
  /** Two commands can be open at once and commit independently (read committed). */
  concurrentTransactions: boolean;
  /** A command that throws StorageConflict is re-run on a clean attempt. */
  retryOnConflict: boolean;
  /** `enqueue` persists a durable event inside the transaction. */
  durableEvents: boolean;
}

export interface CharStore {
  readonly kind: StoreKind;
  readonly caps: StoreCaps;
  open(): Promise<StoreSession>;
}

const commandPermission = "dal.write";
const readPermission = "dal.read";
const featureName = "dal.enabled";

/* -------------------------------------------------------------------------- */
/* World construction                                                          */
/* -------------------------------------------------------------------------- */

/** What the recorder needs of one observed change, whichever front delivered it. */
type Observed = Readonly<{
  event: string | symbol;
  id: QueryId | undefined;
  payload: unknown;
  entity: Id;
  /** The storage-backed reads an observer may run at delivery time (see `record`). */
  probe: Readonly<{
    hasA(): Promise<boolean>;
    count(): Promise<unknown>;
    linkTargets(): Promise<readonly Id[]>;
  }>;
  add(tag: Tag): Promise<void>;
  remove(tag: Tag): Promise<void>;
}>;

/** An observer registry: `createPolicyEcs(...)` for the Transaction front, the slice context for the Session front. */
type ObserverHost<TObservation> = Readonly<{
  observer(
    name: string,
    terms?: readonly QueryId[],
  ): {
    event(...events: (string | symbol)[]): {
      each(visit: (observation: TObservation) => Promise<void>): unknown;
    };
  };
}>;

function eventName(event: string | symbol): string {
  return typeof event === "symbol" ? (event.description ?? "") : event;
}

function transactionObserved(defs: Defs, obs: Observation): Observed {
  return {
    event: obs.event,
    id: obs.id,
    payload: obs.payload,
    entity: obs.entity.id,
    probe: {
      hasA: async () => obs.entity.has(defs.A),
      count: async () => obs.entity.get(defs.Count),
      linkTargets: async () =>
        (await obs.entity.targets(defs.Link)).map((t) => t.id),
    },
    add: async (tag) => {
      await obs.entity.add(tag);
    },
    remove: async (tag) => {
      await obs.entity.remove(tag);
    },
  };
}

function sessionObserved(defs: Defs, obs: SessionObservation): Observed {
  return {
    event: obs.event,
    id: obs.id,
    payload: obs.payload,
    entity: obs.entity.id,
    probe: {
      hasA: async () => obs.entity.has(defs.A),
      count: async () => obs.entity.fetch(defs.Count),
      linkTargets: async () =>
        (
          await obs.session.load(obs.entity.id, { include: [defs.Link] })
        ).targets(defs.Link),
    },
    add: async (tag) => {
      obs.entity.add(tag);
    },
    remove: async (tag) => {
      obs.entity.remove(tag);
    },
  };
}

function installObservers<TObservation>(
  host: ObserverHost<TObservation>,
  observed: (observation: TObservation) => Observed,
  defs: Defs,
  names: readonly ObserverName[],
  events: EventRecord[],
) {
  /** `probes` choose which storage-backed reads run from inside the observer. */
  const record =
    (observer: string, probes: readonly ("hasA" | "count" | "linkTargets")[]) =>
    async (obs: Observed): Promise<void> => {
      const id = obs.id;
      const def = id ? (id.kind === "pair" ? id.definition.name : id.name) : "";
      const rawTarget = id?.kind === "pair" ? id.target : undefined;
      const target =
        typeof rawTarget === "string"
          ? rawTarget
          : typeof rawTarget === "object" && rawTarget !== null
            ? rawTarget.id
            : undefined;
      const live: {
        hasA?: boolean;
        count?: unknown;
        linkTargets?: readonly Id[];
      } = {};

      if (probes.includes("hasA")) {
        live.hasA = await obs.probe.hasA();
      }

      if (probes.includes("count")) {
        live.count = await obs.probe.count();
      }

      if (probes.includes("linkTargets")) {
        live.linkTargets = await obs.probe.linkTargets();
      }

      events.push({
        observer,
        event: eventName(obs.event),
        entity: obs.entity,
        ...(def ? { def } : {}),
        ...(target ? { target } : {}),
        payload: obs.payload,
        live,
      });
    };

  const each =
    (visit: (obs: Observed) => Promise<void>) =>
    (observation: TObservation): Promise<void> =>
      visit(observed(observation));

  for (const name of names) {
    switch (name) {
      case "all":
        host
          .observer("all")
          .event(OnAdd, OnSet, OnRemove)
          .each(each(record("all", ["linkTargets"])));
        break;
      case "tagA":
        host
          .observer("tagA", [defs.A])
          .event(OnAdd, OnRemove)
          .each(each(record("tagA", ["hasA"])));
        break;
      case "count":
        host
          .observer("count", [defs.Count])
          .event(OnAdd, OnSet, OnRemove)
          .each(each(record("count", ["count"])));
        break;
      case "chain":
        // Re-adding the tag it was notified about nests another delivery.
        host
          .observer("chain", [defs.Trigger])
          .event(OnAdd)
          .each(
            each(async (obs) => {
              await record("chain", [])(obs);
              await obs.remove(defs.Trigger);
              await obs.add(defs.Trigger);
            }),
          );
        break;
      case "trigger":
        host
          .observer("trigger", [defs.Trigger])
          .event(OnAdd)
          .each(
            each(async (obs) => {
              await record("trigger", [])(obs);
              await obs.add(defs.Marked);
            }),
          );
        break;
    }
  }
}

function guardRecord(mutation: Readonly<Mutation>): GuardRecord {
  const def =
    "tag" in mutation
      ? mutation.tag.name
      : "component" in mutation
        ? mutation.component.name
        : "relationship" in mutation
          ? mutation.relationship.name
          : undefined;

  return {
    type: mutation.type,
    ...("entity" in mutation ? { entity: mutation.entity } : {}),
    ...(def ? { def } : {}),
    ...("target" in mutation && mutation.target
      ? { target: mutation.target }
      : {}),
    ...(mutation.type === "rename" ? { name: mutation.name } : {}),
  };
}

/** Policy storage over the in-memory double with a fixed authenticated actor. */
export function doublePolicyStorage(
  base: Double,
  actorId: string,
): PolicyStorage {
  return {
    transaction: base.transaction.bind(base),
    async authenticate(_credential, tenantId) {
      return { tenantId, actorId } as VerifiedTenantContext;
    },
    featureRead: (tenantCtx, _permission, _feature, work) =>
      base.transaction(tenantCtx, work),
    command: memoryCommand(base),
  };
}

export function doubleStore(): CharStore {
  return {
    kind: "double",
    caps: {
      concurrentTransactions: false,
      retryOnConflict: true,
      durableEvents: true,
    },
    async open() {
      const actorId = randomUUID();
      const tenantId = randomUUID();
      return {
        storage: doublePolicyStorage(new Double(), actorId),
        tenantId,
        actorId,
        async close() {
          // The double is garbage collected with its StoreSession.
        },
      };
    },
  };
}

type CommandBody<T> = (ops: Ops) => Promise<T>;

async function openTransactionFront(
  store: StoreSession,
  setup: CaseSetup,
): Promise<Front> {
  const registry = new Registry();
  const defs = registerVocabulary(registry);
  const guards: GuardRecord[] = [];
  const events: EventRecord[] = [];
  const hooks: FrontHooks = {};

  const guard: Guard = async (_context, mutation, tx) => {
    guards.push(guardRecord(mutation));
    await hooks.guard?.(mutation, tx);
  };

  const ecs = createPolicyEcs({
    registry,
    storage: store.storage,
    guards: [guard],
  });
  installObservers(
    ecs,
    (obs: Observation) => transactionObserved(defs, obs),
    defs,
    setup.observers ?? [],
    events,
  );
  const context = await ecs.authenticate("ok", store.tenantId);
  let anchor = "";

  async function run<T>(
    work: CommandBody<T>,
    resultId: (out: T) => string,
  ): Promise<T> {
    let out: { value: T } | undefined;
    await ecs.command<CommandResult<null>>(
      context,
      {
        permission: commandPermission,
        feature: featureName,
        command: "char.run",
        key: randomUUID(),
        input: null,
        checkInput: async () => true,
        checkResult: async () => true,
      },
      async (tx) => {
        out = { value: await work(new TxOps(unwrapTx(tx))) };
        return { id: resultId(out.value), payload: null };
      },
    );

    if (!out) {
      throw new Error("command did not run");
    }

    return out.value;
  }

  const command = <T>(work: CommandBody<T>) => run(work, () => anchor);
  anchor = await run(
    (ops) => ops.create(),
    (id) => id,
  );
  guards.length = 0;
  events.length = 0;

  return {
    kind: "transaction",
    defs,
    guards,
    events,
    hooks,
    anchor,
    command,
    read: (work) =>
      ecs.read(context, readPermission, featureName, (tx) =>
        work(new TxReader(tx as unknown as TxLike)),
      ),
    readRestricted: (allowed, work) =>
      ecs.read(context, readPermission, featureName, async (tx) => {
        unwrapTx(tx).restrictRows(async (id) => allowed.includes(id));
        return work(new TxReader(tx as unknown as TxLike));
      }),
  };
}

async function openSessionFront(
  store: StoreSession,
  setup: CaseSetup,
): Promise<Front> {
  const guards: GuardRecord[] = [];
  const events: EventRecord[] = [];
  const hooks: FrontHooks = {};
  const slice = defineSlice({
    name: "char",
    definitions: (registry) => registerVocabulary(registry),
    guards: () => [() => true],
    setup: (ctx: SliceContext<Defs>) => {
      installObservers(
        ctx,
        (obs: SessionObservation) => sessionObserved(ctx.definitions, obs),
        ctx.definitions,
        setup.observers ?? [],
        events,
      );
    },
  });

  // Every guard consultation is recorded by an AND-only guard of the engine, which sees each mutation after the
  // slice granted it and hands the case the raw guard transaction its probes read through.
  const recorder: Guard = async (_context, mutation, tx) => {
    guards.push(guardRecord(mutation));
    await hooks.guard?.(mutation, tx);
  };

  const engine = createEcsEngine({
    storage: store.storage,
    modules: [slice],
    guards: [recorder],
  });
  const defs = engine.definitions<Defs>("char");
  const workspace: Workspace = await engine.workspace("ok", store.tenantId);
  let anchor = "";

  async function run<T>(
    work: CommandBody<T>,
    resultId: (out: T) => string,
  ): Promise<T> {
    let out: { value: T } | undefined;
    await workspace.command(
      {
        name: "char.run",
        permission: commandPermission,
        feature: featureName,
        idempotencyKey: randomUUID(),
      },
      async (session) => {
        out = { value: await work(new SessionOps(session)) };
        return { entityId: resultId(out.value) };
      },
    );

    if (!out) {
      throw new Error("command did not run");
    }

    return out.value;
  }

  const command = <T>(work: CommandBody<T>) => run(work, () => anchor);
  anchor = await run(
    (ops) => ops.create(),
    (id) => id,
  );
  guards.length = 0;
  events.length = 0;

  return {
    kind: "session",
    defs,
    guards,
    events,
    hooks,
    anchor,
    command,
    read: (work) =>
      workspace.read(
        { permission: readPermission, feature: featureName },
        (session) => work(new SessionReader(session as unknown as SessionLike)),
      ),
    // Row filters are installed only by authorized reads, which the engine
    // does not expose; reuse the engine's frozen registry with a read-only ECS.
    readRestricted: (allowed, work) =>
      createPolicyEcs({
        registry: engine.registry,
        storage: store.storage,
        guards: [],
      }).read(workspace.context, readPermission, featureName, async (tx) => {
        unwrapTx(tx).restrictRows(async (id) => allowed.includes(id));
        return work(
          new SessionReader(createReadSession(tx) as unknown as SessionLike),
        );
      }),
  };
}

function unwrapTx(handle: object): Transaction {
  const raw = unwrapCapability(handle);

  if (!raw) {
    throw new Error("not a transaction capability");
  }

  return raw;
}

export function openFront(
  kind: FrontKind,
  store: StoreSession,
  setup: CaseSetup = {},
): Promise<Front> {
  return kind === "transaction"
    ? openTransactionFront(store, setup)
    : openSessionFront(store, setup);
}
