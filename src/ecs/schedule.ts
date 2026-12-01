import type { Tag } from "./definition";
import { InvariantError } from "./errors";
import { createQuery } from "./query";
import type { QueryId, QueryTerm } from "./query";
import type { Registry } from "./registry";
import {
  checkScheduleScope,
  evaluateSystem,
  executeScheduled,
  reserveScheduleName,
  runScheduledPipeline,
} from "./schedule-runner";
import type {
  GroupVisit,
  PipelineState,
  ScheduleScope,
  SystemParts,
  SystemState,
  TaskVisit,
  Visit,
} from "./schedule-runner";
import type { CommandTransaction, Entity, Transaction } from "./transaction";

/** A named query and its explicit execution entry point. */
interface SystemBuilder<Self> {
  readonly name: string;
  iter(visit: GroupVisit): Self;
  optional(id: QueryId): System;
  tag(tag: Tag): Self;
  reads(...ids: QueryId[]): Self;
  writes(...ids: QueryId[]): Self;
  bind(tx: CommandTransaction): BoundSystem;
  run(): Promise<void>;
  run(tx: CommandTransaction): Promise<void>;
}

export interface System extends SystemBuilder<System> {
  each(visit: Visit): System;
}

export interface EmptySystem extends SystemBuilder<EmptySystem> {
  each(visit: TaskVisit): EmptySystem;
}

export type ScheduledSystem = System | EmptySystem;

/** An explicit system call scoped to one transaction. */
export interface BoundSystem {
  run(): Promise<void>;
}

export type PipelineOptions = Readonly<{ subjects?: readonly Entity[] }>;

/** Select systems by tag and declare prerequisite order. */
export interface Pipeline {
  readonly name: string;
  select(...tags: Tag[]): Pipeline;
  after(system: ScheduledSystem, prerequisite: ScheduledSystem): Pipeline;
}

function createSystem(
  scope: ScheduleScope,
  name: string,
  terms?: readonly QueryId[],
): ScheduledSystem {
  const parts: SystemParts = {
    query: createQuery(scope.registry, terms),
    plan: (terms ?? []).map<QueryTerm>((id) => ({ id, mode: "required" })),
  };
  reserveScheduleName(scope, name);
  const state: SystemState = {
    tags: new Set(),
    reads: [...(terms ?? [])],
    writes: [],
    evaluate: (tx, subjects) =>
      evaluateSystem(scope.registry, parts, tx, subjects),
  };

  const handle: System & EmptySystem = Object.freeze({
    name,
    each(visit: Visit | TaskVisit) {
      parts.callback = { kind: "each", visit };
      return handle;
    },
    iter(visit: GroupVisit) {
      parts.callback = { kind: "iter", visit };
      return handle;
    },
    optional(id: QueryId) {
      parts.query = parts.query.optional(id);
      parts.plan.push({ id, mode: "optional" });
      state.reads.push(id);
      return handle;
    },
    tag(tag: Tag) {
      state.tags.add(tag);
      return handle;
    },
    reads(...ids: QueryId[]) {
      state.reads.push(...ids);
      return handle;
    },
    writes(...ids: QueryId[]) {
      state.writes.push(...ids);
      return handle;
    },
    bind(transaction: CommandTransaction) {
      const tx = checkScheduleScope(scope, transaction);
      return Object.freeze({ run: () => handle.run(tx) });
    },
    async run(explicit?: CommandTransaction) {
      const tx = explicit
        ? checkScheduleScope(scope, explicit)
        : scope.resolveTransaction?.();

      if (!tx) {
        throw new InvariantError(
          "system execution requires an active transaction",
        );
      }

      return executeScheduled(scope, tx, handle, () =>
        tx.withDeferredMutations(async () => {
          await state.evaluate(tx);
        }),
      );
    },
  });

  scope.systems.set(handle, state);
  return handle;
}

function createPipeline(scope: ScheduleScope, name: string): Pipeline {
  reserveScheduleName(scope, name);
  const state: PipelineState = { tags: [], dependencies: new Map() };
  const handle: Pipeline = Object.freeze({
    name,
    select(...tags: Tag[]) {
      state.tags = tags;
      return handle;
    },
    after(system: ScheduledSystem, prerequisite: ScheduledSystem) {
      if (!scope.systems.has(system) || !scope.systems.has(prerequisite)) {
        throw new InvariantError("foreign pipeline system");
      }

      const pending = [prerequisite];
      const seen = new Set<ScheduledSystem>();

      for (let next = pending.pop(); next; next = pending.pop()) {
        if (next === system) {
          throw new InvariantError("cyclic pipeline dependency");
        }

        if (!seen.has(next)) {
          seen.add(next);
          pending.push(...(state.dependencies.get(next) ?? []));
        }
      }

      const dependencies =
        state.dependencies.get(system) ?? new Set<ScheduledSystem>();
      dependencies.add(prerequisite);
      state.dependencies.set(system, dependencies);
      return handle;
    },
  });

  scope.pipelines.set(handle, state);
  return handle;
}

/** Own scheduling definitions and execute only within this ECS runtime. */
export function createSchedule(
  registry: Registry,
  ownsTransaction: (tx: Transaction) => boolean,
  resolveTransaction?: () => Transaction | undefined,
) {
  const scope: ScheduleScope = {
    registry,
    ownsTransaction,
    resolveTransaction,
    names: new Set<string>(),
    systems: new Map<ScheduledSystem, SystemState>(),
    pipelines: new Map<Pipeline, PipelineState>(),
    active: new WeakMap<Transaction, Set<ScheduledSystem | Pipeline>>(),
  };

  function system(name: string, terms?: readonly []): EmptySystem;
  function system(
    name: string,
    terms: readonly [QueryId, ...QueryId[]],
  ): System;
  function system(name: string, terms: readonly QueryId[]): ScheduledSystem;
  function system(name: string, terms?: readonly QueryId[]): ScheduledSystem {
    return createSystem(scope, name, terms);
  }

  const defaultPipeline: Pipeline = Object.freeze({
    name: "<default>",
    select() {
      throw new InvariantError("default pipeline is immutable");
    },
    after() {
      throw new InvariantError("default pipeline is immutable");
    },
  });
  scope.pipelines.set(defaultPipeline, { tags: [], dependencies: new Map() });

  return {
    system,
    pipeline: (name: string) => createPipeline(scope, name),
    runPipeline: (
      pipeline: Pipeline,
      handle: CommandTransaction,
      options?: PipelineOptions,
    ) => runScheduledPipeline(scope, pipeline, handle, options),
    bind(handle: CommandTransaction) {
      const tx = checkScheduleScope(scope, handle);
      return Object.freeze({
        runPipeline: (pipeline: Pipeline, options?: PipelineOptions) =>
          runScheduledPipeline(scope, pipeline, tx, options),
      });
    },
    progress: (tx: CommandTransaction): Promise<void> =>
      runScheduledPipeline(scope, defaultPipeline, tx),
  };
}
