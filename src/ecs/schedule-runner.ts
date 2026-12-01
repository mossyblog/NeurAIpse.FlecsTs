import type { Tag } from "./definition";
import { InvariantError } from "./errors";
import type {
  createQuery,
  QueryGroup,
  QueryId,
  QueryRow,
  QueryTerm,
} from "./query";
import { overlaps } from "./query-id";
import type { Registry } from "./registry";
import type { Pipeline, PipelineOptions, ScheduledSystem } from "./schedule";
import type { CommandTransaction, Entity, Transaction } from "./transaction";
import { commandCapability, unwrapHandle } from "./transaction-capability";

export type Visit = (row: QueryRow, tx: CommandTransaction) => unknown;
export type TaskVisit = () => unknown;
export type GroupVisit = (group: QueryGroup, tx: CommandTransaction) => unknown;

export type SystemState = {
  tags: Set<Tag>;
  reads: QueryId[];
  writes: QueryId[];
  evaluate(tx: Transaction, subjects?: readonly Entity[]): Promise<boolean>;
};

export type PipelineState = {
  tags: Tag[];
  dependencies: Map<ScheduledSystem, Set<ScheduledSystem>>;
};

export type ScheduleScope = Readonly<{
  registry: Registry;
  ownsTransaction: (tx: Transaction) => boolean;
  resolveTransaction?: () => Transaction | undefined;
  names: Set<string>;
  systems: Map<ScheduledSystem, SystemState>;
  pipelines: Map<Pipeline, PipelineState>;
  active: WeakMap<Transaction, Set<ScheduledSystem | Pipeline>>;
}>;

export type SystemCallback =
  | { kind: "each"; visit: Visit | TaskVisit }
  | { kind: "iter"; visit: GroupVisit };

export type SystemParts = {
  query: ReturnType<typeof createQuery>;
  plan: QueryTerm[];
  callback?: SystemCallback;
};

/** Reserve a non-empty unique system or pipeline name within `scope`. */
export function reserveScheduleName(scope: ScheduleScope, name: string): void {
  if (!name.trim() || scope.names.has(name)) {
    throw new InvariantError("invalid or duplicate schedule name");
  }

  scope.names.add(name);
}

/** Validate that `handle` belongs to `scope` and is still open. */
export function checkScheduleScope(
  scope: ScheduleScope,
  handle: CommandTransaction,
): Transaction {
  const tx = unwrapHandle(handle);

  if (!tx) {
    throw new InvariantError("invalid transaction capability");
  }

  if (!scope.ownsTransaction(tx)) {
    throw new InvariantError("foreign schedule transaction");
  }

  tx.check();
  return tx;
}

/** Execute a system or pipeline while preventing recursive re-entry on the same transaction. */
export async function executeScheduled<T>(
  scope: ScheduleScope,
  tx: Transaction,
  item: ScheduledSystem | Pipeline,
  work: () => Promise<T>,
): Promise<T> {
  checkScheduleScope(scope, tx);
  return tx.run(async () => {
    const running =
      scope.active.get(tx) ?? new Set<ScheduledSystem | Pipeline>();
    scope.active.set(tx, running);

    if (running.has(item)) {
      throw new InvariantError("recursive schedule execution");
    }

    running.add(item);

    try {
      return await work();
    } finally {
      running.delete(item);
    }
  });
}

function orderedSystems(
  systems: readonly ScheduledSystem[],
  state: PipelineState,
): Set<ScheduledSystem> {
  const selected = new Set(systems);
  const visiting = new Set<ScheduledSystem>();
  const order = new Set<ScheduledSystem>();

  function visit(system: ScheduledSystem) {
    if (order.has(system)) {
      return;
    }

    if (visiting.has(system)) {
      throw new InvariantError("cyclic pipeline dependency");
    }

    visiting.add(system);

    for (const dependency of state.dependencies.get(system) ?? []) {
      if (selected.has(dependency)) {
        visit(dependency);
      }
    }

    visiting.delete(system);
    order.add(system);
  }

  for (const system of systems) {
    visit(system);
  }

  return order;
}

async function evaluateSubjectGroups(
  registry: Registry,
  plan: readonly QueryTerm[],
  visit: GroupVisit,
  tx: Transaction,
  subjects: readonly Entity[],
): Promise<boolean> {
  const groups = new Map<
    string,
    { rows: QueryRow[]; fields: QueryGroup["fields"] }
  >();

  for (const subject of subjects) {
    for (const { row, group, fields } of await tx.queryRows(
      registry,
      plan,
      true,
      subject,
    )) {
      const entry = groups.get(group) ?? { rows: [], fields };

      if (row) {
        entry.rows.push(row);
      }

      groups.set(group, entry);
    }
  }

  for (const group of groups.values()) {
    await visit(group, commandCapability(tx));
  }

  return groups.size > 0;
}

/** Run a system's callback over what its query matches (optionally pinned to `subjects`). */
export async function evaluateSystem(
  registry: Registry,
  parts: SystemParts,
  tx: Transaction,
  subjects?: readonly Entity[],
): Promise<boolean> {
  const { plan, query } = parts;
  const visit = parts.callback;

  if (!visit) {
    return false;
  }

  if (!plan.length) {
    if (visit.kind === "iter") {
      await visit.visit({ rows: [], fields: [] }, commandCapability(tx));
    } else {
      await (visit.visit as TaskVisit)();
    }

    return true;
  }

  let matched = false;

  if (visit.kind === "iter") {
    if (subjects) {
      return evaluateSubjectGroups(registry, plan, visit.visit, tx, subjects);
    }

    await query.iter(tx, (group) => {
      matched = true;
      return visit.visit(group, commandCapability(tx));
    });
    return matched;
  }

  const invoke = (row: QueryRow) => {
    matched = true;
    return visit.visit(row, commandCapability(tx));
  };

  if (subjects) {
    for (const subject of subjects) {
      for (const { row } of await tx.queryRows(
        registry,
        plan,
        false,
        subject,
      )) {
        if (row) {
          await invoke(row);
        }
      }
    }
  } else {
    await query.each(tx, invoke);
  }

  return matched;
}

function planStages(
  scope: ScheduleScope,
  tx: Transaction,
  state: PipelineState,
) {
  for (const tag of state.tags) {
    scope.registry.assert(tag, "tag");
  }

  const selected = [...scope.systems].filter(([, system]) =>
    state.tags.every((tag) => system.tags.has(tag)),
  );
  const ordered = [
    ...orderedSystems(
      selected.map(([system]) => system),
      state,
    ),
  ];
  return ordered.map((system) => {
    const registered = scope.systems.get(system);

    if (!registered) {
      throw new InvariantError("unknown pipeline system");
    }

    const { reads, writes } = registered;

    for (const id of [...reads, ...writes]) {
      const definition = id.kind === "pair" ? id.definition : id;
      tx.assertDefinition(definition, definition.kind);
    }

    return {
      system,
      evaluate: registered.evaluate,
      reads: [...reads],
      writes: [...writes],
    };
  });
}

/** Run every selected system in dependency order, splitting deferred stages on read/write overlap. */
export async function runScheduledPipeline(
  scope: ScheduleScope,
  pipeline: Pipeline,
  handle: CommandTransaction,
  options: PipelineOptions = {},
): Promise<void> {
  const tx = checkScheduleScope(scope, handle);
  await executeScheduled(scope, tx, pipeline, async () => {
    const subjects = options.subjects && [
      ...new Map(
        options.subjects.map((entity) => {
          tx.valid(entity);
          return [entity.id, entity] as const;
        }),
      ).values(),
    ];
    const state = scope.pipelines.get(pipeline);

    if (!state) {
      throw new InvariantError("foreign pipeline");
    }

    const stages = planStages(scope, tx, state);
    let next = 0;

    while (next < stages.length) {
      await tx.withDeferredMutations(async () => {
        const pending: QueryId[] = [];

        for (let stage = stages[next]; stage; stage = stages[++next]) {
          const { system, evaluate, reads, writes } = stage;

          if (
            reads.some((read) => pending.some((write) => overlaps(read, write)))
          ) {
            break;
          }

          if (
            await executeScheduled(scope, tx, system, () =>
              evaluate(tx, subjects),
            )
          ) {
            pending.push(...writes);
          }
        }
      });
    }
  });
}
