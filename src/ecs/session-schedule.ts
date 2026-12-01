import type { Component, Relationship, Tag } from "./definition";
import { InvariantError } from "./errors";
import { runRegistered } from "./guard-ownership";
import type { QueryId, QueryRow, QueryTerm } from "./query";
import type { Registry } from "./registry";
import type { Session } from "./session";
import { endpointToId } from "./session-entity";
import type { SessionEndpoint, SessionEntity } from "./session-entity";
import { sessionInternalsOf } from "./session-internals";

/** One matched row of a system's query, with Session handles instead of transaction entities. */
export type SessionRow = Readonly<{
  entity: SessionEntity;
  /** The value a term of the query bound for this row (inherited values included). */
  get<T>(component: Component<T>): T | undefined;
  /** Whether a term of the query matched on this row. */
  has(id: QueryId): boolean;
  /** The target a relationship term of the query bound for this row. */
  target(relationship: Relationship): SessionEntity | undefined;
}>;

/** What a system queries and does; `run` receives every matched row at once. */
export type SessionSystemSpec = Readonly<{
  /** Required terms. An empty query makes a task system: `run` is called once with no rows. */
  query: readonly QueryId[];
  /** Optional terms: bound on a row when present, never required. */
  optional?: readonly QueryId[];
  /** Tags a pipeline selects the system by. */
  tags?: readonly Tag[];
  /** Stage writes on `session`; they are flushed when the system returns. */
  run(session: Session, rows: readonly SessionRow[]): unknown;
}>;

export type SessionRunOptions = Readonly<{
  /** Only the rows of these entities. */
  subjects?: readonly SessionEndpoint[];
}>;

/** A named query and the work to do on its rows, runnable against a `Session`. */
export interface SessionSystem {
  readonly name: string;
  /**
   * Evaluate the query and run the system.
   * @returns Whether the system ran (it did not when a non-empty query matched no rows).
   */
  run(session: Session, options?: SessionRunOptions): Promise<boolean>;
}

/** Select systems by tag and declare prerequisite order. */
export interface SessionPipeline {
  readonly name: string;
  select(...tags: Tag[]): SessionPipeline;
  after(system: SessionSystem, prerequisite: SessionSystem): SessionPipeline;
}

type SystemState = {
  /** The slice that registered the system: its writes are decided as that slice (ecs-core.md D12). Unset outside a slice. */
  registrar?: string;
  tags: ReadonlySet<Tag>;
  terms: readonly QueryTerm[];
  spec: SessionSystemSpec;
};

type PipelineState = {
  tags: Tag[];
  dependencies: Map<SessionSystem, Set<SessionSystem>>;
};

/** A system's prerequisites first, each system once; a cycle is an error. */
function ordered(
  selected: readonly SessionSystem[],
  dependencies: ReadonlyMap<SessionSystem, ReadonlySet<SessionSystem>>,
): SessionSystem[] {
  const chosen = new Set(selected);
  const visiting = new Set<SessionSystem>();
  const done = new Set<SessionSystem>();

  const visit = (system: SessionSystem): void => {
    if (done.has(system)) {
      return;
    }

    if (visiting.has(system)) {
      throw new InvariantError("cyclic pipeline dependency");
    }

    visiting.add(system);

    for (const prerequisite of dependencies.get(system) ?? []) {
      if (chosen.has(prerequisite)) {
        visit(prerequisite);
      }
    }

    visiting.delete(system);
    done.add(system);
  };

  for (const system of selected) {
    visit(system);
  }

  return [...done];
}

/**
 * Systems and pipelines over a `Session` (ecs-core.md D4). Deferral is staging: a system's
 * `run` stages writes on the Session it is handed, reads inside it see them, and they are
 * flushed when the system returns, so the next system's query sees them in storage. A system
 * cannot start itself or a pipeline that is already running on the same Session.
 *
 * A system a slice registered (`SliceContext.system`) is attributed to that slice: whichever command runs it, what it
 * writes is decided as the slice that registered it (`runRegistered`, ecs-core.md D12), while what the command staged
 * before it is still the command's own. One registered without a slice keeps the command's attribution.
 */
class SessionSchedule {
  readonly #registry: Registry;
  readonly #names = new Set<string>();
  readonly #systems = new Map<SessionSystem, SystemState>();
  readonly #pipelines = new Map<SessionPipeline, PipelineState>();
  readonly #running = new WeakMap<
    Session,
    Set<SessionSystem | SessionPipeline>
  >();

  constructor(registry: Registry) {
    this.#registry = registry;
  }

  #reserve(name: string): void {
    if (!name.trim() || this.#names.has(name)) {
      throw new InvariantError("invalid or duplicate schedule name");
    }

    this.#names.add(name);
  }

  async #guarded<T>(
    session: Session,
    item: SessionSystem | SessionPipeline,
    work: () => Promise<T>,
  ): Promise<T> {
    const active = this.#running.get(session) ?? new Set();
    this.#running.set(session, active);

    if (active.has(item)) {
      throw new InvariantError("recursive schedule execution");
    }

    active.add(item);

    try {
      return await work();
    } finally {
      active.delete(item);
    }
  }

  /** The rows of the query, or of its subjects, as Session rows with batched handles. */
  async #rowsOf(
    session: Session,
    state: SystemState,
    options: SessionRunOptions,
  ): Promise<SessionRow[]> {
    const door = sessionInternalsOf(session);
    const subjects = options.subjects && [
      ...new Set(options.subjects.map(endpointToId)),
    ];
    const found: QueryRow[] = [];

    for (const subject of subjects ?? [undefined]) {
      found.push(...(await door.rows(this.#registry, state.terms, subject)));
    }

    const ids = new Set(found.map((row) => row.entity.id));

    for (const row of found) {
      for (const field of row.fields) {
        for (const entity of [field.source, field.target]) {
          if (entity) {
            ids.add(entity.id);
          }
        }
      }
    }

    const handles = await session.loadMany([...ids]);
    const rows: SessionRow[] = [];

    for (const row of found) {
      const entity = handles.get(row.entity.id);

      if (!entity) {
        continue;
      }

      const vanishedBound = row.fields.some(
        (field) =>
          field.isSet &&
          ((field.target !== undefined && !handles.has(field.target.id)) ||
            (field.source !== undefined && !handles.has(field.source.id))),
      );

      if (vanishedBound) {
        continue;
      }

      rows.push(
        Object.freeze({
          entity,
          get: <T>(component: Component<T>) => row.get(component),
          has: (id: QueryId) => row.has(id),
          target: (relationship: Relationship) => {
            const target = row.target(relationship);
            return target ? handles.get(target.id) : undefined;
          },
        }),
      );
    }

    return rows;
  }

  async #runSystem(
    system: SessionSystem,
    session: Session,
    options: SessionRunOptions = {},
  ): Promise<boolean> {
    const state = this.#systems.get(system);

    if (!state) {
      throw new InvariantError("foreign system");
    }

    return this.#guarded(session, system, async () => {
      const rows = state.terms.length
        ? await this.#rowsOf(session, state, options)
        : [];

      if (state.terms.length && !rows.length) {
        return false;
      }

      if (state.registrar === undefined) {
        await state.spec.run(session, rows);
      } else {
        await runRegistered(state.registrar, () =>
          state.spec.run(session, rows),
        );
      }

      await session.flush();
      return true;
    });
  }

  system(
    name: string,
    spec: SessionSystemSpec,
    registrar?: string,
  ): SessionSystem {
    this.#reserve(name);
    const terms: QueryTerm[] = [
      ...spec.query.map<QueryTerm>((id) => ({ id, mode: "required" })),
      ...(spec.optional ?? []).map<QueryTerm>((id) => ({
        id,
        mode: "optional",
      })),
    ];
    const handle: SessionSystem = Object.freeze({
      name,
      run: (session: Session, options?: SessionRunOptions) =>
        this.#runSystem(handle, session, options),
    });
    this.#systems.set(handle, {
      ...(registrar === undefined ? {} : { registrar }),
      tags: new Set(spec.tags ?? []),
      terms,
      spec,
    });
    return handle;
  }

  pipeline(name: string): SessionPipeline {
    this.#reserve(name);
    const state: PipelineState = { tags: [], dependencies: new Map() };
    const handle: SessionPipeline = Object.freeze({
      name,
      select: (...tags: Tag[]) => {
        state.tags = tags;
        return handle;
      },
      after: (system: SessionSystem, prerequisite: SessionSystem) => {
        this.#addDependency(state, system, prerequisite);
        return handle;
      },
    });
    this.#pipelines.set(handle, state);
    return handle;
  }

  /** Record that `system` runs after `prerequisite`, rejecting a cycle now with the edge that closes it. */
  #addDependency(
    state: PipelineState,
    system: SessionSystem,
    prerequisite: SessionSystem,
  ): void {
    if (!this.#systems.has(system) || !this.#systems.has(prerequisite)) {
      throw new InvariantError("foreign pipeline system");
    }

    const pending = [prerequisite];
    const seen = new Set<SessionSystem>();

    for (let next = pending.pop(); next; next = pending.pop()) {
      if (next === system) {
        throw new InvariantError("cyclic pipeline dependency");
      }

      if (!seen.has(next)) {
        seen.add(next);
        pending.push(...(state.dependencies.get(next) ?? []));
      }
    }

    const dependencies = state.dependencies.get(system) ?? new Set();
    dependencies.add(prerequisite);
    state.dependencies.set(system, dependencies);
  }

  /**
   * Run every system the pipeline selects, prerequisites first, each flushed before the next
   * evaluates its query.
   */
  async runPipeline(
    pipeline: SessionPipeline,
    session: Session,
    options: SessionRunOptions = {},
  ): Promise<void> {
    const state = this.#pipelines.get(pipeline);

    if (!state) {
      throw new InvariantError("foreign pipeline");
    }

    for (const tag of state.tags) {
      this.#registry.assert(tag, "tag");
    }

    await this.#guarded(session, pipeline, async () => {
      const selected = [...this.#systems]
        .filter(([, registered]) =>
          state.tags.every((tag) => registered.tags.has(tag)),
        )
        .map(([member]) => member);

      for (const member of ordered(selected, state.dependencies)) {
        await this.#runSystem(member, session, options);
      }
    });
  }
}

/**
 * Create the system and pipeline builders and the pipeline runner for one registry.
 * @param registry - The registry the queries are resolved against.
 * @returns The schedule: `system`, `pipeline`, `runPipeline`.
 */
export function createSessionSchedule(registry: Registry) {
  const schedule = new SessionSchedule(registry);
  return Object.freeze({
    system: (name: string, spec: SessionSystemSpec, registrar?: string) =>
      schedule.system(name, spec, registrar),
    pipeline: (name: string) => schedule.pipeline(name),
    runPipeline: (
      pipeline: SessionPipeline,
      session: Session,
      options?: SessionRunOptions,
    ) => schedule.runPipeline(pipeline, session, options),
  });
}
