import { AccessError } from "../src/ecs/errors";
import {
  type CaseSetup,
  type CharStore,
  type EventRecord,
  type Front,
  type FrontKind,
  type Id,
  type Ops,
  type StoreCaps,
  type VariantKey,
} from "./ecs-characterization-fronts";

/**
 * Characterization case library. Each case pins the TARGET semantics of the
 * ECS write/read pipeline (docs/architecture/ecs-core.md) and runs unchanged
 * through both write front-ends (Transaction via createPolicyEcs, the engine's
 * internal command runtime; Session via createEcsEngine) against both stores
 * (in-memory double, Postgres). A case may name the front-ends it exists for (`only`).
 *
 * Where today's code does not satisfy the target rule, `todo` names the
 * migration step in ecs-core.md that switches the case on for that variant.
 * Set CHARACTERIZATION_VERIFY_TODO=1 to run todo variants as ordinary tests
 * that PASS only while the case still fails (and fail once it starts passing,
 * so the todo can be removed).
 */

export type CharCase = Readonly<{
  id: string;
  /** The ecs-core.md rule being pinned, quoted. */
  rule: string;
  setup?: CaseSetup;
  needs?: readonly (keyof StoreCaps)[];
  /** Variant → migration step that makes the case pass; absent ⇒ passes today. */
  todo?: Partial<Record<VariantKey, string>>;
  /**
   * The front-ends the case exists for; absent means both. A rule that one front-end retired is not
   * a todo for it, it is not run there (D4: deferral is staging, so only the Session front has it).
   */
  only?: readonly FrontKind[];
  /**
   * Variant → why the store cannot run the case at all (e.g. the in-memory store is
   * single-connection, so no step can ever switch it on). Allowed only where the same case
   * passes on the Postgres store, or is a `todo` there for the step that makes it pass.
   */
  skip?: Partial<Record<VariantKey, string>>;
  run(front: Front, store: CharStore): Promise<void>;
}>;

export const characterizationCases: CharCase[] = [];

/** Skip reason for races that need two commands open at once. */
export const singleConnection =
  "requires Postgres row locks and READ COMMITTED behavior";

export const notFound = (error: unknown) =>
  error instanceof AccessError && error.code === "not_found";

export function characterize(definition: CharCase): void {
  characterizationCases.push(definition);
}

type HOp = { op: string } & Record<string, unknown>;

export const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Chronological history ops for an entity (committed history only). */
export async function historyOps(front: Front, id: Id): Promise<HOp[]> {
  return front.read(async (reader) =>
    (await reader.history(id))
      .slice()
      .reverse()
      .flatMap((entry) => entry.ops as unknown as HOp[]),
  );
}

export function eventsOf(
  front: Front,
  observer: string,
  event?: string,
): EventRecord[] {
  return front.events.filter(
    (record) =>
      record.observer === observer && (!event || record.event === event),
  );
}

export function gate() {
  let open: () => void = () => {};

  const wait = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { open, wait };
}

/**
 * Start a command, run `before` inside it, then hold it open until `release`
 * so another command can commit in between (read-committed interleaving).
 */
export function heldCommand<T>(
  front: Front,
  before: (ops: Ops) => Promise<void>,
  after: (ops: Ops) => Promise<T>,
) {
  const started = gate();
  const hold = gate();
  const done = front.command(async (ops) => {
    await before(ops);
    started.open();
    await hold.wait;
    return after(ops);
  });
  return {
    done,
    started: Promise.race([started.wait, done.then(() => undefined)]),
    release: hold.open,
  };
}
