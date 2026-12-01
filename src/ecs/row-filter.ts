import type { EntityId } from "../contracts/context";
import { BaseWalk } from "./inheritance";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryField,
  StorageQueryOptions,
  StorageQueryRow,
} from "./query-storage";

/** Whether the actor may read an entity; the one predicate every filtered read asks. */
export type RowFilter = (id: EntityId) => Promise<boolean>;

/** What the filter needs to know about one query term. */
export type FilteredTerm = Readonly<{
  mode: "required" | "optional" | "not";
  /** The term matches every target (`pair(rel, Wildcard)`), one row per target. */
  wildcardTarget: boolean;
  /** The concrete pair target, when the term pins a specific target entity. */
  target?: EntityId;
  /** The entity the term is pinned to, when it has no per-row subject. */
  source?: EntityId;
  /** The relationship an inherited lookup of this term climbs, when it climbs one. */
  climbs?: string;
}>;

/** What a filtered read needs from the transaction that runs it. */
export type FilteredRead = Readonly<{
  /** One storage query (hooks included) under the given options. */
  fetch: (options?: StorageQueryOptions) => Promise<StorageQueryRow[]>;
  /** The same query pinned to one entity, ignoring the caller's `after`, `orderBy` and `limit`. */
  fetchEntity: (
    entity: EntityId,
    options?: StorageQueryOptions,
  ) => Promise<StorageQueryRow[]>;
  /** The caller's options; `limit` and `after` page the readable rows, not the stored ones. */
  options?: StorageQueryOptions;
  terms: readonly FilteredTerm[];
  filter: RowFilter;
  /** SQL already applied the grant to entities, inherited sources and wildcard targets. */
  pushedDown: boolean;
  /** The direct bases of an entity along a climbing relationship, in creation order. */
  bases: (id: EntityId, relationship: string) => Promise<readonly EntityId[]>;
}>;

type Kept = { row: StorageQueryRow; unsetAt: number[] };
/** The part of a bound or stored query field an aggregate reads. */
type CountedField = Readonly<{ isSet: boolean; value?: unknown }>;

/**
 * Read the rows of a query the actor may see (ecs-core.md D7): an entity or a value the actor
 * cannot read is indistinguishable from an absent one.
 *
 * - The matched entity must be readable.
 * - An inherited value comes from the first readable branch in Flecs order: a base the actor
 *   cannot read ends its own branch, and the lookup falls through to the next one. Storage
 *   resolves it, so a `where` or `orderBy` on the term sees the readable value too: every hidden
 *   base found on the way is handed back to storage as `hiddenSources` and the read is repeated
 *   until none is left.
 * - A wildcard pair whose target is unreadable is absent. It drops the row of a required term; on
 *   an optional term the field is unset, and the row then disappears when the entity still has a
 *   readable target for that term, so a hidden target never adds an extra row.
 * - A `where` or `orderBy` on an inherited term is judged by storage on the value its walk
 *   reaches, so the hidden bases are learned first from the term's rows without the predicate,
 *   order or window; only then is the real read made.
 * - Rows are hidden after storage applied `limit`, so the read fetches a growing window from the
 *   same `after` until the readable rows fill the page or storage runs out. A row that stands
 *   for hidden optional wildcard targets is held back (with every row after it) while its entity
 *   may still have rows beyond the window, so the cursor never moves past a held-back row.
 *
 * Under SQL grant push-down storage already did all of this, and the rows come back as they are.
 * @param read - Storage access, the actor's filter and the query's terms.
 * @returns The rows the actor may see, at most `limit` of them.
 */
function memoizeFilter(filter: RowFilter): RowFilter {
  const verdicts = new Map<EntityId, Promise<boolean>>();

  return (id) => {
    let verdict = verdicts.get(id);

    if (!verdict) {
      verdict = filter(id);
      verdicts.set(id, verdict);
    }

    return verdict;
  };
}

function completedPageRows(
  read: FilteredRead,
  found: readonly StorageQueryRow[],
  settled: readonly Kept[],
  windowSize: number,
  limit: number,
): StorageQueryRow[] | undefined {
  const rows = settled.map(({ row }) => row);
  const exhausted = found.length < windowSize;
  const last = found.at(-1)?.entity;
  const open = exhausted
    ? -1
    : settled.findIndex(
        ({ row, unsetAt }) =>
          unsetAt.some((index) => read.terms[index]?.wildcardTarget) &&
          (read.options?.orderBy !== undefined || row.entity === last),
      );
  const complete = open < 0 ? rows : rows.slice(0, open);
  return exhausted || complete.length >= limit
    ? complete.slice(0, limit)
    : undefined;
}

export async function readFilteredRows(
  read: FilteredRead,
): Promise<StorageQueryRow[]> {
  if (read.pushedDown) {
    return read.fetch(read.options);
  }

  const limit = read.options?.limit;
  const readable = memoizeFilter(read.filter);
  const hidden = new Set<EntityId>();

  if (judgesInherited(read)) {
    await learnHidden(read, readable, hidden, {
      ...(read.options?.includeArchived ? { includeArchived: true } : {}),
    });
  }

  const earlier = new Map<EntityId, Promise<Set<string>>>();
  let window = limit;

  for (;;) {
    const hiddenBefore = hidden.size;
    const found = await learnHidden(read, readable, hidden, {
      ...read.options,
      ...(window !== undefined ? { limit: window } : {}),
    });

    if (hidden.size !== hiddenBefore) {
      earlier.clear();
    }

    const kept = await collect(found, read.terms, readable);
    const settled = settleUnset(
      kept,
      read.terms,
      await boundElsewhere(read, readable, hidden, earlier, kept),
    );

    if (limit === undefined) {
      return settled.map(({ row }) => row);
    }

    const page = completedPageRows(
      read,
      found,
      settled,
      window ?? limit,
      limit,
    );

    if (page !== undefined) {
      return page;
    }

    window = (window ?? limit) * 2;
  }
}

/**
 * Read under the hidden bases known so far, learn the ones the rows reveal, and read again until
 * storage's answer is stable. A store that ignores `hiddenSources` ends the loop at once, because
 * nothing new is learnt the second time.
 * @returns The rows of the last read.
 */
async function learnHidden(
  read: FilteredRead,
  readable: RowFilter,
  hidden: Set<EntityId>,
  options: StorageQueryOptions,
): Promise<StorageQueryRow[]> {
  for (;;) {
    const found = await read.fetch({
      ...options,
      ...(hidden.size ? { hiddenSources: [...hidden] } : {}),
    });

    if (!(await findHiddenSources(found, read, readable, hidden))) {
      return found;
    }
  }
}

/** Whether a `where` or `orderBy` of the read is decided by a value an inherited walk reaches. */
function judgesInherited(read: FilteredRead): boolean {
  const climbs = (termIndex: number) => read.terms[termIndex]?.climbs;

  return (
    (read.options?.filters ?? []).some(({ termIndex }) => climbs(termIndex)) ||
    (read.options?.orderBy !== undefined &&
      !!climbs(read.options.orderBy.termIndex))
  );
}

/**
 * Add to `hidden` every base the actor cannot read on the way to an inherited source: the source
 * itself, or a hidden base between the entity and the readable source storage picked.
 * @returns Whether `hidden` grew, so storage must resolve the rows again.
 */
async function findHiddenSources(
  found: readonly StorageQueryRow[],
  read: FilteredRead,
  readable: RowFilter,
  hidden: Set<EntityId>,
): Promise<boolean> {
  const before = hidden.size;

  for (const row of found) {
    if (row.entity !== null && !(await readable(row.entity))) {
      continue;
    }

    for (const [index, field] of row.fields.entries()) {
      const term = read.terms[index];
      const owner = term?.source ?? row.entity;

      if (
        !field.isSet ||
        !term?.climbs ||
        !owner ||
        !field.source ||
        field.source === owner
      ) {
        continue;
      }

      if (term.source && !(await readable(term.source))) {
        continue;
      }

      const walk = new BaseWalk(owner, await read.bases(owner, term.climbs));

      for (let id = walk.next(); id !== undefined; id = walk.next()) {
        if (!(await readable(id))) {
          hidden.add(id);
        } else if (id === field.source) {
          break;
        } else {
          walk.descend(await read.bases(id, term.climbs));
        }
      }
    }
  }

  return hidden.size > before;
}

/** The rows whose entity, pinned/inherited sources and pair targets the actor may read. */
async function collect(
  found: readonly StorageQueryRow[],
  terms: readonly FilteredTerm[],
  readable: RowFilter,
): Promise<Kept[]> {
  const kept: Kept[] = [];

  for (const candidate of found) {
    if (candidate.entity !== null && !(await readable(candidate.entity))) {
      continue;
    }

    const fields: StorageQueryField[] = [...candidate.fields];
    const unsetAt: number[] = [];
    let complete = true;

    for (const [index, field] of candidate.fields.entries()) {
      const term = terms[index];
      const targetId = field.target ?? term?.target;
      // Storage may report an absent source or target as `null`, so only a real id is asked about.
      const hidden =
        field.isSet &&
        ((!!term?.source && !(await readable(term.source))) ||
          (!!field.source &&
            field.source !== candidate.entity &&
            !(await readable(field.source))) ||
          (!!targetId && !(await readable(targetId))));

      if (!hidden) {
        continue;
      }

      if (term?.mode === "required") {
        complete = false;
        break;
      }

      fields[index] = { isSet: false };
      unsetAt.push(index);
    }

    if (complete) {
      kept.push({ row: { ...candidate, fields }, unsetAt });
    }
  }

  return kept;
}

/** The `entity\0term` keys of every optional wildcard term a kept row binds to a readable target. */
function boundKeys(
  kept: readonly Kept[],
  terms: readonly FilteredTerm[],
): Set<string> {
  const bound = new Set<string>();

  for (const { row, unsetAt } of kept) {
    for (const [index, field] of row.fields.entries()) {
      if (
        field.isSet &&
        terms[index]?.wildcardTarget &&
        !unsetAt.includes(index)
      ) {
        bound.add(`${row.entity}\0${index}`);
      }
    }
  }

  return bound;
}

/**
 * The terms of the entities with an unset row that the entity binds to a readable target in rows
 * the window did not fetch: a cursor sits on the entity's readable row, or an `orderBy` put it
 * pages away. Only a read resumed from `after` can miss such a row, and only the few entities
 * whose rows are all unset are asked.
 * @returns The `entity\0term` keys bound outside the window.
 */
async function boundElsewhere(
  read: FilteredRead,
  readable: RowFilter,
  hidden: ReadonlySet<EntityId>,
  asked: Map<EntityId, Promise<Set<string>>>,
  kept: readonly Kept[],
): Promise<Set<string>> {
  const bound = new Set<string>();

  if (read.options?.after === undefined) {
    return bound;
  }

  for (const { row, unsetAt } of kept) {
    if (unsetAt.length === 0 || row.entity === null) {
      continue;
    }

    let own = asked.get(row.entity);

    if (!own) {
      own = read
        .fetchEntity(row.entity, {
          ...(read.options.includeArchived ? { includeArchived: true } : {}),
          ...(read.options.filters ? { filters: read.options.filters } : {}),
          ...(hidden.size ? { hiddenSources: [...hidden] } : {}),
        })
        .then(async (rows) =>
          boundKeys(await collect(rows, read.terms, readable), read.terms),
        );
      asked.set(row.entity, own);
    }

    for (const key of await own) {
      bound.add(key);
    }
  }

  return bound;
}

/** Drop rows an unset optional term made redundant: duplicates, and rows beside a readable binding. */
function settleUnset(
  kept: readonly Kept[],
  terms: readonly FilteredTerm[],
  elsewhere: ReadonlySet<string>,
): Kept[] {
  const bound = new Set([...boundKeys(kept, terms), ...elsewhere]);
  const seen = new Set<string>();
  const rows: Kept[] = [];

  for (const { row, unsetAt } of kept) {
    if (unsetAt.length) {
      const signature = `${row.entity}\0${JSON.stringify(
        row.fields.map(({ isSet, source, target }) => [isSet, source, target]),
      )}`;

      if (
        unsetAt.some((index) => bound.has(`${row.entity}\0${index}`)) ||
        seen.has(signature)
      ) {
        continue;
      }

      seen.add(signature);
    }

    rows.push({ row, unsetAt });
  }

  return rows;
}

/**
 * Aggregate already-filtered rows in JS, for adapters or filters that cannot push the aggregate
 * down. Matches the SQL aggregate: a term that is unset or not a number contributes nothing.
 * @param rows - The rows the actor may see.
 * @param spec - Which aggregates to compute.
 * @returns The aggregate of the rows.
 */
export function aggregateFromRows(
  rows: readonly Readonly<{ fields: readonly CountedField[] }>[],
  spec: StorageQueryAggregateSpec,
): StorageQueryAggregateResult {
  const number = (fields: readonly CountedField[], index?: number) => {
    const field = index === undefined ? undefined : fields[index];
    return field?.isSet && typeof field.value === "number"
      ? field.value
      : undefined;
  };

  let sum = 0;
  let sumCount = 0;
  let min: number | null = null;
  let max: number | null = null;
  let sumProduct = 0;
  let sumProductCount = 0;

  for (const { fields } of rows) {
    const summed = number(fields, spec.sumTermIndex);
    const low = number(fields, spec.minTermIndex);
    const high = number(fields, spec.maxTermIndex);
    const first = number(fields, spec.sumProductTermIndices?.[0]);
    const second = number(fields, spec.sumProductTermIndices?.[1]);

    if (summed !== undefined) {
      sum += summed;
      sumCount++;
    }

    if (low !== undefined) {
      min = min === null || low < min ? low : min;
    }

    if (high !== undefined) {
      max = max === null || high > max ? high : max;
    }

    if (first !== undefined && second !== undefined) {
      sumProduct += first * second;
      sumProductCount++;
    }
  }

  return {
    count: rows.length,
    ...(spec.sumTermIndex !== undefined
      ? { sum: sumCount > 0 ? sum : null }
      : {}),
    ...(spec.minTermIndex !== undefined ? { min } : {}),
    ...(spec.maxTermIndex !== undefined ? { max } : {}),
    ...(spec.sumProductTermIndices !== undefined
      ? { sumProduct: sumProductCount > 0 ? sumProduct : null }
      : {}),
  };
}
