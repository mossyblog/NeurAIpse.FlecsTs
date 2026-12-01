import { entityIdSchema } from "../contracts/context";
import { AccessError, InvariantError, ValidationError } from "../ecs/errors";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryCursor,
  StorageQueryOptions,
  StorageQueryOrder,
  StorageQueryRow,
  StorageQueryTerm,
} from "../ecs/query-storage";
import { compareDecimal, decimal } from "./memory-number";
import {
  aggregateScanOptions,
  computeAggregateMetrics,
  validateAggregateTerms,
} from "./memory-query-agg";
import {
  compareText,
  evaluateCandidates,
  type Candidate,
  type MemoryRow,
} from "./memory-query-eval";

export type { MemoryRow } from "./memory-query-eval";

type SortKey = Readonly<{
  id: string;
  ordNum: bigint | null;
  sortValue?: string | number | null;
  wildcardTargets?: readonly (string | null)[];
}>;

function compareWildcardTargets(
  lhs: readonly (string | null)[] | undefined,
  rhs: readonly (string | null)[] | undefined,
): number {
  const len = Math.max(lhs?.length ?? 0, rhs?.length ?? 0);

  for (let i = 0; i < len; i++) {
    const a = lhs?.[i] ?? null;
    const b = rhs?.[i] ?? null;

    if (a === b) {
      continue;
    }

    if (a === null) {
      return 1;
    }

    if (b === null) {
      return -1;
    }

    return a < b ? -1 : 1;
  }

  return 0;
}

function compareSortKey(
  lhs: SortKey,
  rhs: SortKey,
  orderBy: StorageQueryOrder | undefined,
): number {
  if (orderBy) {
    const aVal = lhs.sortValue ?? null;
    const bVal = rhs.sortValue ?? null;

    if (aVal === null && bVal !== null) {
      return 1;
    }

    if (aVal !== null && bVal === null) {
      return -1;
    }

    if (aVal !== null && bVal !== null && aVal !== bVal) {
      const cmp =
        orderBy.valueType === "number"
          ? compareDecimal(aVal, bVal)
          : compareText(String(aVal), String(bVal));

      if (cmp !== 0) {
        return orderBy.direction === "desc" ? -cmp : cmp;
      }
    }
  }

  if (lhs.ordNum === null && rhs.ordNum !== null) {
    return -1;
  }

  if (lhs.ordNum !== null && rhs.ordNum === null) {
    return 1;
  }

  if (lhs.ordNum !== null && rhs.ordNum !== null && lhs.ordNum !== rhs.ordNum) {
    return lhs.ordNum < rhs.ordNum ? -1 : 1;
  }

  if (lhs.id !== rhs.id) {
    return lhs.id < rhs.id ? -1 : 1;
  }

  return compareWildcardTargets(lhs.wildcardTargets, rhs.wildcardTargets);
}

function validatedCursor(
  cursor: StorageQueryCursor,
  wildcardCount: number,
  order?: StorageQueryOrder,
): SortKey {
  const invalid = () =>
    new AccessError("validation_failed", "invalid query cursor");

  if (
    !entityIdSchema.safeParse(cursor.id).success ||
    (cursor.ordinal !== null &&
      (typeof cursor.ordinal !== "string" ||
        !/^-?\d+$/.test(cursor.ordinal))) ||
    (wildcardCount === 0
      ? cursor.wildcardTargets !== undefined
      : cursor.wildcardTargets?.length !== wildcardCount) ||
    cursor.wildcardTargets?.some(
      (id) => id !== null && !entityIdSchema.safeParse(id).success,
    )
  ) {
    throw invalid();
  }

  const ordNum = cursor.ordinal === null ? null : BigInt(cursor.ordinal);

  if (ordNum !== null && BigInt.asIntN(64, ordNum) !== ordNum) {
    throw invalid();
  }

  if (order && cursor.sortValue === undefined) {
    throw new ValidationError("cursor does not match ordered query");
  }

  if (!order && cursor.sortValue !== undefined) {
    throw new ValidationError(
      "ordered cursor cannot be used on unordered query",
    );
  }

  const value = cursor.sortValue;

  if (
    order?.valueType === "number" &&
    value !== null &&
    value !== undefined &&
    (!/^-?(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?$/i.test(String(value)) ||
      Math.abs(decimal(value).exponent) > 150_000)
  ) {
    throw invalid();
  }

  return {
    id: cursor.id.toLowerCase(),
    ordNum,
    sortValue: value,
    wildcardTargets: cursor.wildcardTargets?.map(
      (id) => id?.toLowerCase() ?? null,
    ),
  };
}

function candidateKey(item: Candidate): SortKey {
  return {
    id: item.entity ?? "",
    ordNum: item.ordNum,
    sortValue: item.sortValue,
    wildcardTargets: item.wildcardTargets,
  };
}

function selectSubjects(
  rows: ReadonlyMap<string, MemoryRow>,
  terms: readonly StorageQueryTerm[],
  subject: string | undefined,
  visible: (id: string) => boolean,
  includeArchived: boolean,
): (string | null)[] {
  if (subject !== undefined) {
    return rows.has(subject) && visible(subject) ? [subject] : [];
  }

  if (terms.some((term) => term.source === undefined)) {
    return [...rows.keys()].filter(
      (id) => visible(id) && (includeArchived || !rows.get(id)?.archivedAt),
    );
  }

  return [null];
}

/** Test-only query evaluator over the copy-on-write map used by ECS unit tests. */
export function memoryQuery(
  rows: ReadonlyMap<string, MemoryRow>,
  terms: readonly StorageQueryTerm[],
  _grouped: boolean,
  subject?: string,
  options?: StorageQueryOptions,
  granted?: (id: string, permission: string) => boolean,
): StorageQueryRow[] {
  const wildcardIndices = terms
    .map((term, idx) => (term.target === "*" && term.mode !== "not" ? idx : -1))
    .filter((idx) => idx !== -1);
  const orderBy = options?.orderBy;

  if (
    orderBy &&
    (terms[orderBy.termIndex]?.kind !== "component" ||
      terms[orderBy.termIndex]?.mode === "not")
  ) {
    throw new InvariantError("orderBy requires a component query term");
  }

  const permission = options?.resourcePermission;
  const allowed = (id: string) =>
    permission === undefined || granted?.(id, permission) === true;
  const hidden = new Set<string>(options?.hiddenSources);
  const subjects = selectSubjects(
    rows,
    terms,
    subject,
    (id) => !hidden.has(id) && allowed(id),
    Boolean(options?.includeArchived),
  );
  const candidates = evaluateCandidates(
    rows,
    terms,
    subjects,
    wildcardIndices,
    hidden,
    allowed,
    options,
  );
  let ordered = [...candidates].sort((lhs, rhs) =>
    compareSortKey(candidateKey(lhs), candidateKey(rhs), orderBy),
  );

  if (options?.after && subjects[0] !== null) {
    const cursorKey = validatedCursor(
      options.after,
      wildcardIndices.length,
      orderBy,
    );
    ordered = ordered.filter(
      (item) => compareSortKey(candidateKey(item), cursorKey, orderBy) > 0,
    );
  }

  const sliced =
    options?.limit !== undefined ? ordered.slice(0, options.limit) : ordered;
  return sliced.map(({ entity, fields, ordinal, sortValue }) => ({
    entity,
    fields: structuredClone(fields),
    ordinal,
    ...(sortValue !== undefined ? { sortValue } : {}),
  }));
}

/** Test-only aggregate evaluator matching Postgres aggregate semantics. */
export function memoryAggregate(
  rows: ReadonlyMap<string, MemoryRow>,
  terms: readonly StorageQueryTerm[],
  spec: StorageQueryAggregateSpec,
  subject?: string,
  options?: StorageQueryOptions,
  granted?: (id: string, permission: string) => boolean,
): StorageQueryAggregateResult {
  validateAggregateTerms(terms, spec);
  const matched = memoryQuery(
    rows,
    terms,
    false,
    subject,
    aggregateScanOptions(options),
    granted,
  );
  return computeAggregateMetrics(matched, spec);
}
