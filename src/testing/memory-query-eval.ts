import { childOfName } from "../ecs/definition";
import { BaseWalk } from "../ecs/inheritance";
import type {
  StorageQueryField,
  StorageQueryOptions,
  StorageQueryOrder,
  StorageQueryTerm,
  ValuePredicate,
} from "../ecs/query-storage";

/** One entity's staged state in the in-memory test double. */
export type MemoryRow = {
  name?: string;
  parent?: string;
  archivedAt?: string;
  ordinal?: number;
  tags: Set<string>;
  values: Map<string, unknown>;
  edges: Map<string, Set<string>>;
};

/** Intermediate matched candidate prior to sorting, cursor filtering, and limiting. */
export type Candidate = {
  entity: string | null;
  fields: StorageQueryField[];
  ordNum: bigint | null;
  ordinal: string | null;
  sortValue?: string | number | null;
  wildcardTargets?: readonly (string | null)[];
};

function targets(row: MemoryRow | undefined, relationship: string): string[] {
  return relationship === childOfName
    ? row?.parent
      ? [row.parent]
      : []
    : [...(row?.edges.get(relationship) ?? [])];
}

function fieldMatches(
  row: MemoryRow | undefined,
  term: StorageQueryTerm,
): StorageQueryField[] {
  if (!row) {
    return [];
  }

  if (term.kind === "tag") {
    return row.tags.has(term.name) ? [{ isSet: true }] : [];
  }

  if (term.kind === "relationship") {
    return targets(row, term.name)
      .filter((target) => term.target === "*" || term.target === target)
      .sort()
      .map((target) => ({ isSet: true, target }));
  }

  if (term.target === undefined) {
    return row.values.has(term.name)
      ? [{ isSet: true, value: row.values.get(term.name) }]
      : [];
  }

  return [...row.values]
    .filter(([key]) => key.startsWith("["))
    .sort()
    .flatMap(([key, value]) => {
      const [name, target] = JSON.parse(key) as [string, string];
      return name === term.name &&
        (term.target === "*" || term.target === target)
        ? [{ isSet: true, target, value }]
        : [];
    });
}

function resolveField(
  rows: ReadonlyMap<string, MemoryRow>,
  entity: string | null,
  term: StorageQueryTerm,
  hidden: ReadonlySet<string>,
  allowed: (id: string) => boolean,
): StorageQueryField[] {
  const owner = term.source ?? entity;

  if (!owner) {
    return [];
  }

  const traversal = term.traversal;

  // `hiddenSources` (query-storage.ts): a hidden entity is never a source, and the walk does not
  // climb through it, so an unreadable base ends its branch exactly as the SQL traversal does.
  if (hidden.has(owner) || !allowed(owner)) {
    return [];
  }

  const matches = (id: string) =>
    fieldMatches(rows.get(id), term).filter(
      (field) =>
        term.target !== "*" ||
        field.target === undefined ||
        allowed(field.target),
    );

  if (!traversal || traversal.includeSelf) {
    const direct = matches(owner).map((field) => ({
      ...field,
      source: term.source,
    }));

    if (!traversal || direct.length) {
      return direct;
    }
  }

  // Flecs order (ecs-core.md D7), matching the transaction and Postgres CTE walk:
  // depth-first pre-order, the bases of each entity in creation order, first match wins.
  const rank = new Map([...rows.keys()].map((id, index) => [id, index]));
  const basesOf = (id: string) =>
    targets(rows.get(id), traversal.relationship).sort(
      (lhs, rhs) => (rank.get(lhs) ?? -1) - (rank.get(rhs) ?? -1),
    );
  const walk = new BaseWalk(owner, basesOf(owner));

  for (let id = walk.next(); id !== undefined; id = walk.next()) {
    if (hidden.has(id) || !allowed(id)) {
      continue;
    }

    const matched = matches(id);

    if (matched.length) {
      return matched.map((field) => ({ ...field, source: id }));
    }

    walk.descend(basesOf(id));
  }

  return [];
}

function readPathValue(value: unknown, path?: readonly string[]): unknown {
  if (!path?.length) {
    return value;
  }

  let current = value;

  for (const segment of path) {
    if (
      typeof current !== "object" ||
      current === null ||
      Array.isArray(current)
    ) {
      return undefined;
    }

    current = Object.hasOwn(current, segment)
      ? (current as Record<string, unknown>)[segment]
      : undefined;
  }

  return current;
}

/** Postgres COLLATE "C" orders stored text by UTF-8 bytes. */
export function compareText(first: string, second: string): number {
  return Buffer.compare(Buffer.from(first), Buffer.from(second));
}

function compareOrdered(
  value: unknown,
  bound: number | string,
  op: "gt" | "gte" | "lt" | "lte",
): boolean {
  let order: number;

  if (typeof value === "number" && typeof bound === "number") {
    order = value - bound;
  } else if (typeof value === "string" && typeof bound === "string") {
    order = compareText(value, bound);
  } else {
    return false;
  }

  return op === "gt"
    ? order > 0
    : op === "gte"
      ? order >= 0
      : op === "lt"
        ? order < 0
        : order <= 0;
}

function matchesPredicate(raw: unknown, predicate: ValuePredicate): boolean {
  const value = readPathValue(raw, predicate.path);

  if (predicate.eq !== undefined) {
    if (predicate.eq === null ? value !== null : value !== predicate.eq) {
      return false;
    }
  }

  if (predicate.neq !== undefined) {
    if (
      predicate.neq === null
        ? value === undefined || value === null
        : typeof value !== typeof predicate.neq || value === predicate.neq
    ) {
      return false;
    }
  }

  const bounds: readonly [
    "gt" | "gte" | "lt" | "lte",
    number | string | undefined,
  ][] = [
    ["gt", predicate.gt],
    ["gte", predicate.gte],
    ["lt", predicate.lt],
    ["lte", predicate.lte],
  ];

  for (const [op, bound] of bounds) {
    if (bound !== undefined && !compareOrdered(value, bound, op)) {
      return false;
    }
  }

  if (
    predicate.in !== undefined &&
    !predicate.in.some((candidate) => candidate === value)
  ) {
    return false;
  }

  if (
    predicate.contains !== undefined &&
    (typeof value !== "string" ||
      !value.toLowerCase().includes(predicate.contains.toLowerCase()))
  ) {
    return false;
  }

  return true;
}

function extractSortValue(
  fields: readonly StorageQueryField[],
  orderBy: StorageQueryOrder | undefined,
): string | number | null | undefined {
  if (!orderBy) {
    return undefined;
  }

  const field = fields[orderBy.termIndex];
  const extracted = field?.isSet
    ? readPathValue(field.value, orderBy.path)
    : undefined;

  if (orderBy.valueType === "number") {
    return typeof extracted === "number" && Number.isFinite(extracted)
      ? Number.isInteger(extracted) && !Number.isSafeInteger(extracted)
        ? String(extracted)
        : extracted
      : null;
  }

  return typeof extracted === "string" ||
    typeof extracted === "number" ||
    typeof extracted === "boolean"
    ? String(extracted)
    : null;
}

function resolveEntityBindings(
  rows: ReadonlyMap<string, MemoryRow>,
  entity: string | null,
  terms: readonly StorageQueryTerm[],
  hidden: ReadonlySet<string>,
  allowed: (id: string) => boolean,
): StorageQueryField[][] {
  let bindings: StorageQueryField[][] = [[]];

  for (const term of terms) {
    let fields = resolveField(rows, entity, term, hidden, allowed);

    if (term.mode === "not") {
      fields = fields.length ? [] : [{ isSet: false }];
    } else if (term.mode === "optional" && !fields.length) {
      fields = [{ isSet: false }];
    }

    bindings = bindings.flatMap((binding) =>
      fields.map((field) => [...binding, field]),
    );
  }

  return bindings;
}

/** Expand and filter candidate row bindings across all visible subject entities. */
export function evaluateCandidates(
  rows: ReadonlyMap<string, MemoryRow>,
  terms: readonly StorageQueryTerm[],
  subjects: readonly (string | null)[],
  wildcardIndices: readonly number[],
  hidden: ReadonlySet<string>,
  allowed: (id: string) => boolean,
  options?: StorageQueryOptions,
): Candidate[] {
  const rowOrder = new Map([...rows.keys()].map((id, idx) => [id, idx]));
  const candidates: Candidate[] = [];

  for (const entity of subjects) {
    const bindings = resolveEntityBindings(
      rows,
      entity,
      terms,
      hidden,
      allowed,
    );
    const rowData = entity !== null ? rows.get(entity) : undefined;
    const ordinalNumber =
      entity === null
        ? null
        : (rowData?.ordinal ?? rowOrder.get(entity) ?? null);
    const ordNum = ordinalNumber === null ? null : BigInt(ordinalNumber);
    const ordinal = ordNum === null ? null : String(ordNum);

    for (const fields of bindings) {
      const passes =
        !options?.filters?.length ||
        options.filters.every(({ termIndex, predicate }) => {
          const field = fields[termIndex];
          return Boolean(
            field?.isSet && matchesPredicate(field.value, predicate),
          );
        });

      if (!passes) {
        continue;
      }

      const wildcardTargets = wildcardIndices.length
        ? wildcardIndices.map((idx) => fields[idx]?.target ?? null)
        : undefined;
      candidates.push({
        entity,
        fields,
        ordNum,
        ordinal,
        sortValue: extractSortValue(fields, options?.orderBy),
        ...(wildcardTargets ? { wildcardTargets } : {}),
      });
    }
  }

  return candidates;
}
