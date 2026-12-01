import { InvariantError, ValidationError } from "../ecs/errors";
import type {
  StorageQueryFilter,
  StorageQueryTerm,
  ValuePredicate,
} from "../ecs/query-storage";

export { cursorClause } from "./query-cursor";

/** Binds a parameter and returns its placeholder (`$n`). */
export type Bind = (value: unknown) => string;

const pathSegmentPattern = /^[A-Za-z0-9_]+$/;
const countPattern = /^\d+$/;
const numericPattern = /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;

/** Parse a Postgres count string into a safe non-negative JS integer. */
export function parseAggregateCount(raw: string): number {
  if (!countPattern.test(raw)) {
    throw new InvariantError("aggregate count is not a valid integer");
  }

  const parsed = Number(raw);

  if (!Number.isSafeInteger(parsed)) {
    throw new InvariantError("aggregate count exceeds safe integer range");
  }

  return parsed;
}

/** Parse a Postgres numeric aggregate string into a finite, safe JS number. */
export function parseAggregateNumber(raw: string, label: string): number {
  if (!numericPattern.test(raw)) {
    throw new InvariantError(`aggregate ${label} is not a valid number`);
  }

  const parsed = Number(raw);

  if (
    !Number.isFinite(parsed) ||
    (Number.isInteger(parsed) && !Number.isSafeInteger(parsed))
  ) {
    throw new InvariantError(`aggregate ${label} exceeds safe numeric range`);
  }

  return parsed === 0 ? 0 : parsed;
}

/** Convert a Postgres numeric sort value to a safe JS number when lossless, else preserve raw string. */
export function parseNumericSortValue(raw: string): number | string {
  const parsed = Number(raw);

  if (!Number.isFinite(parsed) || String(parsed) !== raw) {
    return raw;
  }

  if (Number.isInteger(parsed) && !Number.isSafeInteger(parsed)) {
    return raw;
  }

  return parsed;
}

/** Validate JSON path segments against the safe identifier pattern. */
export function validatePathSegments(
  path?: readonly string[],
): readonly string[] {
  if (!path?.length) {
    return [];
  }

  for (const segment of path) {
    if (!pathSegmentPattern.test(segment)) {
      throw new ValidationError("invalid query path segment");
    }
  }

  return path;
}

/** Reference a JSONB value at the given validated path. */
export function jsonAtPath(
  baseExpr: string,
  path: readonly string[],
  bind: Bind,
): string {
  if (!path.length) {
    return baseExpr;
  }

  return `(${baseExpr} #> ${bind([...path])}::text[])`;
}

/** Extract a JSON string value at `path`, returning NULL for non-strings. */
export function textAtPath(
  baseExpr: string,
  path: readonly string[],
  bind: Bind,
): string {
  if (!path.length) {
    return `(CASE WHEN jsonb_typeof(${baseExpr}) = 'string' THEN (${baseExpr} #>> '{}') ELSE NULL END)`;
  }

  const pathParam = `${bind([...path])}::text[]`;
  return `(CASE WHEN jsonb_typeof(${baseExpr} #> ${pathParam}) = 'string' THEN (${baseExpr} #>> ${pathParam}) ELSE NULL END)`;
}

/** Extract a JSON scalar (string, number, or boolean) as text at `path`. */
export function scalarTextAtPath(
  baseExpr: string,
  path: readonly string[],
  bind: Bind,
): string {
  if (!path.length) {
    return `(CASE WHEN jsonb_typeof(${baseExpr}) IN ('string', 'number', 'boolean') THEN (${baseExpr} #>> '{}') ELSE NULL END)`;
  }

  const pathParam = `${bind([...path])}::text[]`;
  return `(CASE WHEN jsonb_typeof(${baseExpr} #> ${pathParam}) IN ('string', 'number', 'boolean') THEN (${baseExpr} #>> ${pathParam}) ELSE NULL END)`;
}

/** Extract a JSON number value as numeric at `path`, returning NULL for non-numbers. */
export function numberAtPath(
  baseExpr: string,
  path: readonly string[],
  bind: Bind,
): string {
  if (!path.length) {
    return `(CASE WHEN jsonb_typeof(${baseExpr}) = 'number' THEN (${baseExpr} #>> '{}')::numeric ELSE NULL END)`;
  }

  const pathParam = `${bind([...path])}::text[]`;
  return `(CASE WHEN jsonb_typeof(${baseExpr} #> ${pathParam}) = 'number' THEN (${baseExpr} #>> ${pathParam})::numeric ELSE NULL END)`;
}

/** Escape LIKE/ILIKE metacharacters using backslash escaping. */
export function escapeLike(value: string): string {
  return value
    .replaceAll("\\", "\\\\")
    .replaceAll("%", "\\%")
    .replaceAll("_", "\\_");
}

function equalityClause(
  baseExpr: string,
  path: readonly string[],
  target: string | number | boolean | null,
  negated: boolean,
  bind: Bind,
): string {
  if (target === null) {
    const jsonExpr = jsonAtPath(baseExpr, path, bind);
    return negated
      ? `(${jsonExpr} IS NOT NULL AND ${jsonExpr} <> 'null'::jsonb)`
      : `${jsonExpr} = 'null'::jsonb`;
  }

  if (typeof target === "number") {
    const num = numberAtPath(baseExpr, path, bind);
    const param = `${bind(target)}::numeric`;
    return negated
      ? `(${num} IS NOT NULL AND ${num} <> ${param})`
      : `${num} = ${param}`;
  }

  if (typeof target === "boolean") {
    const jsonExpr = jsonAtPath(baseExpr, path, bind);
    const param = `${bind(JSON.stringify(target))}::jsonb`;
    return negated
      ? `(${jsonExpr} IS NOT NULL AND ${jsonExpr} <> ${param})`
      : `${jsonExpr} = ${param}`;
  }

  const txt = textAtPath(baseExpr, path, bind);
  const param = `${bind(target)}::text COLLATE "C"`;
  return negated
    ? `(${txt} IS NOT NULL AND ${txt} COLLATE "C" <> ${param})`
    : `${txt} COLLATE "C" = ${param}`;
}

function comparisonClause(
  baseExpr: string,
  path: readonly string[],
  op: ">" | ">=" | "<" | "<=",
  bound: string | number,
  bind: Bind,
): string {
  return typeof bound === "number"
    ? `${numberAtPath(baseExpr, path, bind)} ${op} ${bind(bound)}::numeric`
    : `${textAtPath(baseExpr, path, bind)} COLLATE "C" ${op} ${bind(bound)}::text COLLATE "C"`;
}

function predicateClauses(
  baseExpr: string,
  predicate: ValuePredicate,
  bind: Bind,
): string[] {
  const path = validatePathSegments(predicate.path);
  const clauses: string[] = [];

  if (predicate.eq !== undefined) {
    clauses.push(equalityClause(baseExpr, path, predicate.eq, false, bind));
  }

  if (predicate.neq !== undefined) {
    clauses.push(equalityClause(baseExpr, path, predicate.neq, true, bind));
  }

  const bounds: readonly [
    ">" | ">=" | "<" | "<=",
    string | number | undefined,
  ][] = [
    [">", predicate.gt],
    [">=", predicate.gte],
    ["<", predicate.lt],
    ["<=", predicate.lte],
  ];

  for (const [op, bound] of bounds) {
    if (bound !== undefined) {
      clauses.push(comparisonClause(baseExpr, path, op, bound, bind));
    }
  }

  if (predicate.in !== undefined) {
    if (!predicate.in.length) {
      clauses.push("false");
    } else {
      const encoded = predicate.in.map((item) => JSON.stringify(item));
      clauses.push(
        `${jsonAtPath(baseExpr, path, bind)} = ANY(${bind(encoded)}::jsonb[])`,
      );
    }
  }

  if (predicate.contains !== undefined) {
    clauses.push(
      `${textAtPath(baseExpr, path, bind)} ILIKE ${bind(`%${escapeLike(predicate.contains)}%`)}::text ESCAPE '\\'`,
    );
  }

  return clauses;
}

/**
 * SQL conditions for `where` predicates, one per predicate, over the value expression of the
 * component term each filter names.
 * @param filters - The storage filters of the query.
 * @param terms - The query terms the filters index into.
 * @param valueExprs - The SQL value expression of each term, when it has one.
 * @param bind - Binds a parameter and returns its placeholder.
 * @returns Conditions to AND into the WHERE clause.
 */
export function valueFilterClauses(
  filters: readonly StorageQueryFilter[],
  terms: readonly StorageQueryTerm[],
  valueExprs: readonly (string | undefined)[],
  bind: Bind,
): string[] {
  const clauses: string[] = [];

  for (const { termIndex, predicate } of filters) {
    const baseExpr = valueExprs[termIndex];

    if (!baseExpr || terms[termIndex]?.mode === "not") {
      throw new InvariantError("filter requires a component query term");
    }

    clauses.push(...predicateClauses(baseExpr, predicate, bind));
  }

  return clauses;
}
