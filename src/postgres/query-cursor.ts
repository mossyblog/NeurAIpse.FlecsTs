import { entityIdSchema } from "../contracts/context";
import { AccessError, ValidationError } from "../ecs/errors";
import type {
  StorageQueryCursor,
  StorageQueryOrder,
} from "../ecs/query-storage";
import type { Bind } from "./query-sql";

const cursorOrdinalPattern = /^-?\d+$/;
const cursorNumberPattern = /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;
const minPgBigint = -9223372036854775808n;
const maxPgBigint = 9223372036854775807n;

/** Validate cursor entity id and optional 64-bit signed creation ordinal. */
function validateCursorBase(cursor: StorageQueryCursor): void {
  if (!entityIdSchema.safeParse(cursor.id).success) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  if (cursor.ordinal === null) {
    return;
  }

  if (
    typeof cursor.ordinal !== "string" ||
    !cursorOrdinalPattern.test(cursor.ordinal)
  ) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  const parsedOrdinal = BigInt(cursor.ordinal);

  if (parsedOrdinal < minPgBigint || parsedOrdinal > maxPgBigint) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }
}

/** Validate cursor wildcard targets and fold them into a lexicographic SQL tiebreaker. */
function buildWildcardTiebreaker(
  cursor: StorageQueryCursor,
  wildcardExprs: readonly string[],
  bind: Bind,
): string | undefined {
  if (wildcardExprs.length === 0) {
    if (cursor.wildcardTargets !== undefined) {
      throw new AccessError("validation_failed", "invalid query cursor");
    }

    return undefined;
  }

  if (
    !cursor.wildcardTargets ||
    cursor.wildcardTargets.length !== wildcardExprs.length
  ) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  for (const target of cursor.wildcardTargets) {
    if (target !== null && !entityIdSchema.safeParse(target).success) {
      throw new AccessError("validation_failed", "invalid query cursor");
    }
  }

  let tiebreaker: string | undefined;

  for (let i = wildcardExprs.length - 1; i >= 0; i--) {
    const expr = wildcardExprs[i];
    const target = cursor.wildcardTargets[i];

    if (!expr) {
      continue;
    }

    const targetParam =
      target === null || target === undefined
        ? undefined
        : `${bind(target)}::uuid`;
    const greater = targetParam
      ? `(${expr} IS NULL OR ${expr} > ${targetParam})`
      : "false";

    if (tiebreaker === undefined) {
      tiebreaker = greater;
    } else {
      const equal = targetParam
        ? `${expr} = ${targetParam}`
        : `${expr} IS NULL`;
      tiebreaker = `(${greater} OR (${equal} AND (${tiebreaker})))`;
    }
  }

  return tiebreaker;
}

/** Build the primary sort-value keyset comparison for an ordered cursor. */
function buildOrderedCursorClause(
  cursor: StorageQueryCursor,
  orderBy: StorageQueryOrder,
  sortExpr: string,
  sortType: "number" | "text" | undefined,
  tiebreaker: string,
  bind: Bind,
): string {
  if (cursor.sortValue === undefined) {
    throw new ValidationError("cursor does not match ordered query");
  }

  if (cursor.sortValue === null) {
    return `(${sortExpr} IS NULL AND ${tiebreaker})`;
  }

  if (sortType === "number") {
    if (typeof cursor.sortValue === "number") {
      if (!Number.isFinite(cursor.sortValue)) {
        throw new AccessError("validation_failed", "invalid query cursor");
      }
    } else if (
      typeof cursor.sortValue !== "string" ||
      !cursorNumberPattern.test(cursor.sortValue)
    ) {
      throw new AccessError("validation_failed", "invalid query cursor");
    }
  }

  const op = orderBy.direction === "desc" ? "<" : ">";
  const cmpExpr = sortType === "text" ? `${sortExpr} COLLATE "C"` : sortExpr;
  const valParam =
    sortType === "number"
      ? `${bind(cursor.sortValue)}::numeric`
      : `${bind(String(cursor.sortValue))}::text COLLATE "C"`;
  return `(${sortExpr} IS NULL OR ${cmpExpr} ${op} ${valParam} OR (${cmpExpr} = ${valParam} AND ${tiebreaker}))`;
}

/**
 * The keyset condition that resumes a query strictly after a cursor. It checks every part of the
 * cursor first, because a cursor comes from a client.
 * @param cursor - The decoded cursor.
 * @param orderBy - The query's ordering, when it has one.
 * @param sort - The SQL sort expression and its value type, when the query is ordered.
 * @param wildcardExprs - The SQL expression of each wildcard target, in cursor order.
 * @param bind - Binds a parameter and returns its placeholder.
 * @returns The condition to AND into the WHERE clause.
 */
export function cursorClause(
  cursor: StorageQueryCursor,
  orderBy: StorageQueryOrder | undefined,
  sort: Readonly<{ expr?: string; type?: "number" | "text" }>,
  wildcardExprs: readonly string[],
  bind: Bind,
): string {
  validateCursorBase(cursor);

  const idParam = `${bind(cursor.id)}::uuid`;
  const wildcardTiebreaker = buildWildcardTiebreaker(
    cursor,
    wildcardExprs,
    bind,
  );
  const idComparison = wildcardTiebreaker
    ? `(e.id > ${idParam} OR (e.id = ${idParam} AND (${wildcardTiebreaker})))`
    : `e.id > ${idParam}`;
  const tiebreaker =
    cursor.ordinal === null
      ? `(e.creation_ordinal IS NOT NULL OR (e.creation_ordinal IS NULL AND ${idComparison}))`
      : (() => {
          const ordParam = `${bind(cursor.ordinal)}::bigint`;
          return `(e.creation_ordinal > ${ordParam} OR (e.creation_ordinal = ${ordParam} AND ${idComparison}))`;
        })();

  if (sort.expr && orderBy) {
    return buildOrderedCursorClause(
      cursor,
      orderBy,
      sort.expr,
      sort.type,
      tiebreaker,
      bind,
    );
  }

  if (cursor.sortValue !== undefined) {
    throw new ValidationError(
      "ordered cursor cannot be used on unordered query",
    );
  }

  return tiebreaker;
}
