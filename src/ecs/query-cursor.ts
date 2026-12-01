import { AccessError, InvariantError } from "./errors";
import { assertNumericCursorSortValue, cursorSchema } from "./query-order";
import type { StorageQueryCursor, StorageQueryOrder } from "./query-storage";
import type {
  QueryField,
  QueryOrderSpec,
  QueryRow,
  QueryTerm,
} from "./query-builder";
import { Wildcard } from "./query-builder";

/** Indices of non-negated wildcard pair terms that participate in keyset cursors. */
export function wildcardCursorIndices(terms: readonly QueryTerm[]): number[] {
  const indices: number[] = [];

  for (const [index, term] of terms.entries()) {
    if (
      term.id.kind === "pair" &&
      term.id.target === Wildcard &&
      term.mode !== "not"
    ) {
      indices.push(index);
    }
  }

  return indices;
}

/** Validate a cursor's sort value against an `orderBy` value type. */
export function assertCursorSortType(
  cursor: StorageQueryCursor,
  valueType: "number" | "text" | undefined,
): void {
  if (valueType === "number") {
    assertNumericCursorSortValue(cursor.sortValue);
  } else if (
    valueType === "text" &&
    cursor.sortValue !== undefined &&
    cursor.sortValue !== null &&
    typeof cursor.sortValue !== "string"
  ) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }
}

/** Decode and validate a canonical base64url keyset pagination cursor. */
export function decodeQueryCursor(
  cursor: string,
  orderBy?: QueryOrderSpec,
): StorageQueryCursor {
  if (typeof cursor !== "string" || !/^[A-Za-z0-9_-]+$/.test(cursor)) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  let decoded: StorageQueryCursor;

  try {
    const bytes = Buffer.from(cursor, "base64url");

    if (bytes.toString("base64url") !== cursor) {
      throw new Error("non-canonical base64url");
    }

    const json = bytes.toString("utf8");
    decoded = cursorSchema.parse(JSON.parse(json));
  } catch {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  assertCursorSortType(decoded, orderBy?.valueType);
  return Object.freeze(decoded);
}

/** Validate that a decoded cursor matches the compiled `orderBy` and wildcard shape. */
export function validateCursorForQuery(
  after: StorageQueryCursor,
  orderBy: StorageQueryOrder | undefined,
  terms: readonly QueryTerm[],
): void {
  if (orderBy && after.sortValue === undefined) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  if (!orderBy && after.sortValue !== undefined) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }

  assertCursorSortType(after, orderBy?.valueType);
  const wildcardIndices = wildcardCursorIndices(terms);

  if (wildcardIndices.length > 0) {
    if (
      !after.wildcardTargets ||
      after.wildcardTargets.length !== wildcardIndices.length
    ) {
      throw new AccessError("validation_failed", "invalid query cursor");
    }
  } else if (after.wildcardTargets !== undefined) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }
}

/** Encode the keyset cursor pointing at the last returned page match. */
export function encodeNextCursor(
  last:
    | Readonly<{
        row?: QueryRow;
        fields: readonly QueryField[];
        ordinal?: string | number | null;
        sortValue?: string | number | null;
      }>
    | undefined,
  terms: readonly QueryTerm[],
  hasOrderBy: boolean,
): string {
  if (!last?.row) {
    throw new InvariantError("query does not return entities");
  }

  const wildcardIndices = wildcardCursorIndices(terms);
  const wildcardTargets = wildcardIndices.length
    ? wildcardIndices.map((idx) => last.fields[idx]?.target?.id ?? null)
    : undefined;
  const payload = {
    id: last.row.entity.id,
    ordinal: last.ordinal ?? null,
    ...(hasOrderBy ? { sortValue: last.sortValue ?? null } : {}),
    ...(wildcardTargets ? { wildcardTargets } : {}),
  };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}
