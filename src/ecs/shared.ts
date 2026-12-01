/**
 * Helpers shared by the transaction, session and storage layers. Each rule has one owner here so
 * the write paths cannot drift apart.
 */

/**
 * Cache sentinel for "this component was looked up and does not exist".
 * One symbol for every cache user: a second symbol makes one layer `structuredClone` the other's
 * sentinel and throw `DataCloneError`.
 */
export const absent = Symbol("absent");

/** Default separator between entity path segments. */
export const defaultPathSeparator = "::";

/**
 * Compare two strings by UTF-16 code unit, independent of locale.
 * Batched SQL writes and row locks sort with this so concurrent writers acquire locks in one order.
 * @param a - First string.
 * @param b - Second string.
 * @returns Negative, zero or positive in the usual comparator sense.
 */
export function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Order two edges by source, relationship, then target (UTF-16).
 * @param a - First edge.
 * @param b - Second edge.
 * @returns Negative, zero or positive in the usual comparator sense.
 */
export function sortEdge(
  a: Readonly<{ source: string; relationship: string; target: string }>,
  b: Readonly<{ source: string; relationship: string; target: string }>,
): number {
  return (
    compareUtf16(a.source, b.source) ||
    compareUtf16(a.relationship, b.relationship) ||
    compareUtf16(a.target, b.target)
  );
}

/**
 * Order two entity-keyed rows (tags, components) by entity, then name (UTF-16).
 * @param a - First row.
 * @param b - Second row.
 * @returns Negative, zero or positive in the usual comparator sense.
 */
export function byEntityThenName(
  a: Readonly<{ entityId: string; name: string }>,
  b: Readonly<{ entityId: string; name: string }>,
): number {
  return compareUtf16(a.entityId, b.entityId) || compareUtf16(a.name, b.name);
}

/**
 * Order two pair rows by source, component, then target (UTF-16).
 * @param a - First pair.
 * @param b - Second pair.
 * @returns Negative, zero or positive in the usual comparator sense.
 */
export function byPair(
  a: Readonly<{ source: string; component: string; target: string }>,
  b: Readonly<{ source: string; component: string; target: string }>,
): number {
  return (
    compareUtf16(a.source, b.source) ||
    compareUtf16(a.component, b.component) ||
    compareUtf16(a.target, b.target)
  );
}

/**
 * Check an entity name or path segment: non-empty, NUL-free, at most 255 bytes, and free of the
 * path separator.
 * @param name - Candidate name.
 * @param separator - Path separator the name must not contain.
 * @returns Whether the name is acceptable.
 */
export function validEntityName(
  name: string,
  separator = defaultPathSeparator,
): boolean {
  return (
    !!name &&
    !name.includes("\0") &&
    !name.includes(separator) &&
    Buffer.byteLength(name) <= 255
  );
}
