import { ValidationError } from "../ecs/errors";

/**
 * Serialize JSON deterministically for receipt input hashes.
 * @param value - JSON value to serialize.
 * @returns The deterministic JSON representation.
 */
export function canonical(value: unknown): string {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }

  // Sort object keys before serializing so equivalent inputs share a receipt hash.
  if (
    typeof value === "object" &&
    Object.getPrototypeOf(value) === Object.prototype
  ) {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(
        /**
         * Order object entries by their keys.
         * @param a - First object entry.
         * @param b - Second object entry.
         * @returns The lexicographic key comparison.
         */
        (a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0),
      )
      .map(
        /**
         * Serialize an object entry for canonical JSON.
         * @param entry - Object entry containing a key and value.
         * @returns The serialized key-value pair.
         */
        (entry) => `${JSON.stringify(entry[0])}:${canonical(entry[1])}`,
      )
      .join(",")}}`;
  }

  throw new ValidationError("input must be JSON");
}
