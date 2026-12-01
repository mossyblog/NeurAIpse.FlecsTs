import {
  EntityPathConflictError,
  StorageConflict,
  ValidationError,
} from "../ecs/errors";

/** Translate classified PostgreSQL driver errors before they leave the storage adapter. */
export function translatePostgresError(error: unknown): unknown {
  if (!error || typeof error !== "object") {
    return error;
  }

  const details = error as { code?: unknown; constraint?: unknown };

  if (
    details.code === "23505" &&
    (details.constraint === "entities_scoped_name" ||
      details.constraint === "routes_pkey")
  ) {
    return new EntityPathConflictError();
  }

  if (
    details.code === "23505" &&
    details.constraint === "entity_history_tenant_id_entity_id_sequence_key"
  ) {
    return new StorageConflict(error);
  }

  if (details.code === "23503") {
    return new ValidationError("referenced entity does not exist", {
      cause: error,
    });
  }

  if (details.code === "40001" || details.code === "40P01") {
    return new StorageConflict(error);
  }

  return error;
}

const backoffBaseMs = 8;
const backoffCapMs = 100;

/**
 * Full-jitter exponential backoff before retry number `attempt + 1`.
 * @param attempt - Zero-based index of the attempt that just failed.
 * @param random - Source of uniform values in [0, 1).
 * @returns Whole milliseconds in [0, min(cap, base * 2^attempt)].
 */
export function backoffDelayMs(attempt: number, random: () => number): number {
  const ceiling = Math.min(backoffCapMs, backoffBaseMs * 2 ** attempt);
  return Math.floor(random() * (ceiling + 1));
}
