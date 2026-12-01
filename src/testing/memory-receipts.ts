import {
  AccessError,
  RetryCommand,
  StorageConflict,
  ValidationError,
} from "../ecs/errors";
import type {
  CommandOptions,
  CommandResult,
  StorageTransaction,
} from "../ecs/storage";

/** Stored idempotency receipt inside the in-memory double. */
export type Receipt = {
  input: string;
  result: string | { id: string; payload: unknown };
  destructed: boolean;
  deleted?: boolean;
};

/** Retry the same transient errors as the database adapter, without backoff in tests. */
export async function retryMemoryCommand<T>(
  work: () => Promise<T>,
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await work();
    } catch (error) {
      if (
        attempt === 5 ||
        !(
          error instanceof RetryCommand ||
          (error instanceof StorageConflict && error.transient)
        )
      ) {
        throw error;
      }
    }
  }
}

/** Flag receipts whose recorded result entity belongs to a deleted subtree. */
export function markDeletedReceipts(
  receipts: Map<string, Receipt>,
  deletedSubtree: ReadonlySet<string>,
): void {
  for (const [key, receipt] of receipts) {
    const id =
      typeof receipt.result === "string" ? receipt.result : receipt.result.id;

    if (!receipt.destructed && deletedSubtree.has(id)) {
      receipts.set(key, { ...receipt, deleted: true });
    }
  }
}

/** Deterministic canonical JSON serialization matching Postgres receipt input hashing. */
export function canonicalInput(value: unknown): string {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonicalInput).join(",")}]`;
  }

  if (
    typeof value === "object" &&
    Object.getPrototypeOf(value) === Object.prototype
  ) {
    return `{${Object.keys(value)
      .sort()
      .map(
        (key) =>
          `${JSON.stringify(key)}:${canonicalInput((value as Record<string, unknown>)[key])}`,
      )
      .join(",")}}`;
  }

  throw new ValidationError("input must be JSON");
}

async function storeNewReceipt<R extends string | CommandResult<unknown>>(
  raw: StorageTransaction,
  receipts: Map<string, Receipt>,
  slot: string,
  input: string,
  out: R,
  id: string,
  payload: unknown,
  allowDestructedResult?: boolean,
): Promise<void> {
  if (
    typeof payload === "object" &&
    payload !== null &&
    Object.hasOwn(payload, "$jarvisDestructedResult")
  ) {
    throw new AccessError("validation_failed", "reserved receipt field");
  }

  const destructed = !(await raw.entityExists(id));

  if (destructed && !allowDestructedResult) {
    throw new AccessError(
      "validation_failed",
      "command result entity does not exist",
    );
  }

  receipts.set(slot, {
    input,
    result: structuredClone(out),
    destructed,
  });
}

/** Replay an existing in-memory receipt or execute and persist a new one. */
export async function executeMemoryReceipt<
  R extends string | CommandResult<unknown>,
>(
  raw: StorageTransaction,
  receipts: Map<string, Receipt>,
  slot: string,
  input: string,
  options: CommandOptions,
  execute: (tx: StorageTransaction) => Promise<R>,
): Promise<R> {
  const prior = receipts.get(slot);

  if (prior?.deleted || (prior?.destructed && !options.allowDestructedResult)) {
    throw new AccessError("idempotency_conflict", "conflict");
  }

  const out = prior ? (structuredClone(prior.result) as R) : await execute(raw);
  const id = typeof out === "string" ? out : out.id;
  const payload = typeof out === "string" ? undefined : out.payload;

  if (!(await options.checkResult(raw, id, payload))) {
    throw new AccessError("forbidden");
  }

  if (prior && prior.input !== input) {
    throw new AccessError("idempotency_conflict", "conflict");
  }

  if (!prior) {
    await storeNewReceipt(
      raw,
      receipts,
      slot,
      input,
      out,
      id,
      payload,
      options.allowDestructedResult,
    );
  }

  return out;
}
