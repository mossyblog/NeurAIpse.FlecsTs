import type { PoolClient } from "pg";
import { entityIdSchema } from "../contracts/context";
import type {
  CommandOptions,
  CommandResult,
  StorageTransaction,
} from "../ecs/storage";
import { provisionedStorage } from "./provisioned-storage";
import type { PostgresSchemaConfig } from "./schema";
import { scopedStorage } from "./storage";
import type { OperationAccess, PostgresExtensionFactory } from "./storage";
import { AccessError, StorageConflict } from "../ecs/errors";

const destructedMarkerKey = "$flecsDestructedResult";

type DestructedResultEnvelope = Readonly<{
  $flecsDestructedResult: true;
  id: string;
  payload?: unknown;
}>;

function isDestructedEnvelope(
  value: unknown,
): value is DestructedResultEnvelope {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }

  const descriptor = Object.getOwnPropertyDescriptor(
    value,
    destructedMarkerKey,
  );
  return (
    descriptor?.value === true &&
    "id" in value &&
    typeof value.id === "string" &&
    entityIdSchema.safeParse(value.id).success
  );
}

async function authorizeAndFormatReplay<
  R extends string | CommandResult<unknown>,
>(
  tx: StorageTransaction,
  options: CommandOptions,
  storedInputHash: unknown,
  inputHash: string,
  id: string,
  payload: unknown,
  hasPayload: boolean,
): Promise<R> {
  if (!(await options.checkResult(tx, id, payload))) {
    throw new AccessError("forbidden");
  }

  if (storedInputHash !== inputHash) {
    throw new AccessError("idempotency_conflict", "conflict");
  }

  return hasPayload ? ({ id, payload } as R) : (id as R);
}

async function replayReceipt<R extends string | CommandResult<unknown>>(
  c: PoolClient,
  tx: StorageTransaction,
  args: readonly string[],
  options: CommandOptions,
  inputHash: string,
): Promise<R> {
  const receipt = await c.query(
    `SELECT input_hash, result_id, result_payload,
            result_payload IS NOT NULL AS has_payload
           FROM flecs.receipts
           WHERE tenant_id = $1 AND actor_id = $2 AND command = $3 AND key = $4`,
    [...args],
  );
  const row = receipt.rows[0];

  if (!row) {
    throw StorageConflict.race("receipt disappeared during replay");
  }

  const id = row.result_id as string | null;
  const rawPayload: unknown = row.result_payload;

  if (!id) {
    if (
      options.allowDestructedResult === true &&
      isDestructedEnvelope(rawPayload)
    ) {
      return authorizeAndFormatReplay<R>(
        tx,
        options,
        row.input_hash,
        inputHash,
        rawPayload.id,
        rawPayload.payload,
        rawPayload.payload !== undefined,
      );
    }

    throw new AccessError("idempotency_conflict", "conflict");
  }

  const hasPayload =
    typeof row.has_payload === "boolean"
      ? row.has_payload
      : rawPayload !== null && rawPayload !== undefined;
  return authorizeAndFormatReplay<R>(
    tx,
    options,
    row.input_hash,
    inputHash,
    id,
    hasPayload ? rawPayload : undefined,
    hasPayload,
  );
}

async function executeAndStoreReceipt<
  R extends string | CommandResult<unknown>,
>(
  c: PoolClient,
  tx: StorageTransaction,
  args: readonly string[],
  options: CommandOptions,
  execute: (tx: StorageTransaction) => Promise<R>,
): Promise<R> {
  const executed = await execute(tx);
  const id = typeof executed === "string" ? executed : executed.id;
  const resultPayload =
    typeof executed === "string" ? undefined : executed.payload;

  if (
    resultPayload !== undefined &&
    typeof resultPayload === "object" &&
    resultPayload !== null &&
    Object.hasOwn(resultPayload, destructedMarkerKey)
  ) {
    throw new AccessError("validation_failed", "reserved receipt field");
  }

  if (!(await options.checkResult(tx, id, resultPayload))) {
    throw new AccessError("forbidden");
  }

  const exists = await tx.entityExists(id);

  if (!exists && !options.allowDestructedResult) {
    throw new AccessError(
      "validation_failed",
      "command result entity does not exist",
    );
  }

  const storedId = exists ? id : null;
  const storedPayload = exists
    ? resultPayload === undefined
      ? null
      : JSON.stringify(resultPayload)
    : JSON.stringify({
        [destructedMarkerKey]: true,
        id,
        ...(resultPayload !== undefined ? { payload: resultPayload } : {}),
      });
  await c.query(
    "UPDATE flecs.receipts SET result_id=$5, result_payload=$6::jsonb WHERE tenant_id=$1 AND actor_id=$2 AND command=$3 AND key=$4",
    [...args, storedId, storedPayload],
  );
  return executed;
}

/**
 * Claim, replay, or record a receipt after policy and input authorization.
 * @param c - Transaction client.
 * @param tenant - Tenant identity.
 * @param actor - Actor identity.
 * @param options - Command and resource authorization settings.
 * @param inputHash - Canonical input hash.
 * @param execute - Mutation to execute for a new receipt.
 * @param operationAccess - Answers `hasOperationAccess` inside the command's scoped storage.
 * @param provisioning - Declare `membershipAdmin` in the command's scoped storage.
 * @returns The recorded result identity or structured command result.
 */
export async function executeReceipt<R extends string | CommandResult<unknown>>(
  c: PoolClient,
  tenant: string,
  actor: string,
  options: CommandOptions,
  inputHash: string,
  execute: (tx: StorageTransaction) => Promise<R>,
  operationAccess?: OperationAccess,
  provisioning?: boolean,
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>,
  db?: PostgresSchemaConfig,
  extensionClient?: PoolClient,
): Promise<R> {
  const args = [tenant, actor, options.command, options.key];
  const claim = await c.query(
    `INSERT INTO flecs.receipts (tenant_id, actor_id, command, key, input_hash)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT DO NOTHING RETURNING key`,
    [...args, inputHash],
  );
  const work = (tx: StorageTransaction): Promise<R> =>
    claim.rowCount
      ? executeAndStoreReceipt(c, tx, args, options, execute)
      : replayReceipt(c, tx, args, options, inputHash);
  return provisioning
    ? provisionedStorage(
        c,
        tenant,
        work,
        operationAccess,
        extensions,
        db,
        extensionClient,
      )
    : scopedStorage(
        c,
        tenant,
        work,
        operationAccess,
        extensions,
        extensionClient,
      );
}
