import { createHash } from "node:crypto";
import { canonical } from "./canonical";
import { executeReceipt } from "./receipts";
import type { Pool, PoolClient } from "pg";
import { span } from "../ecs/telemetry";
import {
  bindSchemaClient,
  resolvePostgresSchema,
  type PostgresSchemaConfig,
  type ResolvedPostgresSchema,
} from "./schema";
import { scopedStorage } from "./storage";
import type { OperationAccess, PostgresExtensionFactory } from "./storage";
import { requirePolicy } from "./policy";
import { backoffDelayMs, translatePostgresError } from "./errors";
import {
  AccessError,
  InvariantError,
  RetryCommand,
  StorageConflict,
} from "../ecs/errors";
export { AccessError } from "../ecs/errors";
import type { VerifiedTenantContext } from "../contracts/context";
import {
  actorIdSchema,
  tenantIdSchema,
  idempotencyKeySchema,
} from "../contracts/context";
import type {
  StorageCommandOptions,
  AuthenticateOptions,
  CommandResult,
  StorageAdapter,
  StorageTransaction,
  TransactionIsolation,
} from "../ecs/storage";

const isolationSql: Record<TransactionIsolation, string> = {
  read_only: "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
  repeatable_read: "BEGIN ISOLATION LEVEL REPEATABLE READ",
  read_committed: "BEGIN ISOLATION LEVEL READ COMMITTED",
  serializable: "BEGIN ISOLATION LEVEL SERIALIZABLE",
};

/** Injectable timing for the command retry loop (tests avoid real sleeps). */
export type RetryTiming = {
  delay?: (ms: number) => Promise<void>;
  random?: () => number;
};

const maxCommandAttempts = 5;

type RunOptions = {
  isolation?: TransactionIsolation;
  skipMembershipCheck?: boolean;
};

/** The verifier is trusted server-side authentication, never a caller-provided actor ID. */
export type VerifyIdentity = (
  credential: string,
  options?: AuthenticateOptions,
) => Promise<string | Readonly<{ actorId: string; expiresAt: number }> | null>;

function traceQueries(
  client: PoolClient,
  resolved?: ResolvedPostgresSchema,
): PoolClient {
  const targetClient =
    resolved && !resolved.isDefault
      ? bindSchemaClient(client, resolved)
      : client;
  const query = (...args: unknown[]) =>
    span("sql", "postgres query", async () => {
      try {
        return await (Reflect.apply(
          targetClient.query,
          targetClient,
          args,
        ) as Promise<unknown>);
      } catch (error) {
        throw translatePostgresError(error);
      }
    });
  return new Proxy(client, {
    get(target, name) {
      if (name === "query") {
        return query;
      }

      const value: unknown = Reflect.get(target, name, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function isRetryableCommandError(error: unknown): boolean {
  return (
    error instanceof RetryCommand ||
    (error instanceof StorageConflict && error.transient)
  );
}

type ResolveManagedPolicy = (
  context: VerifiedTenantContext,
  storage: StorageTransaction,
  permission: string,
) => Promise<boolean>;

export class PostgresAdapter implements StorageAdapter {
  private readonly contexts = new WeakSet<object>();
  private readonly schema: ResolvedPostgresSchema;

  /**
   * Bind the connection pool and trusted identity verifier to this adapter.
   * @param pool - Pool used for database transactions.
   * @param verifyIdentity - Trusted credential verifier.
   */
  constructor(
    private readonly pool: Pool,
    private readonly verifyIdentity: VerifyIdentity,
    private resolveManagedPolicy?: ResolveManagedPolicy,
    private readonly retryTiming: RetryTiming = {},
    private readonly extensions?: Readonly<
      Record<string, PostgresExtensionFactory>
    >,
    private readonly db?: PostgresSchemaConfig,
  ) {
    this.schema = resolvePostgresSchema(db);
  }

  /** Attach a managed policy resolver when composed by `createEcsEngine`. */
  bindManagedPolicy(resolve: ResolveManagedPolicy): void {
    if (this.resolveManagedPolicy && this.resolveManagedPolicy !== resolve) {
      throw new InvariantError("managed policy already bound");
    }

    this.resolveManagedPolicy = resolve;
  }

  /**
   * Verify credentials and issue an adapter-owned tenant context.
   * @param credential - Credential to verify.
   * @param tenant - Tenant to select.
   * @returns A promise resolving to the adapter-owned verified context.
   */
  async authenticate(
    credential: string,
    tenant: string,
    options?: AuthenticateOptions,
  ): Promise<VerifiedTenantContext> {
    const identity = await this.verifyIdentity(credential, options);

    if (
      !identity ||
      (typeof identity !== "string" &&
        (!Number.isFinite(identity.expiresAt) ||
          identity.expiresAt <= Date.now()))
    ) {
      throw new AccessError("unauthenticated");
    }

    const actor = typeof identity === "string" ? identity : identity.actorId;
    actorIdSchema.parse(actor);
    tenantIdSchema.parse(tenant);
    // Membership is checked again inside every operation, not just here.
    const context = Object.freeze({
      actorId: actor,
      tenantId: tenant,
      ...(typeof identity === "string"
        ? {}
        : { expiresAt: identity.expiresAt }),
    }) as VerifiedTenantContext;
    this.contexts.add(context);
    return context;
  }

  /**
   * Run with transaction-local RLS identity and recheck membership.
   * @param context - Adapter-issued tenant and actor context.
   * @param fn - Work to run with the scoped client and unwrapped traced extension client.
   * @returns A promise resolving to the work result after commit.
   */
  private async run<T>(
    context: VerifiedTenantContext,
    fn: (client: PoolClient, extensionClient: PoolClient) => Promise<T>,
    options?: RunOptions,
  ): Promise<T> {
    return span("transaction", "postgres transaction", () =>
      this.runTransaction(context, fn, options),
    );
  }

  private async runTransaction<T>(
    context: VerifiedTenantContext,
    fn: (client: PoolClient, extensionClient: PoolClient) => Promise<T>,
    options?: RunOptions,
  ): Promise<T> {
    if (
      !this.contexts.has(context) ||
      (context.expiresAt !== undefined && context.expiresAt <= Date.now())
    ) {
      throw new AccessError("unauthenticated");
    }

    const checkedOut = await this.pool.connect();
    const traced = traceQueries(checkedOut);
    const client = this.schema.isDefault
      ? traced
      : traceQueries(checkedOut, this.schema);
    const begin = isolationSql[options?.isolation ?? "read_committed"];
    let releaseError: Error | undefined;

    try {
      await client.query(begin);
      await client.query(
        "SELECT set_config('flecs.tenant_id',$1,true), set_config('flecs.actor_id',$2,true)",
        [context.tenantId, context.actorId],
      );

      if (!options?.skipMembershipCheck) {
        const member = await client.query(
          "SELECT 1 FROM flecs.memberships WHERE tenant_id=$1 AND actor_id=$2",
          [context.tenantId, context.actorId],
        );

        if (!member.rowCount) {
          throw new AccessError("membership_revoked");
        }
      }

      const result = await fn(client, traced);
      await client.query("COMMIT");
      return result;
    } catch (e) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        releaseError =
          rollbackError instanceof Error
            ? rollbackError
            : new InvariantError(String(rollbackError));
      }

      throw e;
    } finally {
      checkedOut.release(releaseError);
    }
  }

  /**
   * Expose scoped storage only for the lifetime of this transaction.
   * @param context - Adapter-issued tenant and actor context.
   * @param callback - Work to run with scoped storage.
   * @param options - Optional transaction isolation level.
   * @returns A promise resolving to the callback result after commit.
   */
  async transaction<T>(
    context: VerifiedTenantContext,
    callback: (tx: StorageTransaction) => Promise<T>,
    options?: Readonly<{ isolation?: TransactionIsolation }>,
  ): Promise<T> {
    return this.run(
      context,
      (c, extensionClient) =>
        scopedStorage(
          c,
          context.tenantId,
          callback,
          options?.isolation === "read_only"
            ? this.operationAccess(c, context)
            : undefined,
          this.extensions,
          extensionClient,
        ),
      { isolation: options?.isolation },
    );
  }

  /**
   * Ask the policy whether this actor holds a separate operation, in this same transaction.
   * Commands and feature reads share it; the managed-policy resolver scope never gets one.
   */
  private operationAccess(
    client: PoolClient,
    context: VerifiedTenantContext,
  ): OperationAccess {
    return async (action, flag) => {
      try {
        await this.authorize(client, context, action, flag);
        return true;
      } catch (error) {
        if (error instanceof AccessError) {
          return false;
        }

        throw error;
      }
    };
  }

  private authorize(
    client: PoolClient,
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
  ): Promise<void> {
    const resolve = this.resolveManagedPolicy;
    return requirePolicy(
      client,
      context,
      permission,
      feature,
      resolve
        ? () =>
            scopedStorage(client, context.tenantId, (storage) =>
              resolve(context, storage, permission),
            )
        : undefined,
    );
  }

  /**
   * Run a feature read only after membership, permission and availability checks.
   * @param context - Verified tenant and actor.
   * @param permission - Required permission.
   * @param feature - Required feature flag.
   * @param callback - Read using scoped storage and query.
   * @returns The read result after commit.
   */
  async featureRead<T>(
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
    callback: (tx: StorageTransaction) => Promise<T>,
    options?: Readonly<{ readOnly?: boolean }>,
  ): Promise<T> {
    const readOnly = options?.readOnly ?? true;
    return this.run(
      context,
      async (client, extensionClient) => {
        await this.authorize(client, context, permission, feature);
        return scopedStorage(
          client,
          context.tenantId,
          callback,
          this.operationAccess(client, context),
          this.extensions,
          extensionClient,
        );
      },
      {
        isolation: readOnly ? "read_only" : "repeatable_read",
        skipMembershipCheck: true,
      },
    );
  }

  private async runCommandAttempt<R extends string | CommandResult<unknown>>(
    context: VerifiedTenantContext,
    options: StorageCommandOptions,
    inputHash: string,
    execute: (tx: StorageTransaction) => Promise<R>,
  ): Promise<R> {
    return this.run(
      context,
      async (c, extensionClient) => {
        await this.authorize(c, context, options.permission, options.feature);
        const operationAccess = this.operationAccess(c, context);
        const permitted = await scopedStorage(
          c,
          context.tenantId,
          (tx) => options.checkInput(tx),
          operationAccess,
          this.extensions,
          extensionClient,
        );

        if (!permitted) {
          throw new AccessError("forbidden");
        }

        return executeReceipt(
          c,
          context.tenantId,
          context.actorId,
          options,
          inputHash,
          execute,
          operationAccess,
          // Only the execute scope of a command the engine issued for the provisioning slice may provision (spec §5.5).
          options.provisionsMembership === true,
          this.extensions,
          this.db,
          extensionClient,
        );
      },
      {
        isolation: options.isolation ?? "read_committed",
        skipMembershipCheck: true,
      },
    );
  }

  /**
   * Authorisation and replay resource check are mandatory for direct callers as well as HTTP.
   * @param context - Adapter-issued tenant and actor context.
   * @param options - Permission, feature, receipt and resource authorisation settings.
   * @param execute - Mutation to run when no receipt exists.
   * @returns A promise resolving to the created or replayed result ID or structured payload.
   */
  async command<R extends string | CommandResult<unknown>>(
    context: VerifiedTenantContext,
    options: StorageCommandOptions,
    execute: (tx: StorageTransaction) => Promise<R>,
  ): Promise<R> {
    idempotencyKeySchema.parse(options.key);
    const inputHash = createHash("sha256")
      .update(canonical(options.input))
      .digest("hex");
    const delay =
      this.retryTiming.delay ??
      ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    const random = this.retryTiming.random ?? Math.random;

    for (let attempt = 0; ; attempt++) {
      try {
        return await this.runCommandAttempt(
          context,
          options,
          inputHash,
          execute,
        );
      } catch (e) {
        if (isRetryableCommandError(e) && attempt < maxCommandAttempts - 1) {
          await delay(backoffDelayMs(attempt, random));
          continue;
        }

        throw e;
      }
    }
  }
}
