import type { VerifiedTenantContext } from "../contracts/context";
import { AccessError, InvariantError } from "./errors";
import type { createPolicyEcs } from "./runtime";
import {
  createReadSession,
  createSession,
  flushCommandSession,
} from "./session";
import type { ReadSession, Session, SessionOptions } from "./session";
import type { CommandOptions, CommandResult } from "./storage";
import type { StreamPage } from "./stream";

/** What a command returns: its result entity's id, or an object naming it. */
export type CommandReturn =
  | string
  | Readonly<{ entityId: string }>
  | Readonly<{ id: string }>;

/** Authorization a read states up front: the permission and the feature flag that gate it. */
export type ReadOptions = Readonly<{ permission: string; feature: string }>;

/** A cursor-resumable authorized stream of one view. */
export type StreamOptions<T> = Readonly<{
  permission: string;
  feature: string;
  view: string;
  cursor?: string;
  caughtUp: boolean;
  snapshot: (read: ReadSession) => Promise<T>;
  project: (read: ReadSession, value: unknown) => Promise<T | undefined>;
  /** Feature-defined removal delta for a row that left the caller's view; the default echoes it. */
  removal?: (previous: T) => T;
}>;

/** What the engine decides about a command's storage scope; a slice's `CommandOptions` can never set it. */
export type CommandScope = Readonly<{ provisionsMembership?: true }>;

/**
 * Session-based command, read and stream entry points over a policy ECS: the one implementation
 * behind `Workspace` and `SliceContext`.
 */
export type Front = Readonly<{
  /**
   * @param scope - What the engine, not the command's options, decides: `provisionsMembership` gives the
   * command's execute scope the `membershipAdmin` capability. Only the security slice's commands get it.
   */
  command<R extends CommandReturn>(
    context: VerifiedTenantContext,
    options: CommandOptions<ReadSession, R>,
    execute: (session: Session) => Promise<R>,
    scope?: CommandScope,
  ): Promise<R>;
  read<T>(
    context: VerifiedTenantContext,
    options: ReadOptions,
    work: (read: ReadSession) => Promise<T>,
  ): Promise<T>;
  memberRead<T>(
    context: VerifiedTenantContext,
    work: (
      read: ReadSession,
      featureEnabled: (name: string) => Promise<boolean>,
    ) => Promise<T>,
  ): Promise<T>;
  stream<T>(
    context: VerifiedTenantContext,
    options: StreamOptions<T>,
  ): Promise<StreamPage<T>>;
}>;

/**
 * The entity a command result names.
 * @param result - The id string, or an object carrying `entityId` or `id`.
 * @returns The result entity's id.
 */
export function extractResultId(result: CommandReturn): string {
  if (typeof result === "string") {
    return result;
  }

  const resolved =
    ("entityId" in result ? result.entityId : undefined) ??
    ("id" in result ? result.id : undefined);

  if (!resolved) {
    throw new InvariantError(
      "command result object must include entityId or id",
    );
  }

  return resolved;
}

async function verifyExecutedResult(
  readSession: ReadSession,
  id: string,
  allowDestructedResult: boolean | undefined,
  destructed: ReadonlySet<string> | undefined,
): Promise<void> {
  const exists = await readSession.entityExists(id);

  if (!exists && !allowDestructedResult) {
    throw new AccessError(
      "validation_failed",
      "command result entity does not exist",
    );
  }

  if (!exists && allowDestructedResult && !destructed?.has(id)) {
    throw new AccessError(
      "validation_failed",
      "command result entity was not destructed in this transaction",
    );
  }
}

async function runFrontCommand<R extends CommandReturn>(
  policyEcs: ReturnType<typeof createPolicyEcs>,
  sessions: SessionOptions,
  context: VerifiedTenantContext,
  options: CommandOptions<ReadSession, R>,
  execute: (session: Session) => Promise<R>,
  scope: CommandScope = {},
): Promise<R> {
  if (!options.feature?.trim() || !options.key?.trim()) {
    throw new InvariantError(
      "policy workspace command requires feature and idempotencyKey",
    );
  }

  let executedThisAttempt = false;
  const wrapped = await policyEcs.command<
    string | Readonly<{ id: string; payload: R }>
  >(
    context,
    {
      permission: options.permission,
      feature: options.feature,
      command: options.command,
      key: options.key,
      input: options.input,
      isolation: options.isolation,
      ...(scope.provisionsMembership ? { provisionsMembership: true } : {}),
      ...(options.allowDestructedResult ? { allowDestructedResult: true } : {}),
      checkInput: async (readTx) => {
        executedThisAttempt = false;
        return options.checkInput(createReadSession(readTx));
      },
      checkResult: async (readTx, id, payload, attempt) => {
        const readSession = createReadSession(readTx);
        const allowed = await options.checkResult(
          readSession,
          id,
          (payload !== null && payload !== undefined ? payload : id) as R,
        );

        if (!allowed) {
          return false;
        }

        if (executedThisAttempt) {
          await verifyExecutedResult(
            readSession,
            id,
            options.allowDestructedResult,
            attempt?.destructed,
          );
        }

        return true;
      },
    },
    async (cmdTx) => {
      executedThisAttempt = true;
      const session = createSession(cmdTx, sessions);
      const result = await execute(session);
      await flushCommandSession(cmdTx, session);

      if (typeof result === "string") {
        return result;
      }

      return {
        id: extractResultId(result),
        payload: result,
      } satisfies CommandResult<R>;
    },
  );
  return typeof wrapped === "string" ? (wrapped as R) : wrapped.payload;
}

/** Bind the Session front-end to a policy ECS. */
export function createFront(
  policyEcs: ReturnType<typeof createPolicyEcs>,
  sessions: SessionOptions = {},
): Front {
  return Object.freeze({
    command: <R extends CommandReturn>(
      context: VerifiedTenantContext,
      options: CommandOptions<ReadSession, R>,
      execute: (session: Session) => Promise<R>,
      scope?: CommandScope,
    ) => runFrontCommand(policyEcs, sessions, context, options, execute, scope),
    read: <T>(
      context: VerifiedTenantContext,
      options: ReadOptions,
      work: (read: ReadSession) => Promise<T>,
    ): Promise<T> => {
      if (!options.permission?.trim() || !options.feature?.trim()) {
        throw new InvariantError(
          "policy workspace read requires permission and feature",
        );
      }

      return policyEcs.read(
        context,
        options.permission,
        options.feature,
        (readTx) => work(createReadSession(readTx)),
      );
    },
    memberRead: <T>(
      context: VerifiedTenantContext,
      work: (
        read: ReadSession,
        featureEnabled: (name: string) => Promise<boolean>,
      ) => Promise<T>,
    ): Promise<T> =>
      policyEcs.memberRead(context, (readTx, featureEnabled) =>
        work(createReadSession(readTx), featureEnabled),
      ),
    stream: <T>(
      context: VerifiedTenantContext,
      options: StreamOptions<T>,
    ): Promise<StreamPage<T>> =>
      policyEcs.stream(context, {
        ...options,
        snapshot: (tx) => options.snapshot(createReadSession(tx)),
        project: (tx, value) => options.project(createReadSession(tx), value),
      }),
  });
}
