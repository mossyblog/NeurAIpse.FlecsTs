import {
  actorIdSchema,
  tenantIdSchema,
  type VerifiedTenantContext,
} from "../contracts/context";
import type { PermissionCatalogue } from "../contracts/security-catalogue";
import { AccessError, InvariantError } from "./errors";
import { extractResultId, type Front, type StreamOptions } from "./front";
import type { HttpSliceRoute } from "./http-route";
import type { QueryId } from "./query";
import type { createEcs, createPolicyEcs } from "./runtime";
import {
  createReadSession,
  createSession,
  flushCommandSession,
  type ReadSession,
  type Session,
} from "./session";
import type { TransactionIsolation } from "./storage";
import type { StreamPage } from "./stream";
import { unwrapHandle } from "./transaction-capability";
import type { Workspace, WorkspaceCommandOptions } from "./engine";

/** What sealing the engine produced: its ECS over the storage, each slice's API and definitions, its routes and catalogue. */
export type SealedState = {
  policyEcs?: ReturnType<typeof createPolicyEcs>;
  front?: Front;
  basicEcs?: ReturnType<typeof createEcs>;
  apis: Record<string, unknown>;
  routes: readonly HttpSliceRoute[];
  definitions: Record<string, unknown>;
  catalogue: PermissionCatalogue;
};

async function runBasicWorkspaceCommand<
  R extends string | Readonly<{ entityId: string }> | Readonly<{ id: string }>,
>(
  state: SealedState,
  frozenContext: VerifiedTenantContext,
  cmdOptions: WorkspaceCommandOptions<R>,
  execute: (session: Session) => Promise<R>,
): Promise<R> {
  if (cmdOptions.idempotencyKey !== undefined) {
    throw new InvariantError("idempotencyKey requires policy storage");
  }

  const basicEcs = state.basicEcs;

  if (!basicEcs) {
    throw new InvariantError("engine storage unavailable");
  }

  return basicEcs.transaction(
    frozenContext,
    async (cmdTx) => {
      const readHandle = unwrapHandle(cmdTx)?.readOnlyView() ?? cmdTx;

      if (
        cmdOptions.checkInput &&
        !(await cmdOptions.checkInput(createReadSession(readHandle)))
      ) {
        throw new AccessError("forbidden");
      }

      const session = createSession(cmdTx);
      const result = await execute(session);
      await flushCommandSession(cmdTx, session);
      const resultId = extractResultId(result);

      if (
        cmdOptions.checkResult &&
        !(await cmdOptions.checkResult(
          createReadSession(unwrapHandle(cmdTx)?.readOnlyView() ?? cmdTx),
          resultId,
          result,
        ))
      ) {
        throw new AccessError("forbidden");
      }

      return result;
    },
    { command: cmdOptions.name, isolation: cmdOptions.isolation },
  );
}

async function workspaceCommand<
  R extends string | Readonly<{ entityId: string }> | Readonly<{ id: string }>,
>(
  state: SealedState,
  frozenContext: VerifiedTenantContext,
  cmdOptions: WorkspaceCommandOptions<R>,
  execute: (session: Session) => Promise<R>,
): Promise<R> {
  if (state.front) {
    return state.front.command(
      frozenContext,
      {
        permission: cmdOptions.permission ?? cmdOptions.name,
        feature: cmdOptions.feature ?? "",
        command: cmdOptions.name,
        key: cmdOptions.idempotencyKey ?? "",
        input: cmdOptions.input ?? null,
        isolation: cmdOptions.isolation,
        ...(cmdOptions.allowDestructedResult
          ? { allowDestructedResult: true }
          : {}),
        checkInput: cmdOptions.checkInput ?? (async () => true),
        checkResult:
          cmdOptions.checkResult ??
          (async (read, id) =>
            cmdOptions.allowDestructedResult
              ? true
              : await read.entityExists(id)),
      },
      execute,
    );
  }

  return runBasicWorkspaceCommand(state, frozenContext, cmdOptions, execute);
}

function workspaceRead<T>(
  state: SealedState,
  frozenContext: VerifiedTenantContext,
  workOrOptions:
    | Readonly<{ permission?: string; feature?: string }>
    | ((session: ReadSession) => Promise<T>),
  maybeWork?: (session: ReadSession) => Promise<T>,
): Promise<T> {
  const work = typeof workOrOptions === "function" ? workOrOptions : maybeWork;
  const readOpts = typeof workOrOptions === "function" ? {} : workOrOptions;

  if (!work) {
    throw new InvariantError("workspace read callback is required");
  }

  if (state.front) {
    return state.front.read(
      frozenContext,
      {
        permission: readOpts.permission ?? "",
        feature: readOpts.feature ?? "",
      },
      work,
    );
  }

  const basicEcs = state.basicEcs;

  if (!basicEcs) {
    throw new InvariantError("engine storage unavailable");
  }

  return basicEcs.transaction(
    frozenContext,
    (cmdTx) => work(createReadSession(cmdTx)),
    { isolation: "read_only" },
  );
}

function workspaceStream<T>(
  state: SealedState,
  frozenContext: VerifiedTenantContext,
  streamOpts: StreamOptions<T>,
): Promise<StreamPage<T>> {
  if (!state.front) {
    throw new InvariantError("streaming requires policy storage");
  }

  return state.front.stream(frozenContext, streamOpts);
}

function workspaceTransaction<T>(
  state: SealedState,
  frozenContext: VerifiedTenantContext,
  work: (session: Session) => Promise<T>,
  txOptions?: Readonly<{
    isolation?: TransactionIsolation;
    command?: string;
  }>,
): Promise<T> {
  if (!state.basicEcs) {
    throw new InvariantError(
      "direct transactions require non-policy storage; use workspace.command",
    );
  }

  return state.basicEcs.transaction(
    frozenContext,
    async (cmdTx) => {
      const session = createSession(cmdTx);
      const result = await work(session);
      await flushCommandSession(cmdTx, session);
      return result;
    },
    txOptions,
  );
}

/**
 * Bind a verified context to the sealed engine: the workspace one tenant and actor works through.
 * @param state - What sealing produced.
 * @param context - Verified tenant and actor; its reference identity is preserved.
 * @returns The frozen workspace.
 */
export function buildWorkspace(
  state: SealedState,
  context: VerifiedTenantContext,
): Workspace {
  // Preserve exact reference identity so PostgresAdapter's WeakSet context check succeeds.
  const frozenContext = context;
  return Object.freeze({
    context: frozenContext,
    command: (cmdOptions, execute) =>
      workspaceCommand(state, frozenContext, cmdOptions, execute),
    read: (<T>(
      workOrOptions:
        | Readonly<{ permission?: string; feature?: string }>
        | ((session: ReadSession) => Promise<T>),
      maybeWork?: (session: ReadSession) => Promise<T>,
    ) =>
      workspaceRead(
        state,
        frozenContext,
        workOrOptions,
        maybeWork,
      )) as Workspace["read"],
    stream: (streamOpts) => workspaceStream(state, frozenContext, streamOpts),
    transaction: (work, txOptions) =>
      workspaceTransaction(state, frozenContext, work, txOptions),
    query: (terms?: readonly QueryId[]) => {
      if (state.policyEcs) {
        return state.policyEcs.query(terms);
      }

      if (!state.basicEcs) {
        throw new InvariantError("engine storage unavailable");
      }

      return state.basicEcs.readOnlyQuery(terms);
    },
  });
}

/** Parse the context's identifiers before any sealing or storage work happens. */
export function assertWorkspaceContext(context: VerifiedTenantContext): void {
  actorIdSchema.parse(context.actorId);
  tenantIdSchema.parse(context.tenantId);
}
