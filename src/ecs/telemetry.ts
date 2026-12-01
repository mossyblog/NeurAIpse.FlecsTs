import { AsyncLocalStorage } from "node:async_hooks";
import { traceIdentity } from "../contracts/telemetry";
import type { TraceIdentity } from "../contracts/telemetry";
import { AccessError, RetryCommand, StorageConflict } from "./errors";

type Kind =
  | "request"
  | "stream"
  | "read"
  | "command"
  | "guard"
  | "cache"
  | "transaction"
  | "sql";
type Outcome = "success" | "failure" | "aborted";

export type TraceRecord = Readonly<{
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  kind: Kind;
  operation: string;
  outcome: Outcome;
  durationMs: number;
  status?: number;
  reason?: "unauthenticated" | "forbidden" | "feature_disabled" | "conflict";
}>;
export type TraceSink = (entry: TraceRecord) => void;
type Scope = TraceIdentity & { parentSpanId?: string; sink: TraceSink };
const scopes = new AsyncLocalStorage<Scope>();

function report(
  scope: Scope,
  kind: Kind,
  operation: string,
  start: number,
  outcome: Outcome,
  status?: number,
  reason?: TraceRecord["reason"],
) {
  try {
    scope.sink({
      traceId: scope.traceId,
      spanId: scope.spanId,
      parentSpanId: scope.parentSpanId,
      kind,
      operation,
      outcome,
      durationMs: performance.now() - start,
      status,
      reason,
    });
  } catch {
    // Export failures do not alter application outcomes.
  }
}

function permittedReason(error: unknown): TraceRecord["reason"] {
  if (error instanceof StorageConflict || error instanceof RetryCommand) {
    return "conflict";
  }

  if (!(error instanceof AccessError)) {
    return undefined;
  }

  if (error.traceReason) {
    return error.traceReason;
  }

  switch (error.code) {
    case "unauthenticated":
    case "forbidden":
    case "feature_disabled":
      return error.code;
    default:
      return undefined;
  }
}

export function span<T>(
  kind: Kind,
  operation: string,
  work: () => Promise<T>,
): Promise<T> {
  const parent = scopes.getStore();

  if (!parent) {
    return work();
  }

  const scope = {
    ...traceIdentity(parent.traceId),
    parentSpanId: parent.spanId,
    sink: parent.sink,
  };
  const started = performance.now();
  return scopes.run(scope, async () => {
    try {
      const value = await work();
      report(scope, kind, operation, started, "success");
      return value;
    } catch (error) {
      report(
        scope,
        kind,
        operation,
        started,
        "failure",
        undefined,
        permittedReason(error),
      );
      throw error;
    }
  });
}

export function requestSpan(
  operation: string,
  parent: TraceIdentity | undefined,
  signal: AbortSignal,
  sink: TraceSink,
  work: () => Promise<Response>,
) {
  const scope: Scope = {
    ...traceIdentity(parent?.traceId),
    parentSpanId: parent?.spanId,
    sink,
  };
  const started = performance.now();

  return scopes.run(scope, async () => {
    try {
      const response = await work();
      const headers = new Headers(response.headers);
      headers.set("x-request-id", scope.traceId);

      const body =
        response.body &&
        headers.get("content-type")?.startsWith("text/event-stream")
          ? traceStream(scope, operation, response.body, signal)
          : response.body;

      // Build the Response first so a constructor failure reports only once.
      const traced = new Response(body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
      report(
        scope,
        "request",
        operation,
        started,
        signal.aborted ? "aborted" : response.ok ? "success" : "failure",
        response.status,
      );
      return traced;
    } catch (error) {
      report(
        scope,
        "request",
        operation,
        started,
        signal.aborted ? "aborted" : "failure",
      );
      throw error;
    }
  });
}

function traceStream(
  scope: Scope,
  operation: string,
  body: ReadableStream<Uint8Array>,
  signal: AbortSignal,
) {
  const stream = {
    ...traceIdentity(scope.traceId),
    parentSpanId: scope.spanId,
    sink: scope.sink,
  };
  const reader = body.getReader();
  const started = performance.now();
  let completed = false;
  let cancelled = false;

  const end = (outcome: Outcome) => {
    if (completed) {
      return;
    }

    completed = true;
    report(stream, "stream", operation, started, outcome);
    reader.releaseLock();
  };

  return new ReadableStream<Uint8Array>({
    pull(controller) {
      return scopes.run(stream, async () => {
        try {
          const next = await reader.read();

          if (next.done) {
            controller.close();
            end(signal.aborted || cancelled ? "aborted" : "success");
          } else {
            controller.enqueue(next.value);
          }
        } catch (error) {
          end(signal.aborted || cancelled ? "aborted" : "failure");
          controller.error(error);
        }
      });
    },
    async cancel() {
      cancelled = true;

      try {
        await reader.cancel();
      } finally {
        end("aborted");
      }
    },
  });
}
