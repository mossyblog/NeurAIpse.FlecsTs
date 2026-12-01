import type { VerifiedTenantContext } from "../contracts/context";
import type {
  RouteContract,
  RouteParams,
  RouteQuery,
} from "../contracts/routes";
import { watchCursorSchema } from "../contracts/watch";
import { AccessError, InvariantError } from "../ecs/errors";
import { sliceRoute } from "../ecs/http-route";
import type { HttpSliceContext, HttpSliceRoute } from "../ecs/http-route";
import type { StreamPage } from "../ecs/stream";
import { streamResponse } from "./stream";

/** The parts of an HTTP context a stream needs; every `HttpSliceContext` has them. */
type StreamHttp = Pick<
  HttpSliceContext,
  | "request"
  | "context"
  | "recheck"
  | "recheckInterval"
  | "maxStreamIntervalMs"
  | "maxStreamDurationMs"
>;

/** Read the next page of a stream: for this caller, from this cursor. */
export type ReadStreamPage = (
  context: VerifiedTenantContext,
  cursor: string | undefined,
  caughtUp: boolean,
) => Promise<StreamPage<unknown>>;

/**
 * Serve one stream as Server-Sent Events. The first page is read before any byte is sent, so a caller
 * who may not watch gets the stable JSON error (a 403, a 404), not an empty stream. Every later page
 * first re-verifies the caller's identity against the provider (one bounded, shared check per
 * credential), ends the stream if the actor changed, and ends it when the verified session expires.
 * @param http - The validated request context.
 * @param readPage - The authorized, cursor-resumable page reader.
 * @returns The streaming response.
 */
export async function serveStream(
  http: StreamHttp,
  readPage: ReadStreamPage,
): Promise<Response> {
  const requested = watchCursorSchema.safeParse(
    http.request.headers.get("last-event-id"),
  );
  const initial = {
    ...(await readPage(http.context, requested.data, !!requested.data)),
    expiresAt: http.context.expiresAt,
  };
  const streamOptions =
    http.maxStreamIntervalMs !== undefined ||
    http.maxStreamDurationMs !== undefined
      ? {
          ...(http.maxStreamIntervalMs !== undefined
            ? { maxInterval: http.maxStreamIntervalMs }
            : {}),
          ...(http.maxStreamDurationMs !== undefined
            ? { maxDurationMs: http.maxStreamDurationMs }
            : {}),
        }
      : undefined;
  return streamResponse<unknown>(
    http.request.signal,
    initial,
    async (cursor) => {
      const current = await http.recheck();

      if (current.actorId !== http.context.actorId) {
        throw new AccessError("unauthenticated");
      }

      return {
        ...(await readPage(current, cursor, false)),
        expiresAt: current.expiresAt,
      };
    },
    http.recheckInterval,
    streamOptions,
  );
}

/** What a stream route's page reader is asked for. */
export type StreamPageRequest<C extends RouteContract = RouteContract> =
  Readonly<{
    /** The verified caller: the request's own on the first page, freshly re-verified on every later one. */
    context: VerifiedTenantContext;
    params: RouteParams<C>;
    query: RouteQuery<C>;
    /** Where to resume from (`Last-Event-ID`, then the previous page's cursor); undefined asks for a snapshot. */
    cursor?: string;
    /** The client sent `Last-Event-ID`: it already holds everything up to `cursor`, so a quiet journal answers `caughtUp`. */
    caughtUp: boolean;
  }>;

/**
 * Bind a streaming (watch) contract to a page reader. Authorization is the reader's: call
 * `SliceContext.stream` with the permission and feature it states, so a caller who may not watch is
 * refused before the first byte. Every event the reader returns is validated against the contract's
 * `response` schema, so the wire always matches what the client parses.
 * @param contract - A `GET` contract declared with `stream: true`.
 * @param page - Reads one page for a caller, typically `(r) => api.watch(r.context, r.params.id, r.cursor, r.caughtUp)`.
 * @returns A route the slice declares with `ctx.routes(...)`.
 */
export function streamRoute<C extends RouteContract>(
  contract: C,
  page: (request: StreamPageRequest<C>) => Promise<StreamPage<unknown>>,
): HttpSliceRoute {
  if (!contract.stream || contract.method !== "GET") {
    throw new InvariantError(
      `route ${contract.name} must be a GET declared with stream: true to use streamRoute`,
    );
  }

  return sliceRoute(contract, (http) =>
    serveStream(http, async (context, cursor, caughtUp) => {
      const result = await page({
        context,
        params: http.params,
        query: http.query,
        cursor,
        caughtUp,
      });

      for (const event of result.events) {
        if (!contract.response.safeParse(event).success) {
          throw new InvariantError(`invalid ${contract.name} event`);
        }
      }

      return result;
    }),
  );
}
