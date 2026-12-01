import { findRoute, routeLabel, type RouteContract } from "../contracts/routes";
import { parseTraceHeader } from "../contracts/telemetry";
import { requestSpan } from "../ecs/telemetry";
import type { TraceSink } from "../ecs/telemetry";

/** A Fetch API request handler. */
export type FetchHandler = (request: Request) => Promise<Response>;

/**
 * Label a request by the route table: the method actually sent and the matching route's path template.
 * A path that matches no route is "unmatched", so label cardinality stays bounded.
 */
function operation(
  request: Request,
  routes: readonly Pick<RouteContract, "method" | "path">[],
): string {
  const path = new URL(request.url).pathname;
  const method = ["GET", "POST", "PATCH", "PUT", "DELETE", "HEAD"].includes(
    request.method,
  )
    ? request.method
    : "other";
  const found = findRoute(routes, null, path);
  return found ? routeLabel(found.route, method) : `${method} unmatched`;
}

/**
 * Emit only stable route labels and generated or valid W3C correlation IDs.
 * @param handler - The handler to trace.
 * @param sink - Receives each trace record.
 * @param routes - The routes to label requests by.
 * @returns The traced handler.
 */
export function withHttpTrace(
  handler: FetchHandler,
  sink: TraceSink,
  routes: readonly Pick<RouteContract, "method" | "path">[],
): FetchHandler {
  return (request) =>
    requestSpan(
      operation(request, routes),
      parseTraceHeader(request.headers.get("traceparent")),
      request.signal,
      sink,
      () => handler(request),
    );
}
