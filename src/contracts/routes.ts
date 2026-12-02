import { z } from "zod";
import {
  idempotentRequestHeadersSchema,
  tenantSelectionHeadersSchema,
} from "./context";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

/**
 * One HTTP operation. The server's route matching and validation, the client's URL building and
 * the telemetry route labels all derive from this one descriptor, so a route is declared once.
 */
export type RouteContract = Readonly<{
  /** Stable operation id, unique across the table (`documents.save`). */
  name: string;
  method: HttpMethod;
  /** Path template whose `:name` segments are validated by `params`. */
  path: string;
  /** Path parameter schema; keys are exactly the template's `:name` segments. */
  params?: z.ZodType;
  query?: z.ZodType;
  /** JSON request body. */
  body?: z.ZodType;
  /** JSON response body, or one event of an SSE stream when `stream` is true. */
  response: z.ZodType;
  successStatus: number;
  /**
   * Stable `AccessError` codes the operation can answer with, each with its HTTP status. Start from
   * `commonErrors` and add the operation's own: `{ ...commonErrors, note_locked: 409 }`. A code the
   * platform already owns (`commonErrors`, `idempotency_conflict`, ...) must keep the platform's status;
   * `composeHttpRoutes` rejects a contract that redefines one.
   */
  errors: RouteErrors;
  /** The operation requires an `Idempotency-Key` header. */
  idempotent?: boolean;
  /** The success response is a Server-Sent Events stream. */
  stream?: boolean;
  permission?: string;
}>;

/** Error codes an operation may answer with, each mapped to its HTTP status. */
export type RouteErrors = Readonly<Record<string, number>>;

/**
 * The codes every operation can answer with, whatever its handler does: authentication, validation,
 * authorization, a lost write race and an identity provider that is down or answered badly.
 */
export const commonErrors = Object.freeze({
  unauthenticated: 401,
  validation_failed: 400,
  forbidden: 403,
  membership_revoked: 403,
  feature_disabled: 403,
  not_found: 404,
  storage_conflict: 409,
  entity_path_conflict: 409,
  identity_bad_response: 502,
  identity_unavailable: 503,
} as const);

type RouteHeaders<C extends RouteContract> = C["idempotent"] extends true
  ? typeof idempotentRequestHeadersSchema
  : typeof tenantSelectionHeadersSchema;

/**
 * Declare one operation, deriving the request header schema from `idempotent`.
 * @param contract - The operation descriptor.
 * @returns The descriptor plus its `headers` schema.
 */
export function defineRoute<const C extends RouteContract>(
  contract: C,
): C & Readonly<{ headers: RouteHeaders<C> }> {
  for (const [code, status] of Object.entries(contract.errors)) {
    if (!Number.isInteger(status) || status < 400 || status > 599) {
      throw new TypeError(
        `route ${contract.name} declares error ${code} with status ${status}, which is not a 4xx/5xx status`,
      );
    }
  }

  const headers = (
    contract.idempotent
      ? idempotentRequestHeadersSchema
      : tenantSelectionHeadersSchema
  ) as RouteHeaders<C>;
  return Object.freeze({ ...contract, headers });
}

type Infer<S, Else> = S extends z.ZodType ? z.output<S> : Else;
type InferInput<S, Else> = S extends z.ZodType ? z.input<S> : Else;

/** Validated path parameters of a route. */
export type RouteParams<C extends RouteContract> = Infer<
  C["params"],
  Record<string, never>
>;
/** Path parameters as a caller supplies them, before validation. */
export type RouteParamsInput<C extends RouteContract> = InferInput<
  C["params"],
  Record<string, never>
>;
export type RouteResponseInput<C extends RouteContract> = z.input<
  C["response"]
>;
export type RouteBody<C extends RouteContract> = Infer<C["body"], undefined>;
export type RouteBodyInput<C extends RouteContract> = InferInput<
  C["body"],
  undefined
>;
export type RouteQuery<C extends RouteContract> = Infer<C["query"], undefined>;
/** Query parameters as a caller supplies them, before validation. */
export type RouteQueryInput<C extends RouteContract> = InferInput<
  C["query"],
  undefined
>;
export type RouteResponse<C extends RouteContract> = z.output<C["response"]>;

function segments(path: string): string[] {
  return path.split("/");
}

function decode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    // A malformed escape stays raw so the param schema rejects it as a 400.
    return segment;
  }
}

/**
 * Match a request path against a route template.
 * @param template - The route's `:name` path template.
 * @param pathname - The request URL path.
 * @returns The raw (decoded, unvalidated) path parameters, or null when the path does not match.
 */
export function matchRoutePath(
  template: string,
  pathname: string,
): Record<string, string> | null {
  const expected = segments(template);
  const actual = segments(pathname);

  if (expected.length !== actual.length) {
    return null;
  }

  // Keys come from the template, never from the request, so a plain object is safe.
  const params: Record<string, string> = {};

  for (const [index, part] of expected.entries()) {
    const found = actual[index];

    if (found === undefined) {
      return null;
    }

    if (part.startsWith(":")) {
      if (found === "") {
        return null;
      }

      params[part.slice(1)] = decode(found);
    } else if (part !== found) {
      return null;
    }
  }

  return params;
}

/**
 * Build a request path, validating the parameters with the route's own schema.
 * @param route - The operation descriptor.
 * @param params - Path parameters; validated and canonicalised before encoding.
 * @returns The encoded path, which `matchRoutePath` maps back to the same parameters.
 */
export function buildRoutePath<C extends RouteContract>(
  route: C,
  params: RouteParamsInput<C>,
): string {
  const parsed: Record<string, unknown> = route.params
    ? (route.params.parse(params) as Record<string, unknown>)
    : {};
  return segments(route.path)
    .map((part) => {
      if (!part.startsWith(":")) {
        return part;
      }

      const value = parsed[part.slice(1)];

      if (typeof value !== "string" || value === "") {
        throw new TypeError(`route ${route.name} lacks param ${part}`);
      }

      return encodeURIComponent(value);
    })
    .join("/");
}

/**
 * Stable, low-cardinality telemetry label for a route.
 * @param route - The operation descriptor.
 * @param method - The request method, when it differs from the route's.
 * @returns `METHOD /path/:template`.
 */
export function routeLabel(
  route: Pick<RouteContract, "method" | "path">,
  method: string = route.method,
): string {
  return `${method} ${route.path}`;
}

function staticSegmentCount(template: string): number {
  return segments(template).filter((part) => !part.startsWith(":")).length;
}

/**
 * Find the operation a request addresses, preferring routes with more static segments over `:param` routes.
 * @param routes - Candidate descriptors.
 * @param method - The request method; when null, any method matches (telemetry labelling).
 * @param pathname - The request URL path.
 * @returns The best matching descriptor and its raw path parameters, or undefined.
 */
export function findRoute<C extends Pick<RouteContract, "method" | "path">>(
  routes: readonly C[],
  method: string | null,
  pathname: string,
): { route: C; params: Record<string, string> } | undefined {
  let best:
    | { route: C; params: Record<string, string>; staticCount: number }
    | undefined;

  for (const route of routes) {
    if (method !== null && route.method !== method) {
      continue;
    }

    const params = matchRoutePath(route.path, pathname);

    if (!params) {
      continue;
    }

    const staticCount = staticSegmentCount(route.path);

    if (!best || staticCount > best.staticCount) {
      best = { route, params, staticCount };
    }
  }

  return best ? { route: best.route, params: best.params } : undefined;
}
