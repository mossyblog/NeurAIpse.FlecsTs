import { createHash } from "node:crypto";
import { ZodError } from "zod";
import {
  idempotentRequestHeadersSchema,
  tenantSelectionHeadersSchema,
  type VerifiedTenantContext,
} from "../contracts/context";
import {
  AccessError,
  EntityPathConflictError,
  InvariantError,
  RetryCommand,
  StorageConflict,
  ValidationError,
} from "../ecs/errors";
import { findRoute, type RouteContract } from "../contracts/routes";
import type { Authenticate, HttpSliceRoute } from "../ecs/http-route";
import type { TraceSink } from "../ecs/telemetry";
import { withHttpTrace } from "./trace";

export { sliceRoute } from "../ecs/http-route";
export type {
  Authenticate,
  HttpSliceContext,
  HttpSliceRoute,
} from "../ecs/http-route";

export const privateHeaders = Object.freeze({
  "cache-control": "private, no-store",
});

/** Default bound on how stale a stream's identity verification may be; matches the identity cache default. */
export const defaultIdentityRecheckMs = 2_000;

type Recheck = (
  credential: string,
  tenantId: string,
) => Promise<VerifiedTenantContext>;

type RecheckEntry = {
  promise: Promise<VerifiedTenantContext>;
  validUntil?: number;
};

/**
 * Share bounded, cache-bypassing identity rechecks across every open stream of one handler.
 */
function buildStreamRecheck(
  authenticate: Authenticate,
  boundMs: number,
): Recheck {
  const entries = new Map<string, RecheckEntry>();
  const maxEntries = 1_000;

  return (credential, tenantId) => {
    const key = `${createHash("sha256").update(credential).digest("hex")}:${tenantId}`;
    const now = Date.now();
    const existing = entries.get(key);

    if (existing) {
      entries.delete(key);

      if (existing.validUntil === undefined || now < existing.validUntil) {
        entries.set(key, existing);
        return existing.promise;
      }
    }

    const entry: RecheckEntry = {
      promise: authenticate(credential, tenantId, { bypassCache: true }),
    };
    entries.set(key, entry);

    if (entries.size > maxEntries) {
      const oldest = entries.keys().next().value;

      if (oldest !== undefined) {
        entries.delete(oldest);
      }
    }

    entry.promise.then(
      (context) => {
        if (entries.get(key) !== entry) {
          return;
        }

        const verifiedAt = Date.now();
        entry.validUntil = Math.min(
          verifiedAt + boundMs,
          context.expiresAt ?? Infinity,
        );

        if (entry.validUntil <= verifiedAt) {
          entries.delete(key);
        }
      },
      () => {
        if (entries.get(key) === entry) {
          entries.delete(key);
        }
      },
    );
    return entry.promise;
  };
}

export type ComposeHttpOptions = Readonly<{
  authenticate: Authenticate;
  /** Maximum age of a stream's identity verification before the provider is asked again. */
  identityRecheckMs?: number;
  recheckInterval?: number;
  maxStreamIntervalMs?: number;
  maxStreamDurationMs?: number;
  trace?: TraceSink;
  errorStatuses?: Readonly<Record<string, number>>;
}>;

export const accessErrorStatuses: Readonly<Record<string, number>> = {
  unauthenticated: 401,
  validation_failed: 400,
  forbidden: 403,
  membership_revoked: 403,
  feature_disabled: 403,
  not_found: 404,
  idempotency_conflict: 409,
  stale_version: 409,
  last_superuser: 409,
  subject_exists: 409,
  assignment_exists: 409,
  choice_not_eligible: 409,
  choice_not_pending: 409,
  identity_bad_response: 502,
  identity_unavailable: 503,
  storage_conflict: 409,
  entity_path_conflict: 409,
  internal_error: 500,
};

/** Work out the status of every error code the routes declare beyond the platform's own table. */
function declaredErrorStatuses(
  contracts: readonly RouteContract[],
): ReadonlyMap<RouteContract, Readonly<Record<string, number>>> {
  const claimed = new Map<string, { status: number; route: string }>();
  const own = new Map<RouteContract, Record<string, number>>();

  for (const contract of contracts) {
    const statuses = Object.create(null) as Record<string, number>;

    for (const [code, status] of Object.entries(contract.errors)) {
      if (Object.hasOwn(accessErrorStatuses, code)) {
        if (accessErrorStatuses[code] !== status) {
          throw new InvariantError(
            `route ${contract.name} declares error ${code} with status ${status}, but the platform owns ${code} as ${accessErrorStatuses[code]}`,
          );
        }

        continue;
      }

      const prior = claimed.get(code);

      if (prior && prior.status !== status) {
        throw new InvariantError(
          `routes ${prior.route} and ${contract.name} declare error ${code} with statuses ${prior.status} and ${status}`,
        );
      }

      claimed.set(code, prior ?? { status, route: contract.name });
      statuses[code] = status;
    }

    own.set(contract, statuses);
  }

  return own;
}

/** Translate a thrown error into its stable JSON response. */
function failureResponse(
  error: unknown,
  errorStatuses: Readonly<Record<string, number>>,
): Response {
  if (error instanceof ZodError || error instanceof ValidationError) {
    return Response.json(
      { status: 400, code: "validation_failed" },
      { status: 400, headers: privateHeaders },
    );
  }

  if (error instanceof EntityPathConflictError) {
    return Response.json(
      { status: 409, code: "entity_path_conflict" },
      { status: 409, headers: privateHeaders },
    );
  }

  if (error instanceof AccessError) {
    const status = Object.hasOwn(errorStatuses, error.code)
      ? errorStatuses[error.code]
      : undefined;

    if (
      typeof status === "number" &&
      Number.isInteger(status) &&
      status >= 400 &&
      status <= 599
    ) {
      return Response.json(
        { status, code: error.code },
        {
          status,
          headers:
            status === 503
              ? { ...privateHeaders, "retry-after": "1" }
              : privateHeaders,
        },
      );
    }
  }

  if (error instanceof StorageConflict || error instanceof RetryCommand) {
    return Response.json(
      { status: 409, code: "storage_conflict" },
      { status: 409, headers: privateHeaders },
    );
  }

  return Response.json(
    { status: 500, code: "internal_error" },
    { status: 500, headers: privateHeaders },
  );
}

/** Authenticate bearer token and tenant header before matching or validating route parameters. */
async function authenticateRequest(
  request: Request,
  authenticate: Authenticate,
) {
  const authorization = request.headers.get("authorization");
  const bearer = authorization?.match(/^Bearer\s+(\S+)$/i);

  if (!bearer?.[1]) {
    throw new AccessError("unauthenticated");
  }

  const credential = bearer[1];
  const tenantHeaders = { "x-tenant-id": request.headers.get("x-tenant-id") };
  const tenantId =
    tenantSelectionHeadersSchema.parse(tenantHeaders)["x-tenant-id"];
  const context = await authenticate(credential, tenantId);
  return { credential, tenantHeaders, tenantId, context };
}

/** Ensure every response carries `cache-control: private, no-store`. */
function withPrivateCacheHeaders(response: Response): Response {
  if (
    response.headers.get("cache-control") === privateHeaders["cache-control"]
  ) {
    return response;
  }

  const headers = new Headers(response.headers);
  headers.set("cache-control", privateHeaders["cache-control"]);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** Build the JSON responder validated against the route's response contract. */
function buildRouteResponder(contract: RouteContract) {
  return (value: unknown) => {
    const response = contract.response.safeParse(value);

    if (!response.success) {
      throw new InvariantError(`invalid ${contract.name} response`);
    }

    return Response.json(response.data, {
      status: contract.successStatus,
      headers: privateHeaders,
    });
  };
}

/** Parse idempotency header, path params, query params, and JSON body for a matched route. */
async function parseRouteInputs(
  request: Request,
  url: URL,
  contract: RouteContract,
  rawParams: Record<string, string>,
  tenantHeaders: { "x-tenant-id": string | null },
) {
  const idempotencyKey = contract.idempotent
    ? idempotentRequestHeadersSchema.parse({
        ...tenantHeaders,
        "idempotency-key": request.headers.get("idempotency-key"),
      })["idempotency-key"]
    : undefined;
  const params: unknown = contract.params
    ? contract.params.parse(rawParams)
    : {};
  const query: unknown = contract.query?.parse(
    Object.fromEntries(url.searchParams),
  );

  const readJson = async (): Promise<unknown> => {
    try {
      return await request.json();
    } catch {
      throw new AccessError("validation_failed");
    }
  };

  const body: unknown = contract.body
    ? contract.body.parse(await readJson())
    : undefined;
  return { idempotencyKey, params, query, body, readJson };
}

/** Authenticate, match, validate, and invoke a single slice HTTP route. */
async function dispatchRouteRequest(
  request: Request,
  contracts: readonly RouteContract[],
  bound: ReadonlyMap<RouteContract, HttpSliceRoute>,
  options: ComposeHttpOptions,
  recheck: Recheck,
  matched: (contract: RouteContract) => void,
): Promise<Response> {
  const auth = await authenticateRequest(request, options.authenticate);
  const url = new URL(request.url);
  const found = findRoute(contracts, request.method, url.pathname);
  const route = found && bound.get(found.route);

  if (!found || !route) {
    throw new AccessError("not_found");
  }

  const { contract } = route;
  matched(contract);
  const inputs = await parseRouteInputs(
    request,
    url,
    contract,
    found.params,
    auth.tenantHeaders,
  );
  const response = await route.handle({
    request,
    url,
    context: auth.context,
    credential: auth.credential,
    tenantId: auth.tenantId,
    params: inputs.params,
    query: inputs.query,
    body: inputs.body,
    idempotencyKey: inputs.idempotencyKey,
    authenticate: options.authenticate,
    recheck: () => recheck(auth.credential, auth.tenantId),
    recheckInterval: options.recheckInterval,
    maxStreamIntervalMs: options.maxStreamIntervalMs,
    maxStreamDurationMs: options.maxStreamDurationMs,
    privateHeaders,
    readJson: inputs.readJson,
    respond: buildRouteResponder(contract),
  });
  return withPrivateCacheHeaders(response);
}

/**
 * Compose modular vertical-slice HTTP route handlers behind unified bearer authentication,
 * header validation, error translation, and optional request tracing.
 */
export function composeHttpRoutes(
  routes: readonly HttpSliceRoute[],
  options: ComposeHttpOptions,
) {
  const contracts = routes.map(({ contract }) => contract);
  const declared = declaredErrorStatuses(contracts);
  const statusesOf = (contract?: RouteContract) =>
    Object.assign(
      Object.create(null) as Record<string, number>,
      accessErrorStatuses,
      contract ? declared.get(contract) : undefined,
      options.errorStatuses,
    );
  const platformStatuses = statusesOf();
  const routeStatuses = new Map(
    contracts.map((contract) => [contract, statusesOf(contract)]),
  );
  const bound = new Map(routes.map((route) => [route.contract, route]));
  const recheck = buildStreamRecheck(
    options.authenticate,
    options.identityRecheckMs ?? defaultIdentityRecheckMs,
  );

  const handle = async (request: Request): Promise<Response> => {
    let statuses = platformStatuses;

    try {
      return await dispatchRouteRequest(
        request,
        contracts,
        bound,
        options,
        recheck,
        (contract) => {
          statuses = routeStatuses.get(contract) ?? platformStatuses;
        },
      );
    } catch (error) {
      return failureResponse(error, statuses);
    }
  };

  return options.trace
    ? withHttpTrace(handle, options.trace, contracts)
    : handle;
}
