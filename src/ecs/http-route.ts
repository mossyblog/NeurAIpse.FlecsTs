import type { VerifiedTenantContext } from "../contracts/context";
import type {
  RouteBody,
  RouteContract,
  RouteParams,
  RouteQuery,
  RouteResponseInput,
} from "../contracts/routes";

/** Verify a credential for a tenant; `bypassCache` forces a fresh identity-provider check. */
export type Authenticate = (
  credential: string,
  tenantId: string,
  options?: Readonly<{ bypassCache?: boolean }>,
) => Promise<VerifiedTenantContext>;

type IdempotencyKey<C extends RouteContract> = C["idempotent"] extends true
  ? string
  : C["idempotent"] extends false | undefined
    ? undefined
    : string | undefined;

/** What a route handler receives; params, query and body are already validated by the contract. */
export type HttpSliceContext<C extends RouteContract = RouteContract> =
  Readonly<{
    request: Request;
    url: URL;
    context: VerifiedTenantContext;
    credential: string;
    tenantId: string;
    params: RouteParams<C>;
    query: RouteQuery<C>;
    body: RouteBody<C>;
    idempotencyKey: IdempotencyKey<C>;
    authenticate: Authenticate;
    /**
     * Re-verify this request's credential against the identity provider, sharing one bounded,
     * cache-bypassing check across every open stream of the handler. Streams call it on each poll.
     */
    recheck(): Promise<VerifiedTenantContext>;
    recheckInterval?: number;
    maxStreamIntervalMs?: number;
    maxStreamDurationMs?: number;
    readJson(): Promise<unknown>;
    /** Validate a JSON result against the contract's response schema and send it with the success status. */
    respond(value: RouteResponseInput<C>): Response;
    privateHeaders: Readonly<Record<string, string>>;
  }>;

/**
 * One HTTP operation of a slice: its contract descriptor and the handler bound to it. A slice declares
 * these with `SliceContext.routes`; the server derives matching and validation from the contract alone.
 */
export type HttpSliceRoute<C extends RouteContract = RouteContract> = Readonly<{
  contract: C;
  handle(ctx: HttpSliceContext<C>): Promise<Response>;
}>;

/**
 * Bind a handler to its contract, inferring the typed context from the descriptor.
 * @param contract - The operation descriptor.
 * @param handle - The handler for that operation.
 * @returns A route the composer can mount.
 */
export function sliceRoute<C extends RouteContract>(
  contract: C,
  handle: HttpSliceRoute<C>["handle"],
): HttpSliceRoute {
  return { contract, handle } as HttpSliceRoute;
}
