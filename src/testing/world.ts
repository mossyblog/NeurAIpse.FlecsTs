import type { VerifiedTenantContext } from "../contracts/context";
import { InvariantError } from "../ecs/errors";
import type { EcsEngine, Workspace } from "../ecs/engine";
import { composeHttpRoutes, type ComposeHttpOptions } from "../http/compose";

/** How a test calls an HTTP route: the idempotency key and JSON body are optional. */
export type TestCall = Readonly<{
  key?: string;
  body?: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

/** Streaming and tracing settings for the world's HTTP handler. */
export type TestHttpOptions = Pick<
  ComposeHttpOptions,
  | "identityRecheckMs"
  | "recheckInterval"
  | "maxStreamIntervalMs"
  | "maxStreamDurationMs"
  | "trace"
>;

/**
 * Everything a module test needs around a sealed engine: its actors, its slices' APIs and definitions,
 * a workspace per actor and an HTTP client over the engine's own routes.
 */
export type TestWorld = Readonly<{
  engine: EcsEngine;
  tenant: string;
  /** Actor id per actor name; the name is also the actor's bearer credential. */
  actors: Readonly<Record<string, string>>;
  /** A slice's API, as its `setup` returned it. */
  api<T>(slice: string): T;
  /** A slice's definitions, as its `definitions` returned them. */
  defs<T>(slice: string): T;
  /** The verified context of an actor, authenticated the way a request would be. */
  as(actor: string): Promise<VerifiedTenantContext>;
  /** The engine's workspace for an actor. */
  workspace(actor: string): Promise<Workspace>;
  /** Send a request through the engine's routes as an actor; an unknown name is an unknown credential (401). */
  http(
    actor: string,
    method: string,
    path: string,
    call?: TestCall,
  ): Promise<Response>;
  /** The engine's routes as a `fetch`, so `createClient({ fetch: world.fetch, ... })` talks to the engine in memory. */
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** `http`, reading the JSON answer. */
  call(
    actor: string,
    method: string,
    path: string,
    call?: TestCall,
  ): Promise<{ status: number; body: unknown }>;
}>;

/**
 * Wrap a sealed engine in the test helpers.
 * @param engine - A sealed engine whose storage knows `actors` as credentials.
 * @param tenant - The tenant every call is made in.
 * @param actors - Actor id per credential.
 * @param http - Streaming and tracing settings.
 * @returns The world.
 */
export function bindTestWorld(
  engine: EcsEngine,
  tenant: string,
  actors: Readonly<Record<string, string>>,
  http: TestHttpOptions = {},
): TestWorld {
  const handler = composeHttpRoutes(engine.routes(), {
    authenticate: engine.authenticate,
    ...http,
  });
  const request = (
    actor: string,
    method: string,
    path: string,
    { key, body, headers }: TestCall = {},
  ) =>
    handler(
      new Request(`https://module.test${path}`, {
        method,
        headers: {
          authorization: `Bearer ${actor}`,
          "x-tenant-id": tenant,
          ...(key ? { "idempotency-key": key } : {}),
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );

  const required = <T>(value: T | undefined, what: string): T => {
    if (value === undefined) {
      throw new InvariantError(what);
    }

    return value;
  };

  return Object.freeze({
    engine,
    tenant,
    actors,
    api: <T>(slice: string) =>
      required(engine.slice<T>(slice), `slice ${slice} has no API`),
    defs: <T>(slice: string) => engine.definitions<T>(slice),
    as: (actor) => engine.authenticate(actor, tenant),
    workspace: (actor) => engine.workspace(actor, tenant),
    fetch: (input, init) => handler(new Request(input, init)),
    http: request,
    async call(actor, method, path, call) {
      const response = await request(actor, method, path, call);
      return {
        status: response.status,
        body: (await response.json()) as unknown,
      };
    },
  });
}
