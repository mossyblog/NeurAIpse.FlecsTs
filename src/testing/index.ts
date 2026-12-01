/**
 * The module test kit: a sealed engine over in-memory policy storage, with actors, workspaces and an
 * HTTP client over the engine's own routes. Write a module's tests once against `createTestEngine`
 * (fast, no database) and use `createPostgresTestEngine` for database behavior such as
 * row locks, RLS and persistent receipts.
 */
import { randomUUID } from "node:crypto";
import { createEcsEngine } from "../ecs/engine";
import { InvariantError } from "../ecs/errors";
import type { Guard } from "../ecs/mutation";
import type { EcsSlice } from "../ecs/slice";
import type { VocabularyCatalog } from "../ecs/vocabulary";
import { createMemoryPolicyStorage } from "./memory";
import type { TestGrant } from "./memory";
import type { MemoryExtensionFactory } from "./memory-storage";
import { bindTestWorld } from "./world";
import type { TestHttpOptions, TestWorld } from "./world";

export { readEvents } from "./sse";
export { bindTestWorld } from "./world";
export type { TestCall, TestHttpOptions, TestWorld } from "./world";
export {
  createMemoryPolicyStorage,
  memoryCommand,
  type MemoryPolicyControls,
  type TestGrant,
} from "./memory";
export {
  Double,
  retryMemoryCommand,
  superuserActorsOf,
  type MemoryExtensionFactory,
  type TestOverrides,
} from "./memory-storage";
export type {
  AuthenticateOptions,
  CommandOptions,
  CommandResult,
  PolicyStorage,
  StorageAdapter,
  StorageTransaction,
} from "../ecs/storage";

/** What `createTestEngine` builds. */
export type TestEngineOptions = Readonly<{
  /** The slices to register, in dependency order. */
  slices: readonly EcsSlice<unknown, unknown>[];
  /** The component catalogue; omit to accept any component. A module's own entries go through its inventory. */
  vocabulary?: VocabularyCatalog;
  /** AND-only restrictions run after the slices' grants. */
  guards?: readonly Guard[];
  /** Optional transaction-scoped host extensions exposed through `capabilities.extensions`. */
  extensions?: MemoryExtensionFactory;
  /** Per-extension allowlist mapping extension name to authorized slice names. */
  extensionAccess?: Readonly<Record<string, readonly string[]>>;
  /** The tenant to work in; defaults to a fresh one. */
  tenant?: string;
  /** Actors by name and what each may do (`"all"` or a permission list). Default: `alice` and `bob`, both `"all"`. */
  actors?: Readonly<Record<string, TestGrant>>;
  /** Enabled feature flags, or `"all"` (the default). */
  features?: readonly string[] | "all";
  http?: TestHttpOptions;
}>;

/** The in-memory storage's controls, by actor name. */
export type TestControls = Readonly<{
  /** Add permissions to an actor (all of them when called with none). */
  grant(actor: string, ...permissions: string[]): void;
  /** Remove listed permissions from an actor granted a list; with none, remove membership entirely. */
  revoke(actor: string, ...permissions: string[]): void;
  /** Turn a feature flag on or off for the tenant. */
  setFeature(feature: string, enabled: boolean): void;
  /** End an actor's session: every later authentication, including a stream's recheck, is `unauthenticated`. */
  signOut(actor: string): void;
}>;

/** A test world over in-memory storage, plus the storage's controls. */
export type TestEngine = TestWorld & TestControls;

/**
 * Build and seal an engine over in-memory policy storage and bind the test helpers to it.
 * @param options - Slices, vocabulary, actors and flags.
 * @returns The world: `engine`, `api`, `defs`, `as`, `workspace`, `http` and `call`, plus `grant`, `revoke`, `setFeature` and `signOut`.
 */
export function createTestEngine(options: TestEngineOptions): TestEngine {
  const names = options.actors ?? { alice: "all", bob: "all" };
  const ids = Object.fromEntries(
    Object.keys(names).map((name) => [name, randomUUID()]),
  );
  const grants = new Map(
    Object.entries(names).map(([name, grant]) => [ids[name] ?? name, grant]),
  );
  const tenant = options.tenant ?? randomUUID();
  const { storage, controls } = createMemoryPolicyStorage(
    ids,
    grants,
    options.features ?? "all",
    tenant,
    options.extensions,
  );
  const engine = createEcsEngine({
    storage,
    vocabulary: options.vocabulary,
    modules: options.slices,
    guards: options.guards,
    extensionAccess: options.extensionAccess,
  }).seal();

  const id = (actor: string) => {
    const found = ids[actor];

    if (!found) {
      throw new InvariantError(`unknown test actor ${actor}`);
    }

    return found;
  };

  return Object.freeze({
    grant: (actor, ...permissions) => controls.grant(id(actor), ...permissions),
    revoke: (actor, ...permissions) =>
      controls.revoke(id(actor), ...permissions),
    setFeature: controls.setFeature,
    signOut: (actor) => controls.signOut(id(actor)),
    ...bindTestWorld(engine, tenant, ids, options.http),
  });
}
