import type { VerifiedTenantContext } from "../contracts/context";
import type {
  PermissionCatalogue,
  PermissionDeclaration,
} from "../contracts/security-catalogue";
import type { CommandReturn, Front, ReadOptions, StreamOptions } from "./front";
import type { HttpSliceRoute } from "./http-route";
import type { Mutation } from "./mutation";
import type { QueryId } from "./query";
import type { Registry } from "./registry";
import type { ReadSession, Session } from "./session";
import type {
  createSessionObservers,
  SessionObserver,
} from "./session-observer";
import type {
  createSessionSchedule,
  SessionPipeline,
  SessionRunOptions,
  SessionSystem,
  SessionSystemSpec,
} from "./session-schedule";
import type { CommandOptions, MembershipAdmin } from "./storage";
import type { StreamPage } from "./stream";

/**
 * Definitions of the slices a slice `requires`, keyed by slice name: a frozen map that holds exactly those slices.
 * Reading any other slice's definitions throws `InvariantError`; writing to the map throws `TypeError`.
 */
export type SliceDefinitions = Readonly<Record<string, unknown>>;

/** Requirements a guard raises against the command being guarded; checked when its attempt finishes. */
export type CommandEffects = Readonly<{
  /** The protected `view` must be published before the command finishes. */
  requirePublication(view: string): void;
  /** The command must invalidate visibility (cached stream/read access) before it finishes. */
  requireVisibilityInvalidation(): void;
}>;

/** What a guard sees: who acts, the mutation being checked, a read-only view of the data, and the effects it may require. */
export type GuardContext = Readonly<{
  context: VerifiedTenantContext;
  mutation: Readonly<Mutation>;
  read: ReadSession;
  created(entity: string): boolean;
  effects: CommandEffects;
}>;

/** Grant a mutation: `true` allows it, `false` refuses it (ecs-core.md D12). */
export type SliceGuard = (guard: GuardContext) => boolean | Promise<boolean>;

/** Decide whether a membership holds a permission when the tenant uses managed access. Platform slices only. */
export type ManagedPolicyCheck = (
  read: ReadSession,
  context: VerifiedTenantContext,
  permission: string,
) => Promise<boolean>;

/** What `setup` receives: the slice's own definitions plus builders for commands, reads, streams and routes. */
export interface SliceContext<TDefs = unknown> {
  readonly name: string;
  readonly definitions: TDefs;
  readonly required: SliceDefinitions;
  readonly catalogue: PermissionCatalogue;
  command<R extends CommandReturn>(
    context: VerifiedTenantContext,
    options: CommandOptions<ReadSession, R>,
    execute: (session: Session) => Promise<R>,
  ): Promise<R>;
  read<T>(
    context: VerifiedTenantContext,
    options: ReadOptions,
    work: (read: ReadSession) => Promise<T>,
  ): Promise<T>;
  stream<T>(
    context: VerifiedTenantContext,
    options: StreamOptions<T>,
  ): Promise<StreamPage<T>>;
  routes(...routes: readonly HttpSliceRoute[]): void;
  system(name: string, spec: SessionSystemSpec): SessionSystem;
  pipeline(name: string): SessionPipeline;
  runPipeline(
    pipeline: SessionPipeline,
    session: Session,
    options?: SessionRunOptions,
  ): Promise<void>;
  observer(name: string, terms?: readonly QueryId[]): SessionObserver;
  /** @internal Platform-only (the security slice). */
  membershipAdmin(session: Session): MembershipAdmin;
  /** @internal Platform-only (the security slice). */
  memberRead<T>(
    context: VerifiedTenantContext,
    work: (
      read: ReadSession,
      featureEnabled: (name: string) => Promise<boolean>,
    ) => Promise<T>,
  ): Promise<T>;
  /** Read a transaction-scoped host storage extension declared in `slice.extensions` and granted by `extensionAccess`. */
  extension<T>(session: ReadSession | Session, name: string): T | undefined;
}

/** A self-contained vertical slice: its vocabulary, guards and feature API. */
export interface EcsSlice<TDefs = unknown, TApi = unknown> {
  readonly name: string;
  readonly requires?: readonly string[];
  readonly uses?: readonly string[];
  definitions(registry: Registry, required: SliceDefinitions): TDefs;
  readonly views?: readonly string[];
  readonly permissions?: readonly PermissionDeclaration[];
  /** Named host storage extensions this slice declares it may read via `ctx.extension(session, name)`. */
  readonly extensions?: readonly string[];
  guards?(
    defs: TDefs,
    required: SliceDefinitions,
    catalogue: PermissionCatalogue,
  ): readonly SliceGuard[];
  /** @internal Platform-only (the security slice). */
  managedPolicy?(
    defs: TDefs,
    catalogue: PermissionCatalogue,
  ): ManagedPolicyCheck;
  /** @internal Platform-only: only the slice named `security` may declare it. */
  readonly provisionsMembership?: true;
  setup?(ctx: SliceContext<TDefs>): TApi;
}

/** What setting up every slice produced: each slice's API by name, and every route they declared. */
export type SealedSlices = Readonly<{
  apis: Readonly<Record<string, unknown>>;
  routes: readonly HttpSliceRoute[];
}>;

/** What a sealed engine hands each slice's `setup`: the Session front-end, the schedule and the observer registry. */
export type SliceHost = Readonly<{
  front: Front;
  schedule: ReturnType<typeof createSessionSchedule>;
  observers: ReturnType<typeof createSessionObservers>;
}>;
