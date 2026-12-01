// FlecsTs public surface (ecs-core.md D9). Every name here is either part of the module API
// (what a slice imports) or a composition-root export (what the application that composes engines imports);
// `lint/module-boundary.mjs` holds both lists and `fixtures/lint/architecture.mjs` fails when they stop
// matching this file. Transactions, entity handles, the policy ECS and the capability wrappers are engine
// internals and are not exported.

// Vocabulary
export { Registry } from "./ecs/registry";
export type { Tag, Relationship, Component, EcsModule } from "./ecs/registry";
export { externalId } from "./ecs/value";
export { IdentifierName } from "./ecs/definition";
export type { ApprovedComponent, VocabularyCatalog } from "./ecs/vocabulary";
export { extendVocabulary, versionComponent } from "./vocabulary/version";
export { protectChildren, shareDefinition } from "./ecs/guard-ownership";

// Slices
export { defineSlice } from "./ecs/slice";
export type {
  CommandEffects,
  EcsSlice,
  GuardContext,
  SliceContext,
  SliceDefinitions,
  SliceGuard,
} from "./ecs/slice";
export type { Mutation } from "./ecs/mutation";
export type {
  PermissionCatalogue,
  PermissionCatalogueEntry,
  PermissionDeclaration,
} from "./contracts/security-catalogue";

// Commands, reads and streams
export type {
  CommandOptions,
  EntityHistoryEntry,
  EntityHistoryOp,
} from "./ecs/storage";
export type { CommandReturn, ReadOptions, StreamOptions } from "./ecs/front";
export type { StreamPage } from "./ecs/stream";

// Sessions
export type {
  ReadSession,
  ReadSessionEntity,
  Session,
  SessionCreateOptions,
  SessionCreatePathOptions,
  SessionEndpoint,
  SessionEntity,
  SessionLoadOptions,
  SessionLookupRequest,
} from "./ecs/session";
export type { EntityHistoryReadOptions } from "./ecs/transaction";
export type { EntityTypeEntry } from "./ecs/entity-type";

// Systems, pipelines and observers
export type {
  SessionPipeline,
  SessionRow,
  SessionRunOptions,
  SessionSystem,
  SessionSystemSpec,
} from "./ecs/session-schedule";
export type {
  SessionObservation,
  SessionObserver,
} from "./ecs/session-observer";
export { OnAdd, OnSet, OnRemove } from "./ecs/observer";
export type { EcsEvent } from "./ecs/observer";

// Queries
export { pair, Wildcard } from "./ecs/query";
export type {
  Pair,
  Query,
  QueryAggregateResult,
  QueryAggregateSpec,
  QueryField,
  QueryGroup,
  QueryId,
  QueryPage,
  QueryRow,
} from "./ecs/query";
export type { ValuePredicate } from "./ecs/query-storage";

// Errors
export {
  AccessError,
  EntityPathConflictError,
  InvariantError,
  RetryCommand,
  StorageConflict,
  ValidationError,
} from "./ecs/errors";

// HTTP routes
export { sliceRoute } from "./ecs/http-route";
export type {
  Authenticate,
  HttpSliceContext,
  HttpSliceRoute,
} from "./ecs/http-route";
export { streamRoute } from "./http/stream-route";
export type { StreamPageRequest } from "./http/stream-route";

// Read-side projection cache
export { projectionCache } from "./ecs/projection-cache";

// Composition root: building and serving an engine. Not part of the module API.
export { createEcsEngine } from "./ecs/engine";
export type {
  EcsEngine,
  Workspace,
  WorkspaceCommandOptions,
} from "./ecs/engine";
export type { PolicyStorage } from "./ecs/storage";
export type { SnapshotConfig } from "./ecs/transaction";
export { guard } from "./ecs/guard";
export type { GuardScope } from "./ecs/guard";
export type { Guard } from "./ecs/mutation";
export type { TraceRecord, TraceSink } from "./ecs/telemetry";
